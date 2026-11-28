package mux

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	CmdOpen    byte = 1
	CmdData    byte = 2
	CmdClose   byte = 3
	CmdPadding byte = 4

	FirstPaddingRounds = 8
	// Keep 9 + MaxFramePayload <= 16384 so each full frame fits in a single TLS 1.3 record
	// without spawning a trailing 9-byte runt TLS record.
	MaxFramePayload = 16000
)

// Frame wire format: StreamID(4) | Cmd(1) | PayloadLen(2) | PadLen(2) | Payload | Padding
type Frame struct {
	StreamID uint32
	Cmd      byte
	Payload  []byte
}

func randInt(min, max int) int {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}

func WriteFrame(w io.Writer, f Frame, padLen int) error {
	if len(f.Payload) > MaxFramePayload {
		return errors.New("payload too large")
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 2048 {
		padLen = 2048
	}
	buf := make([]byte, 9+len(f.Payload)+padLen)
	binary.BigEndian.PutUint32(buf[0:4], f.StreamID)
	buf[4] = f.Cmd
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(f.Payload)))
	binary.BigEndian.PutUint16(buf[7:9], uint16(padLen))
	copy(buf[9:9+len(f.Payload)], f.Payload)
	if padLen > 0 {
		_, _ = rand.Read(buf[9+len(f.Payload):])
	}
	_, err := w.Write(buf)
	return err
}

func ReadFrame(r io.Reader) (Frame, int, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, 0, err
	}
	sid := binary.BigEndian.Uint32(hdr[0:4])
	cmd := hdr[4]
	pLen := int(binary.BigEndian.Uint16(hdr[5:7]))
	padLen := int(binary.BigEndian.Uint16(hdr[7:9]))
	if pLen > MaxFramePayload || padLen > 4096 {
		return Frame{}, 0, errors.New("frame length out of bounds")
	}
	var payload []byte
	if pLen+padLen > 0 {
		body := make([]byte, pLen+padLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return Frame{}, 0, err
		}
		if pLen > 0 {
			payload = body[:pLen]
		}
	}
	return Frame{
		StreamID: sid,
		Cmd:      cmd,
		Payload:  payload,
	}, padLen, nil
}

// Stream represents a multiplexed logical stream inside one outer TLS 1.3 connection.
type Stream struct {
	id         uint32
	sess       *Session
	recvCh     chan []byte
	pending    []byte
	closed     atomic.Bool
	closeOnce  sync.Once
	doneCh     chan struct{}
	writeRound atomic.Int32
}

func newStream(id uint32, sess *Session) *Stream {
	return &Stream{
		id:     id,
		sess:   sess,
		recvCh: make(chan []byte, 256),
		doneCh: make(chan struct{}),
	}
}

func (s *Stream) ID() uint32 {
	return s.id
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	select {
	case data, ok := <-s.recvCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, data)
		if n < len(data) {
			s.pending = data[n:]
		}
		return n, nil
	case <-s.doneCh:
		select {
		case data, ok := <-s.recvCh:
			if ok && len(data) > 0 {
				n := copy(p, data)
				if n < len(data) {
					s.pending = data[n:]
				}
				return n, nil
			}
		default:
		}
		return 0, io.EOF
	}
}

// Write applies NaiveProxy/AnyTLS-inspired dynamic splitting and random padding
// for the first 8 write rounds of each stream to eliminate TLS-in-TLS (ToT) length spikes.
// After round 8, it switches to zero-padding full-throughput forwarding.
func (s *Stream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	total := 0
	rem := p
	for len(rem) > 0 {
		round := s.writeRound.Add(1)
		chunkSize := MaxFramePayload
		padLen := 0
		if round <= FirstPaddingRounds {
			// Dynamic split + random padding in [24..255] during inner TLS handshake phase.
			splitCap := randInt(220, 640)
			if len(rem) > splitCap {
				chunkSize = splitCap
			}
			padLen = randInt(24, 255)
		}
		if chunkSize > len(rem) {
			chunkSize = len(rem)
		}
		err := s.sess.sendFrame(Frame{
			StreamID: s.id,
			Cmd:      CmdData,
			Payload:  rem[:chunkSize],
		}, padLen)
		if err != nil {
			return total, err
		}
		total += chunkSize
		rem = rem[chunkSize:]
	}
	return total, nil
}

func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)
		_ = s.sess.sendFrame(Frame{StreamID: s.id, Cmd: CmdClose}, 0)
		s.sess.removeStream(s.id)
	})
	return nil
}

func (s *Stream) closeRemote() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)
		s.sess.removeStream(s.id)
	})
}

func (s *Stream) pushData(data []byte) {
	if s.closed.Load() || len(data) == 0 {
		return
	}
	cp := append([]byte(nil), data...)
	select {
	case s.recvCh <- cp:
	case <-s.doneCh:
	}
}

// Session multiplexes multiple Streams over a single outer TLS 1.3 net.Conn.
type Session struct {
	conn      net.Conn
	isClient  bool
	onOpen    func(*Stream, []byte)
	writeMu   sync.Mutex
	mu        sync.RWMutex
	streams   map[uint32]*Stream
	nextID    atomic.Uint32
	bytesSent atomic.Int64
	bytesRecv atomic.Int64
	createdAt time.Time
	closed    atomic.Bool
	doneCh    chan struct{}
}

func NewSession(conn net.Conn, isClient bool, onOpen func(*Stream, []byte)) *Session {
	s := &Session{
		conn:      conn,
		isClient:  isClient,
		onOpen:    onOpen,
		streams:   make(map[uint32]*Stream),
		createdAt: time.Now(),
		doneCh:    make(chan struct{}),
	}
	if isClient {
		s.nextID.Store(1)
	} else {
		s.nextID.Store(2)
	}
	go s.readLoop()
	return s
}

func (s *Session) Age() time.Duration {
	return time.Since(s.createdAt)
}

func (s *Session) TotalBytes() int64 {
	return s.bytesSent.Load() + s.bytesRecv.Load()
}

func (s *Session) IsClosed() bool {
	return s.closed.Load()
}

func (s *Session) ActiveStreams() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.streams)
}

func (s *Session) OpenStream(initialMeta []byte) (*Stream, error) {
	if s.closed.Load() {
		return nil, net.ErrClosed
	}
	id := s.nextID.Add(2)
	st := newStream(id, s)
	s.mu.Lock()
	s.streams[id] = st
	s.mu.Unlock()

	padLen := randInt(24, 255)
	if err := s.sendFrame(Frame{
		StreamID: id,
		Cmd:      CmdOpen,
		Payload:  initialMeta,
	}, padLen); err != nil {
		st.closeRemote()
		return nil, err
	}
	return st, nil
}

func (s *Session) sendFrame(f Frame, padLen int) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	err := WriteFrame(s.conn, f, padLen)
	if err == nil {
		s.bytesSent.Add(int64(9 + len(f.Payload) + padLen))
	}
	return err
}

func (s *Session) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func (s *Session) readLoop() {
	defer s.Close()
	br := bufio.NewReaderSize(s.conn, 64*1024)
	for {
		f, padLen, err := ReadFrame(br)
		if err != nil {
			return
		}
		s.bytesRecv.Add(int64(9 + len(f.Payload) + padLen))
		switch f.Cmd {
		case CmdPadding:
			continue
		case CmdOpen:
			if s.onOpen == nil {
				continue
			}
			st := newStream(f.StreamID, s)
			s.mu.Lock()
			s.streams[f.StreamID] = st
			s.mu.Unlock()
			go s.onOpen(st, f.Payload)
		case CmdData:
			s.mu.RLock()
			st := s.streams[f.StreamID]
			s.mu.RUnlock()
			if st != nil {
				st.pushData(f.Payload)
			}
		case CmdClose:
			s.mu.RLock()
			st := s.streams[f.StreamID]
			s.mu.RUnlock()
			if st != nil {
				st.closeRemote()
			}
		}
	}
}

func (s *Session) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	close(s.doneCh)
	_ = s.conn.Close()
	s.mu.Lock()
	toClose := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		toClose = append(toClose, st)
	}
	s.streams = make(map[uint32]*Stream)
	s.mu.Unlock()
	for _, st := range toClose {
		st.closeRemote()
	}
	return nil
}
