package transport

import (
	"crypto/tls"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type prewarmConn struct {
	conn      net.Conn
	createdAt time.Time
}

// FallbackPool maintains pre-connected TCP sockets to the real target SNI server
// so unauthorized probes or normal browsers are spliced with near-zero extra latency.
type FallbackPool struct {
	destAddr string
	size     int
	ch       chan prewarmConn
	closed   atomic.Bool
}

func NewFallbackPool(destAddr string, size int) *FallbackPool {
	if size <= 0 {
		size = 4
	}
	p := &FallbackPool{
		destAddr: destAddr,
		size:     size,
		ch:       make(chan prewarmConn, size),
	}
	go p.fillLoop()
	return p
}

func (p *FallbackPool) fillLoop() {
	for !p.closed.Load() {
		if len(p.ch) >= p.size {
			time.Sleep(150 * time.Millisecond)
			continue
		}
		c, err := net.DialTimeout("tcp", p.destAddr, 4*time.Second)
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		select {
		case p.ch <- prewarmConn{conn: c, createdAt: time.Now()}:
		default:
			_ = c.Close()
		}
	}
}

func (p *FallbackPool) acquire() (net.Conn, error) {
	for {
		select {
		case pc := <-p.ch:
			if time.Since(pc.createdAt) > 15*time.Second {
				_ = pc.conn.Close()
				continue
			}
			return pc.conn, nil
		default:
			return net.DialTimeout("tcp", p.destAddr, 5*time.Second)
		}
	}
}

// Splice forwards initialBytes and all subsequent bidirectional TCP traffic
// between the client/prober and the real target server without injecting any bytes.
func (p *FallbackPool) Splice(clientConn net.Conn, initialBytes []byte) {
	defer clientConn.Close()
	targetConn, err := p.acquire()
	if err != nil {
		return
	}
	defer targetConn.Close()

	if len(initialBytes) > 0 {
		if _, err := targetConn.Write(initialBytes); err != nil {
			return
		}
	}
	_ = clientConn.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, clientConn)
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, targetConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (p *FallbackPool) Close() {
	p.closed.Store(true)
	for {
		select {
		case pc := <-p.ch:
			_ = pc.conn.Close()
		default:
			return
		}
	}
}

type TargetProbeResult struct {
	ALPN            string
	CertFlightBytes int
}

type countingConn struct {
	net.Conn
	mu           sync.Mutex
	bytesRead    int64
	firstRecLen  int
	headerBuf    [5]byte
	headerFilled int
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.headerFilled < 5 {
			need := 5 - c.headerFilled
			if n < need {
				need = n
			}
			copy(c.headerBuf[c.headerFilled:], p[:need])
			c.headerFilled += need
			if c.headerFilled == 5 {
				c.firstRecLen = 5 + (int(c.headerBuf[3])<<8 | int(c.headerBuf[4]))
			}
		}
		c.bytesRead += int64(n)
		c.mu.Unlock()
	}
	return n, err
}

// ProbeTargetTLS performs a real TLS 1.3 handshake against destAddr at startup
// to capture its negotiated ALPN and server encrypted certificate length.
func ProbeTargetTLS(destAddr, sni string) TargetProbeResult {
	res := TargetProbeResult{
		ALPN:            "h2",
		CertFlightBytes: 2400,
	}
	rawConn, err := net.DialTimeout("tcp", destAddr, 5*time.Second)
	if err != nil {
		log.Printf("[LumenTLS][Probe] dial %s failed (using defaults): %v", destAddr, err)
		return res
	}
	defer rawConn.Close()

	cc := &countingConn{Conn: rawConn}
	tlsConn := tls.Client(cc, &tls.Config{
		ServerName:         sni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
	})
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("[LumenTLS][Probe] handshake %s failed (using defaults): %v", sni, err)
		return res
	}
	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != "" {
		res.ALPN = state.NegotiatedProtocol
	}
	cc.mu.Lock()
	total := int(cc.bytesRead)
	shLen := cc.firstRecLen
	cc.mu.Unlock()
	// Subtract exact ServerHello record + CCS(6B) + EncryptedExtensions/CertVerify/Finished overhead (~240B).
	certEst := total - shLen - 250
	if certEst > 200 {
		res.CertFlightBytes = certEst
	}
	log.Printf("[LumenTLS][Probe] %s aligned: ALPN=%q, serverHello=%dB, targetCertBytes=%dB", sni, res.ALPN, shLen, res.CertFlightBytes)
	return res
}
