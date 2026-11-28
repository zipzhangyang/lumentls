package transport

import (
	"bytes"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"lumentls/internal/auth"
	"lumentls/internal/config"
	"lumentls/internal/mux"
)

func EncodeOpenMeta(host string, port uint16) []byte {
	if len(host) > 255 {
		host = host[:255]
	}
	b := make([]byte, 1+1+len(host)+2)
	b[0] = 1
	b[1] = byte(len(host))
	copy(b[2:2+len(host)], host)
	binary.BigEndian.PutUint16(b[2+len(host):], port)
	return b
}

func DecodeOpenMeta(b []byte) (string, error) {
	if len(b) < 4 || b[0] != 1 {
		return "", errors.New("invalid open metadata")
	}
	hLen := int(b[1])
	if len(b) < 2+hLen+2 {
		return "", errors.New("truncated open metadata")
	}
	host := string(b[2 : 2+hLen])
	port := binary.BigEndian.Uint16(b[2+hLen : 4+hLen])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

type Server struct {
	cfg        *config.Config
	serverPriv *ecdh.PrivateKey
	shortID    [8]byte
	replay     *auth.ReplayCache
	fallback   *FallbackPool
	probe      TargetProbeResult
	ln         net.Listener
}

func NewServer(cfg *config.Config) (*Server, error) {
	priv, err := config.ParsePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	sid, err := config.ParseShortID(cfg.ShortID)
	if err != nil {
		return nil, err
	}
	dest := cfg.DestAddr
	if dest == "" {
		dest = net.JoinHostPort(cfg.ServerName, "443")
	}
	probe := ProbeTargetTLS(dest, cfg.ServerName)
	return &Server{
		cfg:        cfg,
		serverPriv: priv,
		shortID:    sid,
		replay:     auth.NewReplayCache(auth.DefaultMaxClockSkew * 2),
		fallback:   NewFallbackPool(dest, 4),
		probe:      probe,
	}, nil
}

func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	s.ln = ln
	log.Printf("[LumenTLS][Server] listening on %s (SNI=%s, fallback=%s, ALPN=%s)",
		s.cfg.ListenAddr, s.cfg.ServerName, s.cfg.DestAddr, s.probe.ALPN)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) Addr() net.Addr {
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

func (s *Server) Close() error {
	if s.fallback != nil {
		s.fallback.Close()
	}
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func (s *Server) handleConn(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	rec, err := auth.ReadTLSRecord(conn)
	if err != nil {
		if len(rec) > 0 {
			s.fallback.Splice(conn, rec)
		} else {
			_ = conn.Close()
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	parsed, err := auth.ParseClientHello(rec)
	if err != nil {
		s.fallback.Splice(conn, rec)
		return
	}

	ss, ok := auth.VerifyAuthSessionID(s.serverPriv, parsed, s.shortID, auth.DefaultMaxClockSkew, s.replay, time.Now())
	if !ok {
		log.Printf("[LumenTLS][Fallback] %s unauthorized/replayed ClientHello -> splicing to %s", conn.RemoteAddr(), s.cfg.DestAddr)
		s.fallback.Splice(conn, rec)
		return
	}

	cert, err := auth.GeneratePaddedTempCert(ss, s.cfg.ServerName, s.probe.CertFlightBytes)
	if err != nil {
		_ = conn.Close()
		return
	}

	nextProtos := []string{"h2", "http/1.1"}
	if s.probe.ALPN != "" {
		nextProtos = []string{s.probe.ALPN, "http/1.1"}
	}

	pConn := &prefixConn{
		Conn: conn,
		r:    io.MultiReader(bytes.NewReader(rec), conn),
	}
	tlsConn := tls.Server(pConn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   nextProtos,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}

	log.Printf("[LumenTLS][Server] authenticated tunnel from %s (ALPN=%s)", conn.RemoteAddr(), tlsConn.ConnectionState().NegotiatedProtocol)
	sess := mux.NewSession(tlsConn, false, func(st *mux.Stream, meta []byte) {
		defer st.Close()
		targetAddr, err := DecodeOpenMeta(meta)
		if err != nil {
			return
		}
		remote, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
		if err != nil {
			log.Printf("[LumenTLS][Server] dial %s failed: %v", targetAddr, err)
			return
		}
		defer remote.Close()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64*1024)
			_, _ = io.CopyBuffer(remote, st, buf)
			if tc, ok := remote.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 64*1024)
			_, _ = io.CopyBuffer(st, remote, buf)
			_ = st.Close()
		}()
		wg.Wait()
	})
	_ = sess
}

func FormatHandshakeInfo(cfg *config.Config) string {
	return fmt.Sprintf("Listen=%s SNI=%s Dest=%s ShortID=%s", cfg.ListenAddr, cfg.ServerName, cfg.DestAddr, cfg.ShortID)
}
