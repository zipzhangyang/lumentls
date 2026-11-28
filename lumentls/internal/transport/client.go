package transport

import (
	"crypto/ecdh"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"lumentls/internal/auth"
	"lumentls/internal/config"
	"lumentls/internal/mux"
)

func selectClientHelloID(fp string) utls.ClientHelloID {
	switch fp {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "ios":
		return utls.HelloIOS_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

func pickEphemeralX25519(uConn *utls.UConn) (*ecdh.PrivateKey, error) {
	keys := uConn.HandshakeState.State13.KeyShareKeys
	if keys == nil {
		return nil, errors.New("missing TLS 1.3 KeyShareKeys")
	}
	for _, ks := range uConn.HandshakeState.Hello.KeyShares {
		if uint16(ks.Group) == auth.GroupX25519 && keys.Ecdhe != nil {
			return keys.Ecdhe, nil
		}
	}
	for _, ks := range uConn.HandshakeState.Hello.KeyShares {
		if uint16(ks.Group) == auth.GroupX25519MLKEM768 && keys.MlkemEcdhe != nil {
			return keys.MlkemEcdhe, nil
		}
	}
	if keys.Ecdhe != nil {
		return keys.Ecdhe, nil
	}
	if keys.MlkemEcdhe != nil {
		return keys.MlkemEcdhe, nil
	}
	return nil, errors.New("no X25519 ephemeral key in ClientHello")
}

// DialSession establishes a single authenticated uTLS 1.3 + MuxSession tunnel.
func DialSession(cfg *config.Config) (*mux.Session, error) {
	serverPub, err := config.ParsePublicKey(cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	shortID, err := config.ParseShortID(cfg.ShortID)
	if err != nil {
		return nil, err
	}

	tcpConn, err := net.DialTimeout("tcp", cfg.RemoteAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}

	var sharedSecret []byte
	uCfg := &utls.Config{
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
	}
	uCfg.VerifyConnection = func(cs utls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no server certificate")
		}
		raw := make([][]byte, len(cs.PeerCertificates))
		for i, c := range cs.PeerCertificates {
			raw[i] = c.Raw
		}
		return auth.VerifyTempCert(raw, sharedSecret)
	}

	uConn := utls.UClient(tcpConn, uCfg, selectClientHelloID(cfg.Fingerprint))
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	ephPriv, err := pickEphemeralX25519(uConn)
	if err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	sid, ss, err := auth.BuildAuthSessionID(serverPub, ephPriv, uConn.HandshakeState.Hello.Random, shortID, time.Now())
	if err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	sharedSecret = ss

	uConn.HandshakeState.Hello.SessionId = sid[:]
	if err := uConn.MarshalClientHello(); err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	if err := uConn.Handshake(); err != nil {
		_ = uConn.Close()
		return nil, err
	}
	return mux.NewSession(uConn, true, nil), nil
}

// ClientPool manages a pool of short-lived outer TLS 1.3 connections that rotate
// smoothly based on age and transferred bytes to mimic normal browser traffic.
type ClientPool struct {
	cfg        *config.Config
	mu         sync.Mutex
	sessions   []*mux.Session
	rr         atomic.Uint64
	maxAge     time.Duration
	maxBytes   int64
	closed     atomic.Bool
}

func NewClientPool(cfg *config.Config) *ClientPool {
	cfg.ApplyDefaults()
	p := &ClientPool{
		cfg:      cfg,
		maxAge:   time.Duration(cfg.MaxConnAgeSec) * time.Second,
		maxBytes: int64(cfg.MaxConnMB) * 1024 * 1024,
	}
	go p.reapLoop()
	return p
}

func (p *ClientPool) reapLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if p.closed.Load() {
			return
		}
		p.mu.Lock()
		var kept []*mux.Session
		for _, s := range p.sessions {
			if s.IsClosed() || s.Age() > p.maxAge || s.TotalBytes() > p.maxBytes {
				go func(old *mux.Session) {
					// Drain active streams gracefully instead of killing in-flight downloads.
					for !old.IsClosed() && old.ActiveStreams() > 0 {
						time.Sleep(2 * time.Second)
					}
					_ = old.Close()
				}(s)
				continue
			}
			kept = append(kept, s)
		}
		p.sessions = kept
		p.mu.Unlock()
	}
}

func (p *ClientPool) OpenStream(host string, port uint16) (*mux.Stream, error) {
	if p.closed.Load() {
		return nil, net.ErrClosed
	}
	sess, err := p.pickSession()
	if err != nil {
		return nil, err
	}
	st, err := sess.OpenStream(EncodeOpenMeta(host, port))
	if err != nil {
		// Retry once on a fresh session
		sess, err = p.dialAndAdd()
		if err != nil {
			return nil, err
		}
		return sess.OpenStream(EncodeOpenMeta(host, port))
	}
	return st, nil
}

func (p *ClientPool) pickSession() (*mux.Session, error) {
	p.mu.Lock()
	var healthy []*mux.Session
	for _, s := range p.sessions {
		if !s.IsClosed() && s.Age() <= p.maxAge && s.TotalBytes() <= p.maxBytes {
			healthy = append(healthy, s)
		}
	}
	p.sessions = healthy
	if len(healthy) >= p.cfg.PoolSize {
		idx := p.rr.Add(1) % uint64(len(healthy))
		s := healthy[idx]
		p.mu.Unlock()
		return s, nil
	}
	p.mu.Unlock()

	return p.dialAndAdd()
}

func (p *ClientPool) dialAndAdd() (*mux.Session, error) {
	s, err := DialSession(p.cfg)
	if err != nil {
		return nil, err
	}
	log.Printf("[LumenTLS][Client] established short-lived uTLS tunnel -> %s (SNI=%s)", p.cfg.RemoteAddr, p.cfg.ServerName)
	p.mu.Lock()
	p.sessions = append(p.sessions, s)
	p.mu.Unlock()
	return s, nil
}

func (p *ClientPool) Close() {
	p.closed.Store(true)
	p.mu.Lock()
	for _, s := range p.sessions {
		_ = s.Close()
	}
	p.sessions = nil
	p.mu.Unlock()
}
