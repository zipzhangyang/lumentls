package transport_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"lumentls/internal/config"
	"lumentls/internal/proxy"
	"lumentls/internal/transport"
)

type wireEvent struct {
	Dir     string
	Offset  time.Duration
	Len     int
	RecType string
	Preview string
}

type wireTap struct {
	mu     sync.Mutex
	start  time.Time
	events []wireEvent
	ln     net.Listener
	target string
}

func newWireTap(target string) (*wireTap, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	wt := &wireTap{start: time.Now(), ln: ln, target: target}
	go wt.serve()
	return wt, nil
}

func (wt *wireTap) Addr() string { return wt.ln.Addr().String() }
func (wt *wireTap) Close()       { _ = wt.ln.Close() }

func (wt *wireTap) Reset() {
	wt.mu.Lock()
	wt.start = time.Now()
	wt.events = nil
	wt.mu.Unlock()
}

func (wt *wireTap) Events() []wireEvent {
	wt.mu.Lock()
	defer wt.mu.Unlock()
	return append([]wireEvent(nil), wt.events...)
}

func classifyTLSRecords(b []byte) string {
	var out string
	pos := 0
	for pos+5 <= len(b) {
		ct := b[pos]
		rLen := int(binary.BigEndian.Uint16(b[pos+3 : pos+5]))
		name := fmt.Sprintf("0x%02x", ct)
		switch ct {
		case 0x14:
			name = "CCS"
		case 0x16:
			name = "Handshake"
		case 0x17:
			name = "AppData"
		case 0x15:
			name = "Alert"
		}
		if out != "" {
			out += "+"
		}
		out += fmt.Sprintf("%s(%dB)", name, rLen)
		pos += 5 + rLen
		if rLen <= 0 {
			break
		}
	}
	if out == "" {
		return "Raw/Fragment"
	}
	return out
}

func (wt *wireTap) record(dir string, b []byte) {
	n := len(b)
	if n > 24 {
		n = 24
	}
	ev := wireEvent{
		Dir:     dir,
		Offset:  time.Since(wt.start).Round(time.Millisecond),
		Len:     len(b),
		RecType: classifyTLSRecords(b),
		Preview: hex.EncodeToString(b[:n]),
	}
	wt.mu.Lock()
	wt.events = append(wt.events, ev)
	wt.mu.Unlock()
}

func (wt *wireTap) serve() {
	for {
		c, err := wt.ln.Accept()
		if err != nil {
			return
		}
		go func(client net.Conn) {
			defer client.Close()
			srv, err := net.Dial("tcp", wt.target)
			if err != nil {
				return
			}
			defer srv.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				buf := make([]byte, 32768)
				for {
					n, err := client.Read(buf)
					if n > 0 {
						wt.record("C->S", buf[:n])
						if _, werr := srv.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 32768)
				for {
					n, err := srv.Read(buf)
					if n > 0 {
						wt.record("S->C", buf[:n])
						if _, werr := client.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
			wg.Wait()
		}(c)
	}
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, v := range b {
		counts[v]++
	}
	var ent float64
	n := float64(len(b))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func startRealisticBigTechServer(t *testing.T, cn string) *httptest.Server {
	t.Helper()
	// Build a realistic 2-cert chain (~2800 bytes total) similar to Microsoft/Apple.
	caPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "Microsoft Azure RSA/ECDSA TLS Issuing CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)

	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	leafTmpl := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn, "*.learn.microsoft.com", "*.docs.microsoft.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafPriv.PublicKey, caPriv)
	cert := tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafPriv}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "<html><body>Microsoft Learn Official Page</body></html>")
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	return srv
}

func TestWireTrafficAudit(t *testing.T) {
	// 1. Mock big-tech fallback HTTPS server & inner HTTPS target site (TLS-in-TLS!)
	fallbackSite := startRealisticBigTechServer(t, "learn.microsoft.com")
	defer fallbackSite.Close()

	innerHTTPS := startRealisticBigTechServer(t, "api.github.com")
	defer innerHTTPS.Close()

	// 2. Start LumenTLS Server
	priv, pub, _ := config.GenerateKeyPair()
	sid := config.GenerateShortID()
	srvCfg := &config.Config{
		Mode:       "server",
		ListenAddr: "127.0.0.1:0",
		ServerName: "learn.microsoft.com",
		DestAddr:   fallbackSite.Listener.Addr().String(),
		PrivateKey: priv,
		PublicKey:  pub,
		ShortID:    sid,
	}
	srv, err := transport.NewServer(srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Close()
	waitListen(t, func() net.Addr { return srv.Addr() })

	// 3. Put a WireTap between clients and LumenTLS Server
	tap, err := newWireTap(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Close()

	// 4. Capture 1: Unauthorized Active Probe (GFW probing the server)
	tap.Reset()
	probeClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "learn.microsoft.com", InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	r1, err := probeClient.Get("https://" + tap.Addr() + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(r1.Body)
	r1.Body.Close()
	probeEvents := tap.Events()

	// 5. Capture 2: LumenTLS Client opening tunnel & fetching an inner HTTPS page (TLS-in-TLS!)
	tap.Reset()
	cliCfg := &config.Config{
		Mode:          "client",
		ListenAddr:    "127.0.0.1:0",
		RemoteAddr:    tap.Addr(),
		ServerName:    "learn.microsoft.com",
		PublicKey:     pub,
		ShortID:       sid,
		Fingerprint:   "chrome",
		PoolSize:      1,
		MaxConnAgeSec: 300,
		MaxConnMB:     32,
	}
	pool := transport.NewClientPool(cliCfg)
	defer pool.Close()

	lp := proxy.NewLocalProxy("127.0.0.1:0", pool)
	go func() { _ = lp.ListenAndServe() }()
	defer lp.Close()
	waitListen(t, func() net.Addr { return lp.Addr() })

	proxyURL, _ := url.Parse("http://" + lp.Addr().String())
	proxiedClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 10 * time.Second,
	}
	r2, err := proxiedClient.Get(innerHTTPS.URL + "/repos")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(r2.Body)
	r2.Body.Close()
	time.Sleep(50 * time.Millisecond)
	lumenEvents := tap.Events()

	t.Logf("\n=== [抓包 1] 主动探测回落真实大厂流量 (共 %d 个 TCP 分段) ===", len(probeEvents))
	for i, e := range probeEvents {
		t.Logf("  #%02d %s +%4s len=%-5d [%s] hex=%s...", i+1, e.Dir, e.Offset, e.Len, e.RecType, e.Preview)
	}

	t.Logf("\n=== [抓包 2] LumenTLS v2 代理内层 HTTPS (TLS-in-TLS) 流量 (共 %d 个 TCP 分段) ===", len(lumenEvents))
	for i, e := range lumenEvents {
		t.Logf("  #%02d %s +%4s len=%-5d [%s] hex=%s...", i+1, e.Dir, e.Offset, e.Len, e.RecType, e.Preview)
	}
	if len(lumenEvents) > 0 {
		chHex, _ := hex.DecodeString(lumenEvents[0].Preview)
		_ = chHex
	}
}
