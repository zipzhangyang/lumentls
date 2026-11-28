package transport_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"lumentls/internal/auth"
	"lumentls/internal/config"
	"lumentls/internal/mux"
	"lumentls/internal/proxy"
	"lumentls/internal/transport"
)

func TestShareURIRoundTrip(t *testing.T) {
	_, pub, err := config.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sid := config.GenerateShortID()
	uri := config.EncodeShareURI("1.2.3.4", 443, pub, "learn.microsoft.com", sid, "chrome", "US-Node-1")
	cfg, name, err := config.DecodeShareURI(uri)
	if err != nil {
		t.Fatalf("DecodeShareURI failed: %v", err)
	}
	if name != "US-Node-1" || cfg.RemoteAddr != "1.2.3.4:443" || cfg.PublicKey != pub || cfg.ShortID != sid || cfg.ServerName != "learn.microsoft.com" {
		t.Fatalf("unexpected decoded config: %+v name=%s", cfg, name)
	}
}

func TestReplayCacheRejectsDuplicateSessionID(t *testing.T) {
	privHex, pubHex, err := config.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, _ := config.ParsePrivateKey(privHex)
	serverPub, _ := config.ParsePublicKey(pubHex)
	clientEph, _ := config.ParsePrivateKey(privHex) // any valid X25519 key works for test
	sid, _ := config.ParseShortID("a1b2c3d4e5f60708")

	random := make([]byte, 32)
	_, _ = rand.Read(random)
	now := time.Now()

	authSID, ss1, err := auth.BuildAuthSessionID(serverPub, clientEph, random, sid, now)
	if err != nil {
		t.Fatal(err)
	}
	parsed := &auth.ParsedClientHello{
		SessionID: authSID[:],
		X25519Pub: clientEph.PublicKey().Bytes(),
	}
	copy(parsed.Random[:], random)

	rc := auth.NewReplayCache(2 * time.Minute)
	ss2, ok := auth.VerifyAuthSessionID(serverPriv, parsed, sid, time.Minute, rc, now)
	if !ok || !bytes.Equal(ss1, ss2) {
		t.Fatalf("expected first verification to pass")
	}
	// Replay exact same ClientHello
	if _, ok2 := auth.VerifyAuthSessionID(serverPriv, parsed, sid, time.Minute, rc, now); ok2 {
		t.Fatalf("expected replayed SessionID to be rejected")
	}
}

func TestFirst8RoundsPaddingAndEndToEndProxy(t *testing.T) {
	// 1. Start mock target HTTP site behind proxy
	targetSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "HELLO_LUMENTLS_%s", r.URL.Path)
	}))
	defer targetSite.Close()

	// 2. Start mock big-tech HTTPS fallback server
	fallbackSite := startMockTLS13Server(t, "learn.microsoft.com", "REAL_MICROSOFT_FALLBACK")
	defer fallbackSite.Close()

	// 3. Configure & start LumenTLS Server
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

	// 4. Test active probe (regular TLS client without auth) -> must transparently reach fallbackSite!
	probeClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "learn.microsoft.com",
				InsecureSkipVerify: true,
			},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := probeClient.Get("https://" + srv.Addr().String() + "/test")
	if err != nil {
		t.Fatalf("active probe fallback failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "REAL_MICROSOFT_FALLBACK" {
		t.Fatalf("expected REAL_MICROSOFT_FALLBACK, got %q", string(body))
	}

	// 5. Start LumenTLS ClientPool + LocalProxy
	cliCfg := &config.Config{
		Mode:          "client",
		ListenAddr:    "127.0.0.1:0",
		RemoteAddr:    srv.Addr().String(),
		ServerName:    "learn.microsoft.com",
		PublicKey:     pub,
		ShortID:       sid,
		Fingerprint:   "chrome",
		PoolSize:      2,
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
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   10 * time.Second,
	}

	for i := 0; i < 3; i++ {
		r, err := proxiedClient.Get(fmt.Sprintf("%s/item/%d", targetSite.URL, i))
		if err != nil {
			t.Fatalf("proxied HTTP request %d failed: %v", i, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		want := fmt.Sprintf("HELLO_LUMENTLS_/item/%d", i)
		if string(b) != want {
			t.Fatalf("got %q, want %q", string(b), want)
		}
	}
}

func TestMuxFirst8RoundsPaddingBehavior(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var padCount int
	var nonZeroAfter8 int
	done := make(chan struct{})
	go func() {
		defer close(done)
		round := 0
		for {
			f, padLen, err := mux.ReadFrame(c2)
			if err != nil {
				return
			}
			if f.Cmd == mux.CmdData {
				round++
				if round <= mux.FirstPaddingRounds && padLen > 0 {
					padCount++
				} else if round > mux.FirstPaddingRounds && padLen > 0 {
					nonZeroAfter8++
				}
				if round == 10 {
					return
				}
			}
		}
	}()

	s := mux.NewSession(c1, true, nil)
	st, err := s.OpenStream([]byte("meta"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if _, err := st.Write([]byte("small-payload")); err != nil {
			t.Fatal(err)
		}
	}
	<-done
	if padCount != mux.FirstPaddingRounds {
		t.Fatalf("expected %d padded rounds, got %d", mux.FirstPaddingRounds, padCount)
	}
	if nonZeroAfter8 != 0 {
		t.Fatalf("expected 0 padded rounds after round 8, got %d", nonZeroAfter8)
	}
}

func waitListen(t *testing.T, fn func() net.Addr) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if fn() != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("listener did not start in time")
}

func startMockTLS13Server(t *testing.T, cn, body string) *httptest.Server {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	return srv
}
