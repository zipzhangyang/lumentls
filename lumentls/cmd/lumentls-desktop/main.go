//go:build windows

package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	webview2 "github.com/jchv/go-webview2"

	"lumentls/internal/config"
	"lumentls/internal/mux"
	"lumentls/internal/proxy"
	"lumentls/internal/transport"
)

//go:embed ui/index.html
var uiHTML string

type Node struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	RemoteAddr  string `json:"remote_addr"`
	ServerName  string `json:"server_name"`
	PublicKey   string `json:"public_key"`
	ShortID     string `json:"short_id"`
	Fingerprint string `json:"fingerprint"`
}

type DesktopStore struct {
	Nodes        []Node `json:"nodes"`
	ActiveID     string `json:"activeId"`
	AutoSysProxy bool   `json:"autoSysProxy"`
	DefaultLocal string `json:"defaultLocal"`
	Theme        string `json:"theme"`
}

type sseBroadcaster struct {
	mu      sync.Mutex
	clients map[chan string]struct{}
}

func newBroadcaster() *sseBroadcaster {
	return &sseBroadcaster{clients: make(map[chan string]struct{})}
}

func (b *sseBroadcaster) send(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	msg := string(raw)
	b.mu.Lock()
	for ch := range b.clients {
		select {
		case ch <- msg:
		default:
		}
	}
	b.mu.Unlock()
}

type logEntry struct {
	Ts  string `json:"ts"`
	Lvl string `json:"lvl"`
	Msg string `json:"msg"`
}

type logWriter struct {
	bc      *sseBroadcaster
	mu      sync.Mutex
	history []logEntry
}

func (w *logWriter) Snapshot() []logEntry {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]logEntry, len(w.history))
	copy(out, w.history)
	return out
}

func (w *logWriter) Write(p []byte) (int, error) {
	// Best-effort write to stderr (fails silently in -H windowsgui builds without a console).
	_, _ = os.Stderr.Write(p)
	lines := strings.Split(strings.TrimRight(string(p), "\r\n"), "\n")
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		lvl := "INFO"
		low := strings.ToLower(line)
		if strings.Contains(low, "error") || strings.Contains(low, "fail") || strings.Contains(line, "失败") {
			lvl = "ERROR"
		} else if strings.Contains(low, "warn") || strings.Contains(line, "超时") {
			lvl = "WARN"
		}
		entry := logEntry{
			Ts:  time.Now().Format("15:04:05"),
			Lvl: lvl,
			Msg: line,
		}
		w.mu.Lock()
		w.history = append(w.history, entry)
		if len(w.history) > 500 {
			w.history = w.history[len(w.history)-500:]
		}
		w.mu.Unlock()

		w.bc.send(map[string]any{
			"type": "log",
			"ts":   entry.Ts,
			"lvl":  entry.Lvl,
			"msg":  entry.Msg,
		})
	}
	return len(p), nil
}

type App struct {
	mu        sync.Mutex
	storePath string
	store     DesktopStore
	latencies map[string]int
	speeds    map[string]float64
	pingSem   chan struct{}
	token     string
	bc        *sseBroadcaster
	logBuf    *logWriter

	pool       *transport.ClientPool
	localProxy *proxy.LocalProxy
}

func newApp() *App {
	dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "LumenTLS")
	_ = os.MkdirAll(dir, 0755)

	tb := make([]byte, 16)
	_, _ = rand.Read(tb)

	bc := newBroadcaster()
	lw := &logWriter{bc: bc}
	a := &App{
		storePath: filepath.Join(dir, "desktop.json"),
		latencies: make(map[string]int),
		speeds:    make(map[string]float64),
		pingSem:   make(chan struct{}, 1),
		token:     hex.EncodeToString(tb),
		bc:        bc,
		logBuf:    lw,
		store: DesktopStore{
			AutoSysProxy: true,
			DefaultLocal: "127.0.0.1:10808",
			Theme:        "system",
		},
	}
	a.load()
	log.SetOutput(lw)
	log.Printf("[LumenTLS][Desktop] LumenTLS v2 客户端已就绪 (本地默认监听: %s, 已加载节点: %d)", a.store.DefaultLocal, len(a.store.Nodes))
	go a.rateLoop()
	return a
}

func (a *App) rateLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	var lastLP *proxy.LocalProxy
	var lastTx, lastRx int64
	for range ticker.C {
		a.mu.Lock()
		lp := a.localProxy
		a.mu.Unlock()
		if lp == nil {
			lastLP = nil
			lastTx, lastRx = 0, 0
			a.bc.send(map[string]any{"type": "rate", "tx": int64(0), "rx": int64(0)})
			continue
		}
		curTx, curRx := lp.Stats()
		if lp != lastLP {
			lastLP = lp
			lastTx, lastRx = curTx, curRx
			a.bc.send(map[string]any{"type": "rate", "tx": int64(0), "rx": int64(0)})
			continue
		}
		txRate := curTx - lastTx
		rxRate := curRx - lastRx
		if txRate < 0 {
			txRate = 0
		}
		if rxRate < 0 {
			rxRate = 0
		}
		lastTx, lastRx = curTx, curRx
		a.bc.send(map[string]any{"type": "rate", "tx": txRate, "rx": rxRate})
	}
}

func (a *App) load() {
	b, err := os.ReadFile(a.storePath)
	if err != nil {
		return
	}
	var s DesktopStore
	if json.Unmarshal(b, &s) == nil {
		if s.DefaultLocal == "" {
			s.DefaultLocal = "127.0.0.1:10808"
		}
		if s.Theme == "" {
			s.Theme = "system"
		}
		s.ActiveID = ""
		a.store = s
	}
}

func (a *App) save() {
	b, _ := json.MarshalIndent(a.store, "", "  ")
	_ = os.WriteFile(a.storePath, b, 0600)
}

func (a *App) disconnectLocked() {
	if a.localProxy != nil {
		_ = a.localProxy.Close()
		a.localProxy = nil
	}
	if a.pool != nil {
		a.pool.Close()
		a.pool = nil
	}
	a.store.ActiveID = ""
	ApplySystemProxy(false, "")
}

func (a *App) connectNode(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.disconnectLocked()

	var target *Node
	for i := range a.store.Nodes {
		if a.store.Nodes[i].ID == id {
			target = &a.store.Nodes[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("node not found")
	}

	cfg := config.DefaultClientConfig()
	cfg.ListenAddr = a.store.DefaultLocal
	cfg.RemoteAddr = target.RemoteAddr
	cfg.ServerName = target.ServerName
	cfg.PublicKey = target.PublicKey
	cfg.ShortID = target.ShortID
	cfg.Fingerprint = target.Fingerprint
	cfg.ApplyDefaults()

	pool := transport.NewClientPool(cfg)
	lp := proxy.NewLocalProxy(cfg.ListenAddr, pool)
	go func() {
		if err := lp.ListenAndServe(); err != nil {
			log.Printf("[LumenTLS][Proxy] stopped: %v", err)
		}
	}()

	a.pool = pool
	a.localProxy = lp
	a.store.ActiveID = id
	if a.store.AutoSysProxy {
		ApplySystemProxy(true, cfg.ListenAddr)
	}
	log.Printf("[LumenTLS][Desktop] 已连接节点 %s (%s)", target.Name, target.RemoteAddr)
	return nil
}

func (a *App) pingNode(n Node) {
	go func() {
		a.pingSem <- struct{}{}
		defer func() { <-a.pingSem }()

		ms := -1
		mbps := 0.0

		cfg := &config.Config{
			Mode:        "client",
			RemoteAddr:  n.RemoteAddr,
			ServerName:  n.ServerName,
			PublicKey:   n.PublicKey,
			ShortID:     n.ShortID,
			Fingerprint: n.Fingerprint,
		}
		cfg.ApplyDefaults()

		sess, err := transport.DialSession(cfg)
		if err != nil {
			log.Printf("[LumenTLS][SpeedTest] 节点 %s 握手失败: %v", n.Name, err)
			a.savePingResult(n.ID, ms, mbps)
			return
		}
		defer func() { _ = sess.Close() }()

		tr := &http.Transport{
			DisableKeepAlives: false,
			ReadBufferSize:    64 * 1024,
			WriteBufferSize:   64 * 1024,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, portStr, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				portNum, err := strconv.Atoi(portStr)
				if err != nil || portNum <= 0 || portNum > 65535 {
					return nil, fmt.Errorf("invalid port: %s", portStr)
				}
				st, err := sess.OpenStream(transport.EncodeOpenMeta(host, uint16(portNum)))
				if err != nil {
					return nil, err
				}
				return &streamConn{Stream: st}, nil
			},
		}
		client := &http.Client{Transport: tr, Timeout: 6 * time.Second}

		// 1. Real end-to-end latency through the LumenTLS tunnel
		latStart := time.Now()
		reqLat, _ := http.NewRequest("GET", "http://cp.cloudflare.com/generate_204", nil)
		respLat, err := client.Do(reqLat)
		if err != nil {
			log.Printf("[LumenTLS][SpeedTest] 节点 %s 延迟测试失败: %v", n.Name, err)
			a.savePingResult(n.ID, ms, mbps)
			return
		}
		_, _ = io.Copy(io.Discard, respLat.Body)
		_ = respLat.Body.Close()
		ms = int(time.Since(latStart).Milliseconds())

		// 2. Real download throughput test (up to 5 MB or 4s)
		dlCtx, cancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
		defer cancel()
		reqDL, _ := http.NewRequestWithContext(dlCtx, "GET", "http://speed.cloudflare.com/__down?bytes=5242880", nil)
		dlStart := time.Now()
		respDL, err := client.Do(reqDL)
		if err == nil {
			buf := make([]byte, 32*1024)
			var total int64
			for {
				nr, rErr := respDL.Body.Read(buf)
				if nr > 0 {
					total += int64(nr)
				}
				if rErr != nil || time.Since(dlStart) >= 4*time.Second {
					break
				}
			}
			_ = respDL.Body.Close()
			elapsed := time.Since(dlStart).Seconds()
			if elapsed > 0 && total > 0 {
				mbps = float64(total) * 8 / elapsed / 1e6
			}
		}

		log.Printf("[LumenTLS][SpeedTest] 节点 %s: 延迟 %d ms, 下载 %.1f Mbps", n.Name, ms, mbps)
		a.savePingResult(n.ID, ms, mbps)
	}()
}

func (a *App) savePingResult(id string, ms int, mbps float64) {
	a.mu.Lock()
	a.latencies[id] = ms
	a.speeds[id] = mbps
	a.mu.Unlock()
	a.bc.send(map[string]any{"type": "ping", "id": id, "ms": ms, "mbps": mbps})
}

type streamConn struct {
	*mux.Stream
}

func (c *streamConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *streamConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *streamConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return nil }

func (a *App) auth(r *http.Request) bool {
	if r.Header.Get("X-Token") == a.token {
		return true
	}
	return r.URL.Query().Get("token") == a.token
}

func (a *App) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		injected := strings.Replace(uiHTML, "window.__TOKEN__ || \"\"", fmt.Sprintf("%q", a.token), 1)
		_, _ = io.WriteString(w, injected)
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nodes":        a.store.Nodes,
			"activeId":     a.store.ActiveID,
			"autoSysProxy": a.store.AutoSysProxy,
			"defaultLocal": a.store.DefaultLocal,
			"theme":        a.store.Theme,
			"latencies":    a.latencies,
			"speeds":       a.speeds,
			"logs":         a.logBuf.Snapshot(),
		})
	})
	mux.HandleFunc("/api/nodes", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		var n Node
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if n.Name == "" {
			n.Name = n.RemoteAddr
		}
		if n.ServerName == "" {
			n.ServerName = "learn.microsoft.com"
		}
		if n.Fingerprint == "" {
			n.Fingerprint = "chrome"
		}
		a.mu.Lock()
		if n.ID == "" {
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			n.ID = hex.EncodeToString(b)
			a.store.Nodes = append(a.store.Nodes, n)
		} else {
			for i := range a.store.Nodes {
				if a.store.Nodes[i].ID == n.ID {
					a.store.Nodes[i] = n
					break
				}
			}
		}
		a.save()
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/nodes/delete", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		if a.store.ActiveID == req.ID {
			a.disconnectLocked()
		}
		kept := a.store.Nodes[:0]
		for _, n := range a.store.Nodes {
			if n.ID != req.ID {
				kept = append(kept, n)
			}
		}
		a.store.Nodes = kept
		a.save()
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/import", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		var req struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		added := 0
		a.mu.Lock()
		for _, line := range strings.Split(req.Text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "lumentls://") {
				continue
			}
			cfg, name, err := config.DecodeShareURI(line)
			if err != nil {
				log.Printf("[LumenTLS][Import] error: %v", err)
				continue
			}
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			a.store.Nodes = append(a.store.Nodes, Node{
				ID:          hex.EncodeToString(b),
				Name:        name,
				RemoteAddr:  cfg.RemoteAddr,
				ServerName:  cfg.ServerName,
				PublicKey:   cfg.PublicKey,
				ShortID:     cfg.ShortID,
				Fingerprint: cfg.Fingerprint,
			})
			added++
		}
		a.save()
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"added": added})
	})
	mux.HandleFunc("/api/share", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		id := r.URL.Query().Get("id")
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, n := range a.store.Nodes {
			if n.ID == id {
				host, portStr, _ := net.SplitHostPort(n.RemoteAddr)
				port := 443
				_, _ = fmt.Sscanf(portStr, "%d", &port)
				uri := config.EncodeShareURI(host, port, n.PublicKey, n.ServerName, n.ShortID, n.Fingerprint, n.Name)
				_ = json.NewEncoder(w).Encode(map[string]string{"uri": uri})
				return
			}
		}
		http.Error(w, "not found", 404)
	})
	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := a.connectNode(req.ID); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		a.mu.Lock()
		a.disconnectLocked()
		a.mu.Unlock()
		log.Printf("[LumenTLS][Desktop] 已断开连接")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		for _, n := range a.store.Nodes {
			if req.ID == "" || n.ID == req.ID {
				a.pingNode(n)
			}
		}
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		var req struct {
			AutoSysProxy *bool   `json:"autoSysProxy"`
			DefaultLocal *string `json:"defaultLocal"`
			Theme        *string `json:"theme"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		if req.AutoSysProxy != nil {
			a.store.AutoSysProxy = *req.AutoSysProxy
			if a.store.ActiveID != "" {
				ApplySystemProxy(a.store.AutoSysProxy, a.store.DefaultLocal)
			}
		}
		if req.DefaultLocal != nil && strings.TrimSpace(*req.DefaultLocal) != "" {
			a.store.DefaultLocal = strings.TrimSpace(*req.DefaultLocal)
		}
		if req.Theme != nil {
			a.store.Theme = *req.Theme
		}
		a.save()
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		if !a.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		flusher, ok := w.(http.Flusher)
		if !ok {
			return
		}
		_, _ = fmt.Fprintf(w, ": connected\n\n")
		flusher.Flush()
		ch := make(chan string, 128)
		a.bc.mu.Lock()
		a.bc.clients[ch] = struct{}{}
		a.bc.mu.Unlock()
		defer func() {
			a.bc.mu.Lock()
			delete(a.bc.clients, ch)
			a.bc.mu.Unlock()
		}()
		for {
			select {
			case msg := <-ch:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", msg)
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	return mux
}

func main() {
	app := newApp()
	defer func() {
		app.mu.Lock()
		app.disconnectLocked()
		app.mu.Unlock()
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		_ = http.Serve(ln, app.handler())
	}()

	url := "http://" + ln.Addr().String() + "/"
	dataPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "LumenTLS", "WebView2")
	_ = os.MkdirAll(dataPath, 0755)

	var w webview2.WebView
	func() {
		defer func() { _ = recover() }()
		w = webview2.NewWithOptions(webview2.WebViewOptions{
			Debug:     false,
			AutoFocus: true,
			DataPath:  dataPath,
			WindowOptions: webview2.WindowOptions{
				Title:  "LumenTLS v2",
				Width:  1040,
				Height: 700,
				Center: true,
			},
		})
	}()
	if w != nil {
		defer w.Destroy()
		w.Navigate(url)
		w.Run()
		return
	}

	// Fallback to Microsoft Edge --app mode if WebView2 Runtime is unavailable.
	cmd := exec.Command("msedge.exe", "--app="+url)
	if err := cmd.Run(); err != nil {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		select {}
	}
}
