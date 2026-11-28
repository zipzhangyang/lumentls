package main

import (
	"archive/zip"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"lumentls/internal/config"
	"lumentls/internal/proxy"
	"lumentls/internal/transport"
)

func main() {
	cfgPath := flag.String("c", "", "path to config.json")
	mode := flag.String("mode", "", "server or client")
	listen := flag.String("l", "", "listen address")
	remote := flag.String("r", "", "remote server address (client)")
	sni := flag.String("sni", "", "target SNI domain")
	dest := flag.String("dest", "", "fallback target host:port (server)")
	priv := flag.String("priv", "", "X25519 private key hex (server)")
	pub := flag.String("pub", "", "X25519 public key hex (client)")
	sid := flag.String("sid", "", "short ID hex")
	fp := flag.String("fp", "", "uTLS fingerprint: chrome, firefox, edge, ios")
	uri := flag.String("uri", "", "lumentls:// share URI (client)")
	dlPort := flag.Int("dlport", 0, "optional HTTP download port for LumenTLS.exe (server)")
	dlDir := flag.String("dldir", "/etc/lumentls", "directory containing LumenTLS.exe")
	keygen := flag.Bool("keygen", false, "generate X25519 keypair and short_id")
	flag.Parse()

	if *keygen {
		pr, pu, err := config.GenerateKeyPair()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("PRIVATE_KEY=%s\nPUBLIC_KEY=%s\nSHORT_ID=%s\n", pr, pu, config.GenerateShortID())
		return
	}

	var cfg *config.Config
	var err error

	if *uri != "" {
		cfg, _, err = config.DecodeShareURI(*uri)
		if err != nil {
			log.Fatalf("invalid uri: %v", err)
		}
	} else if *cfgPath != "" {
		cfg, err = config.LoadFile(*cfgPath)
		if err != nil {
			log.Fatalf("load config failed: %v", err)
		}
	} else if *mode == "server" {
		cfg = config.DefaultServerConfig()
	} else {
		cfg = config.DefaultClientConfig()
	}

	if *mode != "" {
		cfg.Mode = *mode
	}
	if *listen != "" {
		cfg.ListenAddr = *listen
	}
	if *remote != "" {
		cfg.RemoteAddr = *remote
	}
	if *sni != "" {
		cfg.ServerName = *sni
	}
	if *dest != "" {
		cfg.DestAddr = *dest
	}
	if *priv != "" {
		cfg.PrivateKey = *priv
	}
	if *pub != "" {
		cfg.PublicKey = *pub
	}
	if *sid != "" {
		cfg.ShortID = *sid
	}
	if *fp != "" {
		cfg.Fingerprint = *fp
	}
	if *dlPort > 0 {
		cfg.DownloadPort = *dlPort
	}
	if *dlDir != "" {
		cfg.DownloadDir = *dlDir
	}
	cfg.ApplyDefaults()

	if cfg.Mode == "server" {
		runServer(cfg)
		return
	}
	runClient(cfg)
}

func runServer(cfg *config.Config) {
	srv, err := transport.NewServer(cfg)
	if err != nil {
		log.Fatalf("[LumenTLS][Server] init error: %v", err)
	}
	if cfg.DownloadPort > 0 {
		go startDownloadHTTP(cfg)
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil {
			log.Fatalf("[LumenTLS][Server] listen error: %v", err)
		}
	}()

	waitSignal()
	_ = srv.Close()
}

func startDownloadHTTP(cfg *config.Config) {
	exePath := filepath.Join(cfg.DownloadDir, "LumenTLS.exe")
	share := config.EncodeShareURI("<YOUR_SERVER_IP>", 443, cfg.PublicKey, cfg.ServerName, cfg.ShortID, cfg.Fingerprint, "LumenTLS-Node")
	mux := http.NewServeMux()
	mux.HandleFunc("/LumenTLS.exe", func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(exePath); err != nil {
			http.Error(w, "LumenTLS.exe not found on server", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="LumenTLS.exe"`)
		http.ServeFile(w, r, exePath)
	})
	mux.HandleFunc("/LumenTLS.zip", func(w http.ResponseWriter, r *http.Request) {
		f, err := os.Open(exePath)
		if err != nil {
			http.Error(w, "LumenTLS.exe not found on server", http.StatusNotFound)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			http.Error(w, "stat failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="LumenTLS.zip"`)
		zw := zip.NewWriter(w)
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return
		}
		hdr.Name = "LumenTLS.exe"
		hdr.Method = zip.Deflate
		entry, err := zw.CreateHeader(hdr)
		if err != nil {
			return
		}
		_, _ = io.Copy(entry, f)
		_ = zw.Close()
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>LumenTLS 客户端下载</title>
<style>body{font-family:system-ui,sans-serif;max-width:680px;margin:48px auto;padding:0 20px;line-height:1.6}
.btn{display:inline-block;background:#2563eb;color:#fff;padding:12px 24px;border-radius:8px;text-decoration:none;font-weight:600;margin-right:10px}
.btn2{display:inline-block;background:#0f766e;color:#fff;padding:12px 24px;border-radius:8px;text-decoration:none;font-weight:600}
pre{background:#f3f4f6;padding:12px;border-radius:8px;overflow-x:auto}</style></head>
<body><h2>LumenTLS 客户端下载</h2><p><a class="btn" href="/LumenTLS.zip">下载 ZIP 压缩包 (推荐)</a><a class="btn2" href="/LumenTLS.exe">直接下载 LumenTLS.exe</a></p>
<p>下载后打开 LumenTLS.exe，点击“导入链接”粘贴以下节点串（请将 &lt;YOUR_SERVER_IP&gt; 替换为当前服务器公网 IP）：</p>
<pre>%s</pre><p><small>提示：下载完成后建议在服务端脚本菜单关闭下载端口以提升隐蔽性。</small></p></body></html>`, html.EscapeString(share))
	})
	addr := fmt.Sprintf(":%d", cfg.DownloadPort)
	log.Printf("[LumenTLS][HTTP] serving client download at http://0.0.0.0:%d/LumenTLS.exe", cfg.DownloadPort)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Printf("[LumenTLS][HTTP] download server error: %v", err)
	}
}

func runClient(cfg *config.Config) {
	pool := transport.NewClientPool(cfg)
	lp := proxy.NewLocalProxy(cfg.ListenAddr, pool)
	go func() {
		if err := lp.ListenAndServe(); err != nil {
			log.Fatalf("[LumenTLS][Proxy] error: %v", err)
		}
	}()
	waitSignal()
	_ = lp.Close()
	pool.Close()
}

func waitSignal() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
}
