package config

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Mode          string `json:"mode"`                      // "server" or "client"
	ListenAddr    string `json:"listen_addr"`               // server ":443" or client "127.0.0.1:10808"
	RemoteAddr    string `json:"remote_addr,omitempty"`     // client: "host:443"
	ServerName    string `json:"server_name"`               // SNI, e.g., "learn.microsoft.com"
	DestAddr      string `json:"dest_addr,omitempty"`       // server fallback target, e.g., "learn.microsoft.com:443"
	PrivateKey    string `json:"private_key,omitempty"`     // server hex-encoded 32B X25519 private key
	PublicKey     string `json:"public_key,omitempty"`      // client hex-encoded 32B X25519 public key
	ShortID       string `json:"short_id"`                  // up to 16 hex chars (8 bytes)
	Fingerprint   string `json:"fingerprint,omitempty"`     // "chrome" (default), "firefox", "edge", "ios"
	PoolSize      int    `json:"pool_size,omitempty"`       // client outer TLS connection pool size (default 3)
	MaxConnAgeSec int    `json:"max_conn_age_sec,omitempty"` // rotate outer TLS conn after N seconds (default 480)
	MaxConnMB     int    `json:"max_conn_mb,omitempty"`     // rotate outer TLS conn after N MB (default 64)
	DownloadPort  int    `json:"download_port,omitempty"`   // server optional HTTP download port (0 = disabled)
	DownloadDir   string `json:"download_dir,omitempty"`    // server optional directory holding LumenTLS.exe
}

func DefaultServerConfig() *Config {
	priv, pub, _ := GenerateKeyPair()
	sid := GenerateShortID()
	return &Config{
		Mode:         "server",
		ListenAddr:   ":443",
		ServerName:   "learn.microsoft.com",
		DestAddr:     "learn.microsoft.com:443",
		PrivateKey:   priv,
		PublicKey:    pub,
		ShortID:      sid,
		DownloadPort: 0,
		DownloadDir:  "/etc/lumentls",
	}
}

func DefaultClientConfig() *Config {
	return &Config{
		Mode:          "client",
		ListenAddr:    "127.0.0.1:10808",
		ServerName:    "learn.microsoft.com",
		Fingerprint:   "chrome",
		PoolSize:      3,
		MaxConnAgeSec: 480,
		MaxConnMB:     64,
	}
}

func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}

func SaveFile(path string, cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

func (c *Config) ApplyDefaults() {
	if c.ServerName == "" {
		c.ServerName = "learn.microsoft.com"
	}
	if c.DestAddr == "" && c.ServerName != "" {
		c.DestAddr = net.JoinHostPort(c.ServerName, "443")
	}
	if c.Fingerprint == "" {
		c.Fingerprint = "chrome"
	}
	if c.PoolSize <= 0 {
		c.PoolSize = 3
	}
	if c.MaxConnAgeSec <= 0 {
		c.MaxConnAgeSec = 480
	}
	if c.MaxConnMB <= 0 {
		c.MaxConnMB = 64
	}
	if c.Mode == "client" && c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:10808"
	}
	if c.Mode == "server" && c.ListenAddr == "" {
		c.ListenAddr = ":443"
	}
}

func GenerateKeyPair() (privHex, pubHex string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(priv.Bytes()), hex.EncodeToString(priv.PublicKey().Bytes()), nil
}

func GenerateShortID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func ParsePrivateKey(privHex string) (*ecdh.PrivateKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(privHex))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid X25519 private key")
	}
	return ecdh.X25519().NewPrivateKey(b)
}

func ParsePublicKey(pubHex string) (*ecdh.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid X25519 public key")
	}
	return ecdh.X25519().NewPublicKey(b)
}

func ParseShortID(sidHex string) ([8]byte, error) {
	var out [8]byte
	s := strings.TrimSpace(sidHex)
	if len(s) == 0 || len(s) > 16 || len(s)%2 != 0 {
		return out, fmt.Errorf("invalid short_id length")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

// EncodeShareURI formats a lumentls:// share link.
func EncodeShareURI(host string, port int, pubHex, sni, shortID, fp, name string) string {
	if fp == "" {
		fp = "chrome"
	}
	if name == "" {
		name = "LumenTLS-" + host
	}
	u := &url.URL{
		Scheme:   "lumentls",
		User:     url.User(pubHex),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		Fragment: name,
	}
	q := u.Query()
	q.Set("sni", sni)
	q.Set("sid", shortID)
	q.Set("fp", fp)
	u.RawQuery = q.Encode()
	return u.String()
}

// DecodeShareURI parses a lumentls:// share link into a client Config and display name.
func DecodeShareURI(raw string) (*Config, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, "", err
	}
	if u.Scheme != "lumentls" {
		return nil, "", fmt.Errorf("invalid scheme %q", u.Scheme)
	}
	pub := u.User.Username()
	if _, err := ParsePublicKey(pub); err != nil {
		return nil, "", fmt.Errorf("invalid public key in URI: %w", err)
	}
	if u.Host == "" {
		return nil, "", fmt.Errorf("missing host:port")
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = "learn.microsoft.com"
	}
	sid := q.Get("sid")
	if _, err := ParseShortID(sid); err != nil {
		return nil, "", fmt.Errorf("invalid short_id in URI: %w", err)
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = "chrome"
	}
	name := u.Fragment
	if name == "" {
		name = u.Host
	}
	cfg := DefaultClientConfig()
	cfg.RemoteAddr = u.Host
	cfg.PublicKey = pub
	cfg.ServerName = sni
	cfg.ShortID = sid
	cfg.Fingerprint = fp
	return cfg, name, nil
}
