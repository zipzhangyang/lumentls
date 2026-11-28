package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"lumentls/internal/mux"
)

type StreamOpener interface {
	OpenStream(host string, port uint16) (*mux.Stream, error)
}

type LocalProxy struct {
	listenAddr string
	opener     StreamOpener
	ln         net.Listener
	txBytes    atomic.Int64
	rxBytes    atomic.Int64
}

func (lp *LocalProxy) Stats() (tx, rx int64) {
	return lp.txBytes.Load(), lp.rxBytes.Load()
}

func NewLocalProxy(listenAddr string, opener StreamOpener) *LocalProxy {
	return &LocalProxy{
		listenAddr: listenAddr,
		opener:     opener,
	}
}

func (lp *LocalProxy) ListenAndServe() error {
	ln, err := net.Listen("tcp", lp.listenAddr)
	if err != nil {
		return err
	}
	lp.ln = ln
	log.Printf("[LumenTLS][Proxy] HTTP + SOCKS5 listening on %s", lp.listenAddr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go lp.handleConn(conn)
	}
}

func (lp *LocalProxy) Addr() net.Addr {
	if lp.ln == nil {
		return nil
	}
	return lp.ln.Addr()
}

func (lp *LocalProxy) Close() error {
	if lp.ln != nil {
		return lp.ln.Close()
	}
	return nil
}

func (lp *LocalProxy) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		lp.handleSOCKS5(conn, br)
		return
	}
	lp.handleHTTP(conn, br)
}

func (lp *LocalProxy) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00})

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	if req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)

	st, err := lp.opener.OpenStream(host, port)
	if err != nil {
		log.Printf("[LumenTLS][Proxy] SOCKS5 -> %s:%d failed: %v", host, port, err)
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer st.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	lp.pipeConns(conn, br, st, fmt.Sprintf("SOCKS5 %s:%d", host, port))
}

func (lp *LocalProxy) handleHTTP(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		p, _ := strconv.Atoi(portStr)
		st, err := lp.opener.OpenStream(host, uint16(p))
		if err != nil {
			log.Printf("[LumenTLS][Proxy] CONNECT %s:%d failed: %v", host, p, err)
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer st.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		lp.pipeConns(conn, br, st, fmt.Sprintf("HTTPS %s:%d", host, p))
		return
	}

	host := req.URL.Hostname()
	portStr := req.URL.Port()
	if portStr == "" {
		portStr = "80"
	}
	p, _ := strconv.Atoi(portStr)
	st, err := lp.opener.OpenStream(host, uint16(p))
	if err != nil {
		log.Printf("[LumenTLS][Proxy] HTTP -> %s:%d failed: %v", host, p, err)
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer st.Close()
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	if err := req.Write(st); err != nil {
		return
	}
	lp.pipeConns(conn, br, st, fmt.Sprintf("HTTP %s:%d", host, p))
}

type countingWriter struct {
	w       io.Writer
	connCnt *atomic.Int64
	totCnt  *atomic.Int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		cw.connCnt.Add(int64(n))
		cw.totCnt.Add(int64(n))
	}
	return n, err
}

func fmtBytes(b int64) string {
	switch {
	case b < 1024:
		return fmt.Sprintf("%d B", b)
	case b < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%.2f MB", float64(b)/(1024*1024))
	}
}

func (lp *LocalProxy) pipeConns(local net.Conn, br *bufio.Reader, st *mux.Stream, label string) {
	start := time.Now()
	log.Printf("[LumenTLS][Traffic] -> %s", label)
	var connTx, connRx atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cw := &countingWriter{w: st, connCnt: &connTx, totCnt: &lp.txBytes}
		if br.Buffered() > 0 {
			buf := make([]byte, br.Buffered())
			n, _ := br.Read(buf)
			if n > 0 {
				_, _ = cw.Write(buf[:n])
			}
		}
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(cw, local, buf)
		_ = st.Close()
	}()
	go func() {
		defer wg.Done()
		cw := &countingWriter{w: local, connCnt: &connRx, totCnt: &lp.rxBytes}
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(cw, st, buf)
		if tc, ok := local.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	log.Printf("[LumenTLS][Traffic] <- %s | ↑%s ↓%s (%dms)", label, fmtBytes(connTx.Load()), fmtBytes(connRx.Load()), time.Since(start).Milliseconds())
}
