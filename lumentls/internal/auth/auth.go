package auth

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	GroupX25519          uint16 = 0x001d
	GroupX25519MLKEM768  uint16 = 0x11ec
	ExtKeyShare          uint16 = 0x0033
	ExtALPN              uint16 = 0x0010
	DefaultMaxClockSkew         = 120 * time.Second
)

var (
	oidProof   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59999, 1}
	oidPadding = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59999, 2}
)

type ParsedClientHello struct {
	Raw            []byte
	Random         [32]byte
	SessionID      []byte
	X25519Pub      []byte // 32 bytes if present
	ALPN           []string
}

// ParseClientHello parses a raw TLS ClientHello record (5-byte record header + handshake message).
func ParseClientHello(record []byte) (*ParsedClientHello, error) {
	if len(record) < 5+4+2+32+1 {
		return nil, errors.New("record too short")
	}
	if record[0] != 0x16 {
		return nil, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if len(record) < 5+recLen {
		return nil, errors.New("incomplete TLS record")
	}
	hs := record[5 : 5+recLen]
	if len(hs) < 4 || hs[0] != 0x01 {
		return nil, errors.New("not a ClientHello")
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen || hsLen < 2+32+1 {
		return nil, errors.New("truncated ClientHello")
	}
	body := hs[4 : 4+hsLen]
	pos := 2 // skip legacy_version

	out := &ParsedClientHello{Raw: record}
	copy(out.Random[:], body[pos:pos+32])
	pos += 32

	if pos >= len(body) {
		return nil, errors.New("missing session_id")
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return nil, errors.New("truncated session_id")
	}
	out.SessionID = append([]byte(nil), body[pos:pos+sidLen]...)
	pos += sidLen

	// CipherSuites
	if pos+2 > len(body) {
		return nil, errors.New("missing cipher_suites")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(body) {
		return nil, errors.New("missing compression_methods")
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return out, nil
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(body) {
		return nil, errors.New("truncated extensions")
	}
	exts := body[pos : pos+extTotalLen]

	var x25519Key []byte
	var mlkemX25519Key []byte

	ep := 0
	for ep+4 <= len(exts) {
		extType := binary.BigEndian.Uint16(exts[ep : ep+2])
		extLen := int(binary.BigEndian.Uint16(exts[ep+2 : ep+4]))
		ep += 4
		if ep+extLen > len(exts) {
			break
		}
		extData := exts[ep : ep+extLen]
		ep += extLen

		switch extType {
		case ExtKeyShare:
			if len(extData) < 2 {
				continue
			}
			ksLen := int(binary.BigEndian.Uint16(extData[0:2]))
			kp := 2
			for kp+4 <= 2+ksLen && kp+4 <= len(extData) {
				group := binary.BigEndian.Uint16(extData[kp : kp+2])
				kLen := int(binary.BigEndian.Uint16(extData[kp+2 : kp+4]))
				kp += 4
				if kp+kLen > len(extData) {
					break
				}
				kData := extData[kp : kp+kLen]
				kp += kLen
				if group == GroupX25519 && len(kData) == 32 {
					x25519Key = append([]byte(nil), kData...)
				} else if group == GroupX25519MLKEM768 && len(kData) >= 32 {
					// In TLS 1.3 X25519MLKEM768, key_exchange = MLKEM768(1184B) || X25519(32B).
					mlkemX25519Key = append([]byte(nil), kData[len(kData)-32:]...)
				}
			}
		case ExtALPN:
			if len(extData) < 2 {
				continue
			}
			ap := 2
			for ap < len(extData) {
				l := int(extData[ap])
				ap++
				if ap+l > len(extData) {
					break
				}
				out.ALPN = append(out.ALPN, string(extData[ap:ap+l]))
				ap += l
			}
		}
	}

	if len(x25519Key) == 32 {
		out.X25519Pub = x25519Key
	} else if len(mlkemX25519Key) == 32 {
		out.X25519Pub = mlkemX25519Key
	}
	return out, nil
}

// ReadTLSRecord reads one full TLS record from r and returns the raw bytes.
func ReadTLSRecord(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x16 {
		return hdr[:], errors.New("not a TLS handshake record")
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n <= 0 || n > 16384+256 {
		return hdr[:], fmt.Errorf("invalid TLS record length %d", n)
	}
	buf := make([]byte, 5+n)
	copy(buf[:5], hdr[:])
	if _, err := io.ReadFull(r, buf[5:]); err != nil {
		return buf[:5], err
	}
	return buf, nil
}

func deriveAuthKey(ss []byte, clientRandom []byte) ([]byte, error) {
	h := hkdf.New(sha256.New, ss, clientRandom, []byte("lumentls-auth-v2"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(h, key); err != nil {
		return nil, err
	}
	return key, nil
}

// BuildAuthSessionID derives SS = ECDH(clientEphPriv, serverPub), uses ClientHello.Random[:12]
// as ChaCha20-Poly1305 nonce, and seals (timestamp || shortID) into a 32-byte SessionID.
func BuildAuthSessionID(serverPub *ecdh.PublicKey, clientEphPriv *ecdh.PrivateKey, clientRandom []byte, shortID [8]byte, now time.Time) ([32]byte, []byte, error) {
	var sid [32]byte
	if len(clientRandom) < 32 {
		return sid, nil, errors.New("clientRandom too short")
	}
	ss, err := clientEphPriv.ECDH(serverPub)
	if err != nil {
		return sid, nil, err
	}
	authKey, err := deriveAuthKey(ss, clientRandom[:32])
	if err != nil {
		return sid, nil, err
	}
	aead, err := chacha20poly1305.New(authKey)
	if err != nil {
		return sid, nil, err
	}
	var pt [16]byte
	binary.BigEndian.PutUint64(pt[0:8], uint64(now.Unix()))
	copy(pt[8:16], shortID[:])

	sealed := aead.Seal(nil, clientRandom[:12], pt[:], nil) // 16 + 16 = 32 bytes
	copy(sid[:], sealed)
	return sid, ss, nil
}

// ReplayCache prevents replaying a captured ClientHello within the clock-skew window.
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[32]byte]int64
	ttl     time.Duration
}

func NewReplayCache(ttl time.Duration) *ReplayCache {
	if ttl <= 0 {
		ttl = DefaultMaxClockSkew * 2
	}
	return &ReplayCache{
		entries: make(map[[32]byte]int64),
		ttl:     ttl,
	}
}

func (rc *ReplayCache) CheckAndMark(sid [32]byte, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	nowUnix := now.Unix()
	cutoff := nowUnix - int64(rc.ttl.Seconds())
	if len(rc.entries) > 4096 {
		for k, ts := range rc.entries {
			if ts < cutoff {
				delete(rc.entries, k)
			}
		}
	}
	if ts, exists := rc.entries[sid]; exists && ts >= cutoff {
		return false
	}
	rc.entries[sid] = nowUnix
	return true
}

// VerifyAuthSessionID authenticates a parsed ClientHello against serverPriv, shortID, clock skew, and ReplayCache.
func VerifyAuthSessionID(serverPriv *ecdh.PrivateKey, parsed *ParsedClientHello, expectedShortID [8]byte, maxSkew time.Duration, replay *ReplayCache, now time.Time) ([]byte, bool) {
	if parsed == nil || len(parsed.SessionID) != 32 || len(parsed.X25519Pub) != 32 {
		return nil, false
	}
	var sid [32]byte
	copy(sid[:], parsed.SessionID)

	clientPub, err := ecdh.X25519().NewPublicKey(parsed.X25519Pub)
	if err != nil {
		return nil, false
	}
	ss, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return nil, false
	}
	authKey, err := deriveAuthKey(ss, parsed.Random[:])
	if err != nil {
		return nil, false
	}
	aead, err := chacha20poly1305.New(authKey)
	if err != nil {
		return nil, false
	}
	pt, err := aead.Open(nil, parsed.Random[:12], sid[:], nil)
	if err != nil || len(pt) != 16 {
		return nil, false
	}
	ts := int64(binary.BigEndian.Uint64(pt[0:8]))
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > maxSkew {
		return nil, false
	}
	if !hmac.Equal(pt[8:16], expectedShortID[:]) {
		return nil, false
	}
	if replay != nil && !replay.CheckAndMark(sid, now) {
		return nil, false
	}
	return ss, true
}

// ComputeCertProof derives the HMAC proof embedded in the ephemeral TLS 1.3 server certificate.
func ComputeCertProof(ss []byte) []byte {
	mac := hmac.New(sha256.New, ss)
	mac.Write([]byte("lumentls-cert-proof-v2"))
	return mac.Sum(nil)
}

// GeneratePaddedTempCert creates an ephemeral ECDSA P-256 certificate containing the HMAC proof
// of the shared secret SS and padded via an X.509 extension so the encrypted Certificate flight
// aligns closely with the probed target SNI's certificate chain length.
func GeneratePaddedTempCert(ss []byte, sni string, targetCertBytes int) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	proof := ComputeCertProof(ss)

	// Base ECDSA P-256 cert DER is ~520 bytes. Pad with random bytes up to targetCertBytes.
	padLen := targetCertBytes - 560
	if padLen < 64 {
		padLen = 64
	}
	if padLen > 6000 {
		padLen = 6000
	}
	padBytes := make([]byte, padLen)
	_, _ = rand.Read(padBytes)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{
			{Id: oidProof, Critical: false, Value: proof},
			{Id: oidPadding, Critical: false, Value: padBytes},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// VerifyTempCert verifies that the server's ephemeral TLS 1.3 certificate embeds the expected
// HMAC proof derived from SS.
func VerifyTempCert(rawCerts [][]byte, ss []byte) error {
	if len(rawCerts) == 0 {
		return errors.New("no server certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return err
	}
	expected := ComputeCertProof(ss)
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidProof) {
			if hmac.Equal(ext.Value, expected) {
				return nil
			}
			return errors.New("invalid server certificate proof")
		}
	}
	return errors.New("missing server certificate proof")
}
