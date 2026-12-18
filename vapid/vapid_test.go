package vapid

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestSubscription(t *testing.T, endpoint string) (Subscription, *ecdh.PrivateKey, []byte) {
	t.Helper()
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ua key: %v", err)
	}
	authSecret := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, authSecret)
	return Subscription{
		Endpoint: endpoint,
		Keys: Keys{
			P256DH: base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()),
			Auth:   base64.RawURLEncoding.EncodeToString(authSecret),
		},
	}, uaPriv, authSecret
}

func decryptRFC8291(t *testing.T, body []byte, uaPriv *ecdh.PrivateKey, authSecret []byte) []byte {
	t.Helper()
	if len(body) <= headerSize {
		t.Fatalf("ciphertext too short: %d", len(body))
	}
	salt := body[:saltSize]
	rs := binary.BigEndian.Uint32(body[saltSize : saltSize+4])
	if rs != maxRecordSize {
		t.Fatalf("unexpected record size %d", rs)
	}
	idLen := int(body[saltSize+4])
	asPubBytes := body[saltSize+5 : saltSize+5+idLen]
	asPub, err := ecdh.P256().NewPublicKey(asPubBytes)
	if err != nil {
		t.Fatalf("parse as pub: %v", err)
	}
	ecdhSecret, err := uaPriv.ECDH(asPub)
	if err != nil {
		t.Fatalf("ecdh: %v", err)
	}
	prkKey, err := hkdf.Extract(sha256.New, ecdhSecret, authSecret)
	if err != nil {
		t.Fatalf("hkdf extract key: %v", err)
	}
	info := append([]byte("WebPush: info\x00"), uaPriv.PublicKey().Bytes()...)
	info = append(info, asPubBytes...)
	ikm, err := hkdf.Expand(sha256.New, prkKey, string(info), 32)
	if err != nil {
		t.Fatalf("hkdf expand ikm: %v", err)
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		t.Fatalf("hkdf extract content: %v", err)
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		t.Fatalf("hkdf expand cek: %v", err)
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		t.Fatalf("hkdf expand nonce: %v", err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatalf("aes cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	plain, err := gcm.Open(nil, nonce, body[headerSize:], nil)
	if err != nil {
		t.Fatalf("gcm open: %v", err)
	}
	if len(plain) == 0 || plain[len(plain)-1] != 0x02 {
		t.Fatalf("missing 0x02 delimiter")
	}
	return plain[:len(plain)-1]
}

func TestVAPIDConfigEncryptionAndSendBatch(t *testing.T) {
	t.Parallel()

	pub, priv, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatalf("GenerateVAPIDKeys: %v", err)
	}
	cfg := Config{PublicKey: pub, PrivateKey: priv, Subject: "mailto:ops@example.com"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Config.Validate: %v", err)
	}

	var gotBody []byte
	var gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			gotAuth = r.Header.Get("Authorization")
			gotBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
		case "/gone":
			w.WriteHeader(http.StatusGone)
		case "/rate":
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/bad":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad subscription"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	sender, err := NewSender(cfg, srv.Client())
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}

	okSub, uaPriv, authSecret := newTestSubscription(t, srv.URL+"/ok")
	okTok, err := okSub.Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	msg := Message{Title: "新消息", Body: "订单 #42 已更新", Tag: "order:42"}
	if err := sender.Send(context.Background(), okSub, msg); err != nil {
		t.Fatalf("Send: %v", err)
	}

	// 验证 RFC 8291 解密内容与 RFC 8292 ES256 签名
	plain := decryptRFC8291(t, gotBody, uaPriv, authSecret)
	var decoded Message
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("unmarshal decrypted payload: %v", err)
	}
	if decoded.Title != msg.Title || decoded.Body != msg.Body || decoded.Tag != msg.Tag {
		t.Fatalf("decrypted message mismatch: %+v", decoded)
	}
	if !strings.HasPrefix(gotAuth, "vapid t=") || !strings.Contains(gotAuth, ", k="+pub) {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	jwtPart := strings.TrimPrefix(strings.Split(gotAuth, ",")[0], "vapid t=")
	parts := strings.Split(jwtPart, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid jwt: %q", jwtPart)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		t.Fatalf("invalid jwt sig: %v", err)
	}
	pubBytes, _ := base64.RawURLEncoding.DecodeString(pub)
	x, y := elliptic.Unmarshal(elliptic.P256(), pubBytes)
	ecdsaPub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(ecdsaPub, digest[:], new(big.Int).SetBytes(sigBytes[:32]), new(big.Int).SetBytes(sigBytes[32:])) {
		t.Fatal("VAPID ES256 signature verification failed")
	}

	// 验证 410 失效订阅 + 429 限流 + 400 永久错误分类
	goneSub, _, _ := newTestSubscription(t, srv.URL+"/gone")
	goneTok, _ := goneSub.Token()
	rateSub, _, _ := newTestSubscription(t, srv.URL+"/rate")
	rateTok, _ := rateSub.Token()
	badSub, _, _ := newTestSubscription(t, srv.URL+"/bad")
	badTok, _ := badSub.Token()

	err = sender.SendBatch(context.Background(), []string{okTok, goneTok, rateTok}, msg, time.Now().Add(time.Hour))
	var invalidErr *InvalidSubscriptionsError
	if !errors.As(err, &invalidErr) || len(invalidErr.Tokens) != 1 || invalidErr.Tokens[0] != goneTok {
		t.Fatalf("expected goneTok in InvalidSubscriptionsError, got %v", err)
	}
	if wait, ok := RetryAfter(err); !ok || wait != 45*time.Second {
		t.Fatalf("expected RetryAfter=45s, got (%v, %v, err=%v)", wait, ok, err)
	}

	err = sender.SendBatch(context.Background(), []string{badTok}, msg, time.Now().Add(time.Hour))
	if !IsPermanent(err) {
		t.Fatalf("expected PermanentError for 400, got %v", err)
	}

	// 验证默认客户端拒绝回环 SSRF
	defaultSender, err := NewSender(cfg, nil)
	if err != nil {
		t.Fatalf("NewSender default: %v", err)
	}
	if err := defaultSender.Send(context.Background(), okSub, msg); !IsPermanent(err) {
		t.Fatalf("default SSRF client should reject loopback as permanent error, got %v", err)
	}

	_ = bytes.Equal(nil, nil)
}
