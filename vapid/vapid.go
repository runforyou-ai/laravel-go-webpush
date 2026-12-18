// Package vapid 提供零框架依赖的 Web Push 协议实现：涵盖 P-256 VAPID 密钥生成与校验、
// RFC 8291（aes128gcm 内容加密）、RFC 8292（VAPID ES256 JWT 认证）与 RFC 8030 批量投递，
// 默认内置基于 code.dny.dev/ssrf 的 443 端口 SSRF 防护客户端。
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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"code.dny.dev/ssrf"
	"golang.org/x/sync/errgroup"
)

const (
	// Timeout 是单次请求浏览器推送服务的默认超时时间。
	Timeout = 10 * time.Second
	// DefaultTTL 是消息未指定 TTL 时传给推送服务的默认保留时长（RFC 8030）。
	DefaultTTL = 24 * time.Hour
	// MaxPayloadSize 是 RFC 8291 aes128gcm 单记录（4096 字节）内可承载的最大明文字节数。
	MaxPayloadSize = maxRecordSize - headerSize - paddingDelimiterSize - gcmTagSize

	maxRecordSize        = 4096
	saltSize             = 16
	publicKeySize        = 65
	privateKeySize       = 32
	authSecretSize       = 16
	headerSize           = saltSize + 4 + 1 + publicKeySize
	paddingDelimiterSize = 1
	gcmTagSize           = 16
	maxConcurrency       = 16
	vapidTokenLifetime   = 12 * time.Hour
)

// FloodWaitError 表示推送服务返回 429 限流并指示退避重试时长。
type FloodWaitError struct {
	Err        error         // 底层错误
	RetryAfter time.Duration // 推送服务建议的等待时长
}

// Error 返回错误文本。
func (e *FloodWaitError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return fmt.Sprintf("%v (retry after %s)", e.Err, e.RetryAfter)
	}
	return fmt.Sprintf("webpush: rate limited (retry after %s)", e.RetryAfter)
}

// Unwrap 返回底层错误。
func (e *FloodWaitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// RetryAfter 从错误链中提取 429 限流退避时长。
func RetryAfter(err error) (time.Duration, bool) {
	var fw *FloodWaitError
	if errors.As(err, &fw) && fw.RetryAfter > 0 {
		return fw.RetryAfter, true
	}
	return 0, false
}

// PermanentError 表示不可重试的永久性错误（例如负载超限、配置错误、SSRF 拦截或 4xx 拒绝）。
type PermanentError struct {
	Err error // 底层错误
}

// Error 返回底层错误文本。
func (e *PermanentError) Error() string {
	if e == nil || e.Err == nil {
		return "webpush: permanent error"
	}
	return e.Err.Error()
}

// Unwrap 返回底层错误。
func (e *PermanentError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsPermanent 报告错误链中是否包含不可重试的永久性错误。
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// InvalidSubscriptionsError 表示推送过程中发现部分浏览器订阅已失效（如收到 404/410 或格式损坏），调用方应从存储中删除。
type InvalidSubscriptionsError struct {
	Tokens []string // 已失效的订阅 token 列表
	Cause  error    // 同一批次中伴随的其他推送失败（可为 nil）
}

// Error 返回失效订阅错误摘要。
func (e *InvalidSubscriptionsError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("webpush: %d invalid subscriptions (%v)", len(e.Tokens), e.Cause)
	}
	return fmt.Sprintf("webpush: %d invalid subscriptions", len(e.Tokens))
}

// Unwrap 返回伴随的其他推送错误。
func (e *InvalidSubscriptionsError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Config 是 Web Push 的 VAPID 身份配置。
// PublicKey 与 PrivateKey 是一对 P-256 密钥，采用 Base64URL 无填充编码。
type Config struct {
	PublicKey  string `yaml:"public_key" json:"public_key"`   // VAPID P-256 未压缩公钥（65 字节，Base64URL）
	PrivateKey string `yaml:"private_key" json:"private_key"` // VAPID P-256 私钥标量（32 字节，Base64URL）
	Subject    string `yaml:"subject" json:"subject"`         // 运维联系地址，须为 mailto: 邮箱或 https:// URL（RFC 8292）
}

// Validate 检查 VAPID 密钥与联系地址是否合法、公私钥是否匹配。
func (c Config) Validate() error {
	_, _, _, err := c.parse()
	return err
}

// parse 解码并校验 Config 中的 VAPID 密钥与联系地址，返回标准化后的公钥串、私钥和 subject。
func (c Config) parse() (pubEncoded string, priv *ecdsa.PrivateKey, subject string, err error) {
	subject = strings.TrimSpace(c.Subject)
	if err := ValidateSubject(subject); err != nil {
		return "", nil, "", err
	}
	pubBytes, err := decodeBase64URL(c.PublicKey)
	if err != nil {
		return "", nil, "", fmt.Errorf("webpush: decode public_key: %w", err)
	}
	if len(pubBytes) != publicKeySize {
		return "", nil, "", fmt.Errorf("webpush: public_key must decode to %d bytes", publicKeySize)
	}
	ecdhPub, err := ecdh.P256().NewPublicKey(pubBytes)
	if err != nil {
		return "", nil, "", fmt.Errorf("webpush: invalid public_key: %w", err)
	}
	privBytes, err := decodeBase64URL(c.PrivateKey)
	if err != nil {
		return "", nil, "", fmt.Errorf("webpush: decode private_key: %w", err)
	}
	if len(privBytes) != privateKeySize {
		return "", nil, "", fmt.Errorf("webpush: private_key must decode to %d bytes", privateKeySize)
	}
	ecdhPriv, err := ecdh.P256().NewPrivateKey(privBytes)
	if err != nil {
		return "", nil, "", fmt.Errorf("webpush: invalid private_key: %w", err)
	}
	if !bytes.Equal(ecdhPriv.PublicKey().Bytes(), ecdhPub.Bytes()) {
		return "", nil, "", errors.New("webpush: public_key and private_key do not match")
	}
	priv, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), privBytes)
	if err != nil {
		return "", nil, "", fmt.Errorf("webpush: parse ECDSA private_key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(ecdhPub.Bytes()), priv, subject, nil
}

// GenerateVAPIDKeys 生成一对新的 P-256 VAPID 公私钥，返回 Base64URL 无填充字符串。
func GenerateVAPIDKeys() (publicKey, privateKey string, err error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("webpush: generate VAPID key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		nil
}

// ValidateSubject 校验 RFC 8292 要求的 VAPID sub 声明（mailto: 邮箱或 https:// URL）。
func ValidateSubject(subject string) error {
	s := strings.TrimSpace(subject)
	if s == "" {
		return errors.New("webpush: subject is required")
	}
	if addr, ok := strings.CutPrefix(s, "mailto:"); ok {
		parsed, err := mail.ParseAddress(addr)
		if err != nil || parsed.Address != addr || !strings.Contains(parsed.Address, "@") {
			return errors.New("webpush: invalid mailto subject")
		}
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("webpush: subject must be mailto: or https:// URL")
	}
	return nil
}

// Keys 是浏览器 PushSubscription.toJSON().keys 中的加密密钥。
type Keys struct {
	P256DH string `json:"p256dh"` // 浏览器 P-256 未压缩公钥（65 字节，Base64URL）
	Auth   string `json:"auth"`   // 浏览器认证密钥（16 字节，Base64URL）
}

// Subscription 是浏览器 PushManager.subscribe() 返回的订阅信息。
type Subscription struct {
	Endpoint string `json:"endpoint"`
	Keys     Keys   `json:"keys"`
}

// Validate 校验订阅地址与加密密钥，并返回解码后的浏览器公钥和认证密钥。
func (s Subscription) Validate() (uaPublic, authSecret []byte, err error) {
	u, err := url.Parse(strings.TrimSpace(s.Endpoint))
	if err != nil {
		return nil, nil, fmt.Errorf("webpush: parse endpoint: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, nil, errors.New("webpush: endpoint must be an https URL with host")
	}
	uaPublic, err = decodeBase64URL(s.Keys.P256DH)
	if err != nil {
		return nil, nil, fmt.Errorf("webpush: decode p256dh: %w", err)
	}
	if len(uaPublic) != publicKeySize {
		return nil, nil, fmt.Errorf("webpush: p256dh must decode to %d bytes", publicKeySize)
	}
	if _, err := ecdh.P256().NewPublicKey(uaPublic); err != nil {
		return nil, nil, fmt.Errorf("webpush: invalid p256dh key: %w", err)
	}
	authSecret, err = decodeBase64URL(s.Keys.Auth)
	if err != nil {
		return nil, nil, fmt.Errorf("webpush: decode auth: %w", err)
	}
	if len(authSecret) != authSecretSize {
		return nil, nil, fmt.Errorf("webpush: auth must decode to %d bytes", authSecretSize)
	}
	return uaPublic, authSecret, nil
}

// Token 将合法的订阅信息规范序列化为供设备表存储的 JSON 字符串。
func (s Subscription) Token() (string, error) {
	if _, _, err := s.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(Subscription{
		Endpoint: strings.TrimSpace(s.Endpoint),
		Keys: Keys{
			P256DH: strings.TrimRight(strings.TrimSpace(s.Keys.P256DH), "="),
			Auth:   strings.TrimRight(strings.TrimSpace(s.Keys.Auth), "="),
		},
	})
	if err != nil {
		return "", fmt.Errorf("webpush: marshal subscription: %w", err)
	}
	return string(raw), nil
}

// ParseSubscription 从存储的 token JSON 解析并校验浏览器订阅。
func ParseSubscription(token string) (Subscription, error) {
	var s Subscription
	if err := json.Unmarshal([]byte(token), &s); err != nil {
		return Subscription{}, fmt.Errorf("webpush: unmarshal subscription: %w", err)
	}
	if _, _, err := s.Validate(); err != nil {
		return Subscription{}, err
	}
	return s, nil
}

// Message 是发送给浏览器 Service Worker push 事件的通知载荷。
type Message struct {
	Title   string            `json:"title"`
	Body    string            `json:"body"`
	Tag     string            `json:"tag,omitempty"`
	Icon    string            `json:"icon,omitempty"`
	Badge   *int              `json:"badge,omitempty"`
	Data    map[string]string `json:"data,omitempty"`
	TTL     time.Duration     `json:"-"` // 通知保留时长；<=0 使用 DefaultTTL
	Urgency string            `json:"-"` // RFC 8030 Urgency 头（very-low / low / normal / high），留空默认 normal
}

// NewDefaultHTTPClient 构造仅允许公网 443 端口、禁用环境代理且超时为 Timeout 的防 SSRF 客户端。
func NewDefaultHTTPClient() *http.Client {
	guard := ssrf.New(ssrf.WithPorts(443))
	dialer := &net.Dialer{
		Timeout:   Timeout,
		KeepAlive: 30 * time.Second,
		Control:   guard.Safe,
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dialer.DialContext
	transport.MaxIdleConnsPerHost = 32
	return &http.Client{
		Transport: transport,
		Timeout:   Timeout,
	}
}

// Sender 通过浏览器推送服务（FCM、Apple Push、Mozilla Autopush 等）发送 RFC 8291/8292 加密通知。
type Sender struct {
	pubKey  string
	privKey *ecdsa.PrivateKey
	subject string
	http    *http.Client
}

// NewSender 创建 Web Push 发送器；httpClient 为空时使用仅允许公网 443 端口的防 SSRF 默认客户端。
func NewSender(cfg Config, httpClient *http.Client) (*Sender, error) {
	pubKey, privKey, subject, err := cfg.parse()
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = NewDefaultHTTPClient()
	}
	return &Sender{
		pubKey:  pubKey,
		privKey: privKey,
		subject: subject,
		http:    httpClient,
	}, nil
}

// PublicKey 返回标准化后的 VAPID Base64URL 公钥。
func (s *Sender) PublicKey() string {
	return s.pubKey
}

// Subject 返回标准化后的 VAPID sub 声明。
func (s *Sender) Subject() string {
	return s.subject
}

// Send 向单个浏览器订阅发送加密通知；订阅已失效时返回 *InvalidSubscriptionsError。
func (s *Sender) Send(ctx context.Context, sub Subscription, msg Message) error {
	token, err := sub.Token()
	if err != nil {
		return &InvalidSubscriptionsError{Tokens: []string{sub.Endpoint}, Cause: &PermanentError{Err: err}}
	}
	var expires time.Time
	if msg.TTL > 0 {
		expires = time.Now().Add(msg.TTL)
	}
	return s.SendBatch(ctx, []string{token}, msg, expires)
}

// deliveryOutcome 记录单台设备的推送结果分类。
type deliveryOutcome struct {
	invalid   bool
	permanent error
	retry     error
}

// SendBatch 向一批序列化的浏览器订阅 token 并行投递同一条加密通知。
// 404/410 失效订阅汇总在 *InvalidSubscriptionsError.Tokens 返回，供调用方清理设备表；
// 负载超限、SSRF 拦截或 4xx 拒绝包装为 *PermanentError；429 包装为 *FloodWaitError；其余错误按可重试返回。
func (s *Sender) SendBatch(ctx context.Context, tokens []string, msg Message, expires time.Time) error {
	if len(tokens) == 0 {
		return nil
	}
	plaintext, err := json.Marshal(msg)
	if err != nil {
		return &PermanentError{Err: fmt.Errorf("webpush: marshal payload: %w", err)}
	}
	if len(plaintext) > MaxPayloadSize {
		return &PermanentError{Err: fmt.Errorf("webpush: payload %d bytes exceeds limit %d", len(plaintext), MaxPayloadSize)}
	}
	ttl := ttlSeconds(expires, msg.TTL, time.Now())
	urgency := strings.TrimSpace(msg.Urgency)
	if urgency == "" {
		urgency = "normal"
	}

	outcomes := make([]deliveryOutcome, len(tokens))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(maxConcurrency)
	for i, token := range tokens {
		g.Go(func() error {
			outcomes[i] = s.pushOne(gctx, token, plaintext, ttl, urgency)
			return nil
		})
	}
	_ = g.Wait()

	var invalidTokens []string
	var permanentErrs, retryErrs []error
	for i, res := range outcomes {
		if res.invalid {
			invalidTokens = append(invalidTokens, tokens[i])
		}
		if res.permanent != nil {
			permanentErrs = append(permanentErrs, res.permanent)
		}
		if res.retry != nil {
			retryErrs = append(retryErrs, res.retry)
		}
	}

	var cause error
	if len(retryErrs) > 0 {
		for _, err := range permanentErrs {
			retryErrs = append(retryErrs, errors.New(err.Error()))
		}
		cause = errors.Join(retryErrs...)
	} else if len(permanentErrs) > 0 {
		cause = &PermanentError{Err: errors.Join(permanentErrs...)}
	}

	if len(invalidTokens) > 0 {
		return &InvalidSubscriptionsError{
			Tokens: invalidTokens,
			Cause:  cause,
		}
	}
	return cause
}

// pushOne 向单个浏览器订阅发送一次加密推送请求。
func (s *Sender) pushOne(ctx context.Context, token string, plaintext []byte, ttl int, urgency string) deliveryOutcome {
	var sub Subscription
	if err := json.Unmarshal([]byte(token), &sub); err != nil {
		return deliveryOutcome{invalid: true}
	}
	uaPub, authSecret, err := sub.Validate()
	if err != nil {
		return deliveryOutcome{invalid: true}
	}
	body, err := EncryptPayload(plaintext, uaPub, authSecret)
	if err != nil {
		return deliveryOutcome{permanent: &PermanentError{Err: err}}
	}
	u, _ := url.Parse(sub.Endpoint)
	aud := u.Scheme + "://" + u.Host
	authHeader, err := VAPIDAuthorizationWith(aud, s.subject, s.pubKey, s.privKey, time.Now())
	if err != nil {
		return deliveryOutcome{permanent: &PermanentError{Err: err}}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(body))
	if err != nil {
		return deliveryOutcome{permanent: &PermanentError{Err: fmt.Errorf("webpush: build request: %w", err)}}
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", strconv.Itoa(ttl))
	req.Header.Set("Urgency", urgency)

	resp, err := s.http.Do(req)
	if err != nil {
		if isSSRFError(err) {
			return deliveryOutcome{permanent: &PermanentError{Err: fmt.Errorf("webpush: endpoint forbidden: %w", err)}}
		}
		return deliveryOutcome{retry: fmt.Errorf("webpush: post endpoint: %w", err)}
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return deliveryOutcome{}
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return deliveryOutcome{invalid: true}
	case resp.StatusCode == http.StatusTooManyRequests:
		return deliveryOutcome{retry: retryAfterError(resp)}
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		msg := readErrorSnippet(resp.Body)
		return deliveryOutcome{permanent: &PermanentError{Err: fmt.Errorf("webpush: status %d (%s)", resp.StatusCode, msg)}}
	default:
		msg := readErrorSnippet(resp.Body)
		return deliveryOutcome{retry: fmt.Errorf("webpush: status %d (%s)", resp.StatusCode, msg)}
	}
}

// isSSRFError 判断出站错误是否来自 SSRF 防护拦截（code.dny.dev/ssrf 或显式 forbidden 哨兵）。
func isSSRFError(err error) bool {
	return errors.Is(err, ssrf.ErrProhibitedIP) ||
		errors.Is(err, ssrf.ErrProhibitedPort) ||
		errors.Is(err, ssrf.ErrProhibitedNetwork)
}

// EncryptPayload 按 RFC 8291（aes128gcm）生成临时盐与 P-256 密钥对，加密推送明文。
func EncryptPayload(plaintext, uaPublic, authSecret []byte) ([]byte, error) {
	asPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("webpush: generate ephemeral key: %w", err)
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("webpush: generate salt: %w", err)
	}
	return EncryptPayloadWith(plaintext, uaPublic, authSecret, asPriv, salt)
}

// EncryptPayloadWith 使用给定的应用服务临时私钥和 16 字节盐执行 RFC 8291 加密。
func EncryptPayloadWith(plaintext, uaPublic, authSecret []byte, asPriv *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(salt) != saltSize {
		return nil, fmt.Errorf("webpush: salt must be %d bytes", saltSize)
	}
	uaKey, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, fmt.Errorf("webpush: parse ua public key: %w", err)
	}
	ecdhSecret, err := asPriv.ECDH(uaKey)
	if err != nil {
		return nil, fmt.Errorf("webpush: ECDH failed: %w", err)
	}

	// RFC 8291 Section 3.3：从 ECDH 共享密钥与浏览器 auth secret 派生 IKM。
	prkKey, err := hkdf.Extract(sha256.New, ecdhSecret, authSecret)
	if err != nil {
		return nil, fmt.Errorf("webpush: hkdf extract key: %w", err)
	}
	asPub := asPriv.PublicKey().Bytes()
	info := make([]byte, 0, len("WebPush: info\x00")+len(uaPublic)+len(asPub))
	info = append(info, "WebPush: info\x00"...)
	info = append(info, uaPublic...)
	info = append(info, asPub...)
	ikm, err := hkdf.Expand(sha256.New, prkKey, string(info), 32)
	if err != nil {
		return nil, fmt.Errorf("webpush: hkdf expand ikm: %w", err)
	}

	// RFC 8291 Section 3.4：按 salt 派生 CEK（16 字节）与 Nonce（12 字节）。
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, fmt.Errorf("webpush: hkdf extract content: %w", err)
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, fmt.Errorf("webpush: hkdf expand cek: %w", err)
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, fmt.Errorf("webpush: hkdf expand nonce: %w", err)
	}

	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, fmt.Errorf("webpush: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("webpush: aes gcm: %w", err)
	}

	// 单记录末尾附加 0x02 分隔符后加密，输出 86 字节内容加密头 + 密文。
	padded := make([]byte, len(plaintext)+1)
	copy(padded, plaintext)
	padded[len(plaintext)] = 0x02

	out := make([]byte, headerSize, headerSize+len(padded)+gcmTagSize)
	copy(out[:saltSize], salt)
	binary.BigEndian.PutUint32(out[saltSize:saltSize+4], maxRecordSize)
	out[saltSize+4] = byte(len(asPub))
	copy(out[saltSize+5:headerSize], asPub)
	return gcm.Seal(out, nonce, padded, nil), nil
}

// VAPIDAuthorizationWith 按 RFC 8292 生成 ES256 签名的 VAPID Authorization 请求头。
func VAPIDAuthorizationWith(aud, subject, pubKey string, privKey *ecdsa.PrivateKey, now time.Time) (string, error) {
	header, _ := json.Marshal(struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
	}{Typ: "JWT", Alg: "ES256"})
	claims, err := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}{
		Aud: aud,
		Exp: now.Add(vapidTokenLifetime).Unix(),
		Sub: subject,
	})
	if err != nil {
		return "", fmt.Errorf("webpush: marshal VAPID claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, privKey, digest[:])
	if err != nil {
		return "", fmt.Errorf("webpush: sign VAPID JWT: %w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	jwt := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return fmt.Sprintf("vapid t=%s, k=%s", jwt, pubKey), nil
}

func decodeBase64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(s), "="))
}

func ttlSeconds(expires time.Time, fallbackTTL time.Duration, now time.Time) int {
	if !expires.IsZero() {
		d := expires.Sub(now)
		if d <= 0 {
			return 0
		}
		return int(d.Seconds())
	}
	if fallbackTTL > 0 {
		return int(fallbackTTL.Seconds())
	}
	return int(DefaultTTL.Seconds())
}

func retryAfterError(resp *http.Response) error {
	base := errors.New("webpush: rate limited (429)")
	if secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && secs > 0 {
		return &FloodWaitError{Err: base, RetryAfter: time.Duration(secs) * time.Second}
	}
	return base
}

func readErrorSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 256))
	return strings.TrimSpace(string(b))
}
