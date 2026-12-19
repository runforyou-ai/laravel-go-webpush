// Package webpush 为 Laravel Go 应用提供浏览器 Web Push（RFC 8291/8292/8030）扩展包与原生
// notification.Channel：通过 laravel.Package 接入应用容器、环境变量配置与防 SSRF 出站客户端，
// 并暴露零框架依赖的纯 Go 协议子包 vapid（github.com/runforyou-ai/laravel-go-webpush/vapid）。
//
// 在 bootstrap/app.go 中安装扩展包：
//
//	laravel.Options{
//		Packages: []laravel.Package{
//			webpush.New(),
//		},
//	}
package webpush

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	laravel "go.laravel.com"
	"go.laravel.com/notification"

	"github.com/runforyou-ai/laravel-go-webpush/vapid"
)

const (
	// DefaultPublicKeyEnv 是默认读取静态 VAPID 公钥的环境变量名。
	DefaultPublicKeyEnv = "WEBPUSH_VAPID_PUBLIC_KEY"
	// DefaultPrivateKeyEnv 是默认读取静态 VAPID 私钥的环境变量名。
	DefaultPrivateKeyEnv = "WEBPUSH_VAPID_PRIVATE_KEY"
	// DefaultSubjectEnv 是默认读取 VAPID sub 联系地址的环境变量名。
	DefaultSubjectEnv = "WEBPUSH_VAPID_SUBJECT"
)

// ErrNotConfigured 表示尚未配置静态或动态 VAPID 密钥对，无法发送 Web Push 通知。
var ErrNotConfigured = errors.New("webpush: VAPID sender is not configured")

// Message 是经 Web Push 渠道投递给浏览器的通知消息载荷。
type Message = vapid.Message

// Subscription 是浏览器的 PushSubscription 路由信息。
type Subscription = vapid.Subscription

// Notifiable 由需要通过 Laravel Go notification.Send/Queue 接收浏览器推送的收件人模型实现。
type Notifiable interface {
	WebPushSubscription() Subscription
}

// Channel 将 webpush.Message 注册为 Laravel Go 原生通知渠道，自动路由至 Notifiable.WebPushSubscription。
var Channel = notification.NewChannel("webpush", Notifiable.WebPushSubscription, func(ctx context.Context, sub Subscription, msg Message) error {
	pkg := From(ctx)
	if pkg == nil {
		return ErrNotConfigured
	}
	sender := pkg.Sender()
	if sender == nil {
		return ErrNotConfigured
	}
	return sender.Send(ctx, sub, msg)
})

// Config 定义 webpush 扩展包的静态 VAPID 密钥、环境变量覆写与底层出站 HTTP 客户端配置。
// 若应用在启动后从数据库动态加载或生成 VAPID 密钥，可将密钥字段留空并在初始化后通过 NewSender / SetSender 注入。
type Config struct {
	PublicKey     string       // 可选静态 VAPID Base64URL 公钥
	PrivateKey    string       // 可选静态 VAPID Base64URL 私钥
	Subject       string       // 可选静态 VAPID subject（mailto: 或 https://）
	PublicKeyEnv  string       // 读取公钥的环境变量名，默认 WEBPUSH_VAPID_PUBLIC_KEY
	PrivateKeyEnv string       // 读取私钥的环境变量名，默认 WEBPUSH_VAPID_PRIVATE_KEY
	SubjectEnv    string       // 读取 subject 的环境变量名，默认 WEBPUSH_VAPID_SUBJECT
	HTTPClient    *http.Client // 可选出站 HTTP 客户端；留空时使用仅允许公网 443 端口的防 SSRF 默认客户端
}

// DefaultConfig 返回 webpush 扩展包的默认配置。
func DefaultConfig() Config {
	return Config{
		PublicKeyEnv:  DefaultPublicKeyEnv,
		PrivateKeyEnv: DefaultPrivateKeyEnv,
		SubjectEnv:    DefaultSubjectEnv,
	}
}

// Validate 校验 Config；当公钥或私钥任一非空时要求完整的 VAPID 密钥对与合法 subject。
func (c Config) Validate() error {
	pub := strings.TrimSpace(c.PublicKey)
	priv := strings.TrimSpace(c.PrivateKey)
	sub := strings.TrimSpace(c.Subject)
	if pub == "" && priv == "" {
		if sub != "" {
			return vapid.ValidateSubject(sub)
		}
		return nil
	}
	return vapid.Config{
		PublicKey:  pub,
		PrivateKey: priv,
		Subject:    sub,
	}.Validate()
}

// Package 向 Laravel Go 应用注册 Web Push 服务与 notification.Channel。
type Package struct {
	configure []func(cfg *Config)

	mu         sync.RWMutex
	cfg        Config
	httpClient *http.Client
	sender     *vapid.Sender
}

// New 创建 webpush 扩展包实例；可选的 configure 回调依次覆盖默认配置。
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure}
}

// Register 幂等解析配置、构造可选静态 Sender 并将服务与通知渠道注册到 Laravel Go 应用容器中。
// 配置按默认配置 -> app.Env() 环境变量 -> configure 回调的顺序生效。
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := DefaultConfig()
	if app.Env() != nil {
		if strings.TrimSpace(cfg.PublicKeyEnv) != "" {
			cfg.PublicKey = strings.TrimSpace(app.Env().String(cfg.PublicKeyEnv, ""))
		}
		if strings.TrimSpace(cfg.PrivateKeyEnv) != "" {
			cfg.PrivateKey = strings.TrimSpace(app.Env().String(cfg.PrivateKeyEnv, ""))
		}
		if strings.TrimSpace(cfg.SubjectEnv) != "" {
			cfg.Subject = strings.TrimSpace(app.Env().String(cfg.SubjectEnv, ""))
		}
	}
	envPub, envPriv, envSub := cfg.PublicKey, cfg.PrivateKey, cfg.Subject
	defaultPubEnv, defaultPrivEnv, defaultSubEnv := cfg.PublicKeyEnv, cfg.PrivateKeyEnv, cfg.SubjectEnv

	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}
	if app.Env() != nil {
		if cfg.PublicKeyEnv != defaultPubEnv && cfg.PublicKey == envPub {
			cfg.PublicKey = readEnvString(app, cfg.PublicKeyEnv)
		}
		if cfg.PrivateKeyEnv != defaultPrivEnv && cfg.PrivateKey == envPriv {
			cfg.PrivateKey = readEnvString(app, cfg.PrivateKeyEnv)
		}
		if cfg.SubjectEnv != defaultSubEnv && cfg.Subject == envSub {
			cfg.Subject = readEnvString(app, cfg.SubjectEnv)
		}
	}
	cfg.PublicKey = strings.TrimSpace(cfg.PublicKey)
	cfg.PrivateKey = strings.TrimSpace(cfg.PrivateKey)
	cfg.Subject = strings.TrimSpace(cfg.Subject)
	if err := cfg.Validate(); err != nil {
		return err
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = vapid.NewDefaultHTTPClient()
	}

	var sender *vapid.Sender
	if cfg.PublicKey != "" && cfg.PrivateKey != "" {
		var err error
		sender, err = vapid.NewSender(vapid.Config{
			PublicKey:  cfg.PublicKey,
			PrivateKey: cfg.PrivateKey,
			Subject:    cfg.Subject,
		}, httpClient)
		if err != nil {
			return err
		}
	}

	p.mu.Lock()
	p.cfg = cfg
	p.httpClient = httpClient
	p.sender = sender
	p.mu.Unlock()

	app.Services(p)
	app.NotificationChannels(Channel)
	return nil
}

func readEnvString(app *laravel.Registrar, name string) string {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		return strings.TrimSpace(app.Env().String(trimmed, ""))
	}
	return ""
}

// From 从 Laravel Go 应用或请求上下文中取出已注册的 *Package 实例。
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// Config 返回当前生效配置的副本。
func (p *Package) Config() Config {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfg
}

// HTTPClient 返回当前扩展包托管的出站 HTTP 客户端。
func (p *Package) HTTPClient() *http.Client {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.httpClient
}

// NewSender 使用扩展包托管的防 SSRF HTTPClient 与给定 VAPID 配置构造 *vapid.Sender。
func (p *Package) NewSender(cfg vapid.Config) (*vapid.Sender, error) {
	return vapid.NewSender(cfg, p.HTTPClient())
}

// SetSender 动态设置或替换当前生效的 *vapid.Sender（适用于从数据库自动生成并加载 VAPID 密钥的应用）。
func (p *Package) SetSender(sender *vapid.Sender) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.sender = sender
	p.mu.Unlock()
}

// Sender 返回当前生效的 *vapid.Sender；未配置 VAPID 密钥时返回 nil。
func (p *Package) Sender() *vapid.Sender {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.sender
}

// Enabled 报告当前是否已配置就绪的 VAPID 发送器。
func (p *Package) Enabled() bool {
	return p != nil && p.Sender() != nil
}

// PublicKey 返回当前生效的 VAPID 公钥；未就绪时返回空字符串。
func (p *Package) PublicKey() string {
	if s := p.Sender(); s != nil {
		return s.PublicKey()
	}
	return ""
}
