package webpush_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
	"go.laravel.com/notification"

	webpush "github.com/runforyou-ai/laravel-go-webpush"
	"github.com/runforyou-ai/laravel-go-webpush/vapid"
)

type testRecipient struct {
	sub webpush.Subscription
}

func (r testRecipient) WebPushSubscription() webpush.Subscription {
	return r.sub
}

type testAlert struct {
	title string
	body  string
}

func (a testAlert) Messages(_ testRecipient) (notification.Messages, error) {
	return notification.Messages{
		Channels: []any{
			webpush.Message{Title: a.title, Body: a.body, Tag: "alert-1"},
		},
	}, nil
}

func newTestApp(t *testing.T, extraEnv map[string]string, pkgOpts ...func(*webpush.Config)) *laraveltest.Client {
	t.Helper()
	env := map[string]string{
		"APP_ENV":              "testing",
		"DATABASE_URL":         "",
		"BROADCAST_CONNECTION": "discard",
		"CACHE_STORE":          "memory",
		"FEATURE_STORE":        "memory",
		"MAIL_MAILER":          "log",
		"OTEL_SDK_DISABLED":    "true",
		"QUEUE_CONNECTION":     "sync",
		"SESSION_DRIVER":       "memory",
		"WORKFLOW_STORE":       "memory",
	}
	for k, v := range extraEnv {
		env[k] = v
	}
	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{webpush.New(pkgOpts...)},
	}, laraveltest.Env(env))
}

func TestPackageNotificationChannelAndDynamicSender(t *testing.T) {
	t.Parallel()

	pub, priv, err := vapid.GenerateVAPIDKeys()
	if err != nil {
		t.Fatalf("GenerateVAPIDKeys: %v", err)
	}

	var delivered atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") == "aes128gcm" && r.Header.Get("Authorization") != "" {
			delivered.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	var seenEnvSub string
	app := newTestApp(t, map[string]string{
		webpush.DefaultPublicKeyEnv:  pub,
		webpush.DefaultPrivateKeyEnv: priv,
		webpush.DefaultSubjectEnv:    "mailto:notify@example.com",
	}, func(cfg *webpush.Config) {
		seenEnvSub = cfg.Subject
		cfg.Subject = "https://override.example.com"
		cfg.HTTPClient = srv.Client()
	})
	if seenEnvSub != "mailto:notify@example.com" {
		t.Fatalf("configure 回调期望先读取到环境变量 subject，实际 %q", seenEnvSub)
	}

	pkg := webpush.From(app.Context())
	if !pkg.Enabled() || pkg.PublicKey() != pub || pkg.Config().Subject != "https://override.example.com" {
		t.Fatalf("webpush.Package 未正确初始化: %+v", pkg.Config())
	}

	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ua key: %v", err)
	}
	authSecret := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, authSecret)
	recipient := testRecipient{
		sub: webpush.Subscription{
			Endpoint: srv.URL + "/push",
			Keys: vapid.Keys{
				P256DH: base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()),
				Auth:   base64.RawURLEncoding.EncodeToString(authSecret),
			},
		},
	}

	if err := notification.Send(app.Context(), testAlert{title: "提醒", body: "你有一条新消息"}, recipient); err != nil {
		t.Fatalf("notification.Send failed: %v", err)
	}
	if delivered.Load() != 1 {
		t.Fatalf("expected 1 push delivered via notification.Channel, got %d", delivered.Load())
	}

	// 验证动态模式（无静态环境变量）下可延迟注入 Sender。
	dynApp := newTestApp(t, nil, func(cfg *webpush.Config) {
		cfg.HTTPClient = srv.Client()
	})
	dynPkg := webpush.From(dynApp.Context())
	if dynPkg.Enabled() {
		t.Fatal("未配置静态密钥时 Enabled 应为 false")
	}
	s, err := dynPkg.NewSender(vapid.Config{PublicKey: pub, PrivateKey: priv, Subject: "https://example.com"})
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	dynPkg.SetSender(s)
	if !dynPkg.Enabled() || dynPkg.PublicKey() != pub {
		t.Fatal("SetSender 后 Enabled 应为 true")
	}
	if err := dynPkg.Sender().Send(context.Background(), recipient.sub, webpush.Message{Title: "动态", Body: "ok"}); err != nil {
		t.Fatalf("dynamic sender Send failed: %v", err)
	}
}
