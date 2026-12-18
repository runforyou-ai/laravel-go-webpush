# laravel-go-webpush

面向 [Laravel for Go](https://go.laravel.com) 的浏览器 Web Push（RFC 8291 `aes128gcm` 内容加密 + RFC 8292 VAPID ES256 JWT + RFC 8030 推送协议）扩展包，采用双层解耦结构：

- 根包 `github.com/runforyou-ai/laravel-go-webpush`（包名 `webpush`）：实现 `laravel.Package` 并自动向 `go.laravel.com/notification` 注册 `webpush.Channel`，支持静态环境变量配置或启动后动态注入数据库生成的 VAPID 密钥对。
- 纯 Go 子包 `github.com/runforyou-ai/laravel-go-webpush/vapid`（包名 `vapid`）：零框架依赖，提供 P-256 VAPID 密钥生成与校验、浏览器 `Subscription` 校验与规范序列化、RFC 8291 加密、RFC 8292 签名、高并发批量投递与默认防 SSRF（仅允许公网 443 端口且禁用环境代理）客户端。

## 特性

- **原生 Laravel Go 通知渠道**：安装 `webpush.New()` 后自动注册 `webpush.Channel`，收件人模型实现 `webpush.Notifiable` 即可通过 `notification.Send` / `notification.Queue` 发送桌面/PWA 通知。
- **默认内置 SSRF 防护**：基于 `code.dny.dev/ssrf` 限制仅允许公网 443 端口且显式禁用环境代理，防范恶意浏览器端点指向内网或云元数据地址。
- **精确失败分类与失效订阅清理**：404/410 失效订阅汇总返回 `*vapid.InvalidSubscriptionsError` 供调用方清理设备表；429 携带 `Retry-After` 解析为 `*vapid.FloodWaitError`；SSRF 拦截、负载超限与 4xx 拒绝标记为 `*vapid.PermanentError`。
- **支持动态 VAPID 密钥**：无静态环境变量时自动以待初始化状态注册，应用可从数据库生成/加载密钥后经 `pkg.NewSender(...)` 与 `pkg.SetSender(...)` 激活。

## 安装与接入

```shell
go get github.com/runforyou-ai/laravel-go-webpush
```

在 `bootstrap/app.go` 中注册扩展包：

```go
package bootstrap

import (
	webpush "github.com/runforyou-ai/laravel-go-webpush"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			webpush.New(),
		},
	}
}
```

通过 `notification.Send` 发送浏览器推送：

```go
type User struct {
	PushSub webpush.Subscription
}

func (u User) WebPushSubscription() webpush.Subscription { return u.PushSub }

type OrderShipped struct{}

func (OrderShipped) Messages(_ User) (notification.Messages, error) {
	return notification.Messages{
		Channels: []any{
			webpush.Message{
				Title: "订单已发货",
				Body:  "点击查看物流进度",
				Tag:   "order:1001",
			},
		},
	}, nil
}
```

## 环境变量

| 变量 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `WEBPUSH_VAPID_PUBLIC_KEY` | 静态 VAPID P-256 公钥（Base64URL 无填充） | 空 |
| `WEBPUSH_VAPID_PRIVATE_KEY` | 静态 VAPID P-256 私钥（Base64URL 无填充） | 空 |
| `WEBPUSH_VAPID_SUBJECT` | VAPID 运维联系地址（`mailto:` 或 `https://`） | 空 |
