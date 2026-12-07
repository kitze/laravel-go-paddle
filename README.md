# laravel-go-paddle

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-paddle.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-paddle)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Paddle Classic 2.0 and Paddle Billing (v1/v2) API clients, UTF-16 PHP-serialized RSA-SHA1 Classic webhook verification, HMAC-SHA256 Paddle Billing webhook verification with replay protection, passthrough helpers, and Laravel for Go integration.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-paddle
```

## Key Features

- **Paddle Classic 2.0 client (`ClassicClient`):** Subscriptions (`GetSubscriptionUsers`, `GetSubscriptionDetails`, `UpdateSubscription`, `PauseSubscription`, `UnpauseSubscription`, `CancelSubscription`, `PreviewSubscriptionUpdate`), payments (`ListPayments`), pay links (`GeneratePayLink`), cached plans (`GetPlans`, `GetCachedPlans`), checkout prices (`GetCheckoutPrices`), entity transactions (`ListTransactions`), and alert history (`ListWebhookAlerts`).
- **UTF-16 PHP serializer & RSA-SHA1 verifier:** Exact UTF-16 code-unit key sorting (`CompareUTF16` handling BMP and surrogate pairs), PHP `serialize()` UTF-8 byte-length compatibility (`SerializeClassicPayload`), and PKCS1v15 RSA-SHA1 signature verification supporting both raw PEM (PKIX & PKCS#1) and JSON-wrapped `{"text": "..."}` public keys.
- **Passthrough builder & parser:** Structured `Passthrough` metadata with attribution priority trimming (`BuildPassthrough`) to stay within Paddle's 1000-byte limit.
- **Paddle Billing REST client (`BillingClient`):** Subscriptions, transactions, customers, products, prices, and adjustments with cursor pagination (`NextCursor`), sandbox/production environments, and structured `*APIError` handling.
- **Paddle Billing HMAC-SHA256 webhooks:** `Paddle-Signature` (`ts=...;h1=...`) constant-time verification with multi-signature rotation support, replay-window tolerance, atomic deduplication, and typed event parsing.
- **Laravel for Go & `net/http` integration:** `paddle.New(...)`, `Register(app *laravel.Registrar)`, `From(ctx)`, `ClientFrom(ctx)`, `ClassicClientFrom(ctx)`, `BillingClientFrom(ctx)`, plus `web.Handler` and `http.Handler` webhook builders.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"context"

	"github.com/kitze/laravel-go-paddle"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			paddle.New(func(cfg *paddle.Config) {
				cfg.OnClassicWebhook = func(ctx context.Context, ev paddle.ClassicWebhookEvent) error {
					pt := ev.Passthrough()
					_ = pt.EffectiveUserID()
					return nil
				}
				cfg.OnBillingWebhook = func(ctx context.Context, ev *paddle.BillingWebhookEvent) error {
					if ev.Transaction != nil {
						_ = ev.Transaction.ID
					}
					return nil
				}
			}),
		},
	}
}

// Retrieve inside any handler:
// client := paddle.ClientFrom(r.Context())
// classic := client.Classic()
// billing := client.Billing()
```

### Standalone Webhook Verification

```go
// Paddle Classic (accepts raw PEM or JSON {"text": "<pem>"})
fields, err := paddle.ParseClassicForm(rawFormBody)
if err == nil && paddle.VerifyClassicSignature(fields, publicKeyRaw) {
	// verified Classic alert
}

// Paddle Billing (Paddle-Signature: ts=...;h1=...)
ts, err := paddle.VerifyBillingWebhook(secret, r.Header.Get("Paddle-Signature"), rawBody, time.Now(), 5*time.Minute)
if err == nil {
	event, err := paddle.ParseBillingWebhookEvent(rawBody)
	_, _ = ts, event
}
```

## API Overview

| Area | Key Types & Functions |
| --- | --- |
| Package & DI | `New`, `Package.Register`, `From`, `ClientFrom`, `ClassicClientFrom`, `BillingClientFrom` |
| Paddle Classic API | `NewClassicClient`, `GetSubscriptionUsers`, `GetSubscriptionDetails`, `CancelSubscription`, `UpdateSubscription`, `PauseSubscription`, `UnpauseSubscription`, `PreviewSubscriptionUpdate`, `ListPayments`, `GeneratePayLink`, `GetPlans`, `GetCachedPlans`, `GetCheckoutPrices`, `ListTransactions`, `ListWebhookAlerts` |
| Classic Webhooks | `ParseClassicForm`, `ParsePublicKey`, `ParseRSAPublicKey`, `CompareUTF16`, `SerializeClassicPayload`, `SignClassicPayload`, `VerifyClassicSignature`, `VerifyClassicWebhook`, `NewClassicWebhookHandler`, `NewClassicWebhookHTTPHandler` |
| Passthrough | `Passthrough`, `BuildPassthrough`, `BuildPassthroughWithDropOrder`, `ParsePassthrough`, `ParsePassthroughMap`, `IsTruthyFlag` |
| Paddle Billing API | `NewBillingClient`, `ListSubscriptions`, `GetSubscription`, `UpdateSubscription`, `CancelSubscription`, `PauseSubscription`, `ResumeSubscription`, `ListTransactions`, `GetTransaction`, `CreateTransaction`, `ListCustomers`, `GetCustomer`, `CreateCustomer`, `UpdateCustomer`, `ListProducts`, `GetProduct`, `CreateProduct`, `ListPrices`, `GetPrice`, `CreatePrice`, `ListAdjustments`, `CreateAdjustment` |
| Billing Webhooks | `SignBillingWebhook`, `VerifyBillingWebhook`, `ParseBillingWebhookEvent`, `NewBillingWebhookHandler`, `NewBillingWebhookHTTPHandler`, `ProcessBillingWebhookRequest` |

## Verification

```bash
go vet ./...
go test -count=1 -race ./...
```

## License

MIT — see [LICENSE](LICENSE).
