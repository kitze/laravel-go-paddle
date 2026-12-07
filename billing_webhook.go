package paddle

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/web"
)

const billingMaxWebhookBodyBytes = 2 << 20

// BillingWebhookEvent represents a verified Paddle Billing webhook notification.
type BillingWebhookEvent struct {
	EventID        string          `json:"event_id"`
	EventType      string          `json:"event_type"`
	OccurredAt     string          `json:"occurred_at"`
	NotificationID string          `json:"notification_id,omitempty"`
	Data           json.RawMessage `json:"data"`

	// VerifiedTimestamp is the verified Unix seconds value from Paddle-Signature.
	VerifiedTimestamp int64 `json:"-"`

	// Typed event data populated based on EventType prefix.
	Subscription *BillingSubscription `json:"-"`
	Transaction  *BillingTransaction  `json:"-"`
	Customer     *BillingCustomer     `json:"-"`
	Product      *BillingProduct      `json:"-"`
	Price        *BillingPrice        `json:"-"`
	Adjustment   *BillingAdjustment   `json:"-"`
}

// SignBillingWebhook generates a Paddle Billing `Paddle-Signature` header value
// in the format `ts=<unix>;h1=<hex-hmac-sha256>` over `<ts>:<rawBody>`.
func SignBillingWebhook(secret string, timestamp int64, body []byte) (string, error) {
	key := strings.TrimSpace(secret)
	if key == "" {
		return "", ErrWebhookUnconfigured
	}
	tsStr := strconv.FormatInt(timestamp, 10)
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(tsStr))
	mac.Write([]byte(":"))
	mac.Write(body)
	return "ts=" + tsStr + ";h1=" + hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyBillingWebhook verifies a Paddle Billing `Paddle-Signature` header
// (`ts=<unix>;h1=<hex>`) using HMAC-SHA256 over `<ts>:<bodyBytes>` with
// constant-time digest comparison and replay-window tolerance.
// Multiple `h1=` signatures (secret rotation) are supported.
func VerifyBillingWebhook(
	secret, signatureHeader string,
	body []byte,
	now time.Time,
	tolerance time.Duration,
) (int64, error) {
	key := strings.TrimSpace(secret)
	if key == "" {
		return 0, ErrWebhookUnconfigured
	}
	header := strings.TrimSpace(signatureHeader)
	if header == "" {
		return 0, ErrWebhookMissingSignature
	}

	tolSecs := int64(DefaultWebhookToleranceSeconds)
	if tolerance > 0 {
		tolSecs = int64(tolerance / time.Second)
		if tolSecs < MinWebhookToleranceSeconds || tolSecs > MaxWebhookToleranceSeconds {
			return 0, ErrWebhookUnconfigured
		}
	}

	var tsRaw string
	var ts int64
	var hasTS bool
	var h1Sigs []string

	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return 0, ErrWebhookInvalidSignature
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "ts":
			if hasTS {
				return 0, ErrWebhookInvalidTimestamp
			}
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil || parsed <= 0 {
				return 0, ErrWebhookInvalidTimestamp
			}
			tsRaw = v
			ts = parsed
			hasTS = true
		case "h1":
			if v != "" {
				h1Sigs = append(h1Sigs, v)
			}
		}
	}

	if !hasTS {
		return 0, ErrWebhookInvalidTimestamp
	}
	if len(h1Sigs) == 0 {
		return 0, ErrWebhookInvalidSignature
	}

	if absDiffInt64(now.UTC().Unix(), ts) > uint64(tolSecs) {
		return 0, ErrWebhookInvalidTimestamp
	}

	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(tsRaw))
	mac.Write([]byte(":"))
	mac.Write(body)
	expected := mac.Sum(nil)

	for _, candidateHex := range h1Sigs {
		given, err := hex.DecodeString(candidateHex)
		if err != nil || len(given) != len(expected) {
			continue
		}
		if subtle.ConstantTimeCompare(given, expected) == 1 {
			return ts, nil
		}
	}
	return 0, ErrWebhookInvalidSignature
}

// ParseBillingWebhookEvent decodes a verified Paddle Billing webhook JSON body
// and populates typed fields matching the event_type prefix.
func ParseBillingWebhookEvent(body []byte) (*BillingWebhookEvent, error) {
	var ev BillingWebhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, ErrWebhookInvalidPayload
	}
	ev.EventID = strings.TrimSpace(ev.EventID)
	ev.EventType = strings.TrimSpace(ev.EventType)
	if ev.EventType == "" || len(ev.Data) == 0 {
		return nil, ErrWebhookInvalidPayload
	}

	switch {
	case strings.HasPrefix(ev.EventType, "subscription."):
		var sub BillingSubscription
		if err := json.Unmarshal(ev.Data, &sub); err != nil || strings.TrimSpace(sub.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Subscription = &sub
	case strings.HasPrefix(ev.EventType, "transaction."):
		var txn BillingTransaction
		if err := json.Unmarshal(ev.Data, &txn); err != nil || strings.TrimSpace(txn.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Transaction = &txn
	case strings.HasPrefix(ev.EventType, "customer."):
		var cust BillingCustomer
		if err := json.Unmarshal(ev.Data, &cust); err != nil || strings.TrimSpace(cust.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Customer = &cust
	case strings.HasPrefix(ev.EventType, "product."):
		var prod BillingProduct
		if err := json.Unmarshal(ev.Data, &prod); err != nil || strings.TrimSpace(prod.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Product = &prod
	case strings.HasPrefix(ev.EventType, "price."):
		var price BillingPrice
		if err := json.Unmarshal(ev.Data, &price); err != nil || strings.TrimSpace(price.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Price = &price
	case strings.HasPrefix(ev.EventType, "adjustment."):
		var adj BillingAdjustment
		if err := json.Unmarshal(ev.Data, &adj); err != nil || strings.TrimSpace(adj.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Adjustment = &adj
	}

	return &ev, nil
}

// BillingWebhookCallback handles a verified, deduplicated Paddle Billing webhook event.
type BillingWebhookCallback func(ctx context.Context, event *BillingWebhookEvent) error

// NewBillingWebhookHandler returns a Laravel web.Handler for Paddle Billing webhooks.
func NewBillingWebhookHandler(cfg Config, dedup DedupStore, onEvent BillingWebhookCallback) web.Handler {
	if dedup == nil {
		dedup = NewMemoryDedupStore()
	}
	return func(r *web.Request) *web.Response {
		status, payload, err := ProcessBillingWebhookRequest(r.Context(), cfg, dedup, r.Request, time.Now().UTC(), onEvent)
		if err != nil {
			if we, ok := err.(WebhookError); ok {
				return web.JSON(map[string]any{"error": we.Message}).WithStatus(we.Code)
			}
			return web.Fail(err)
		}
		return web.JSON(payload).WithStatus(status)
	}
}

// NewBillingWebhookHTTPHandler returns a standard net/http Handler for Paddle Billing webhooks.
func NewBillingWebhookHTTPHandler(cfg Config, dedup DedupStore, onEvent BillingWebhookCallback) http.Handler {
	if dedup == nil {
		dedup = NewMemoryDedupStore()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, payload, err := ProcessBillingWebhookRequest(r.Context(), cfg, dedup, r, time.Now().UTC(), onEvent)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			if we, ok := err.(WebhookError); ok {
				if we.Code == http.StatusMethodNotAllowed {
					w.Header().Set("Allow", http.MethodPost)
				}
				w.WriteHeader(we.Code)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": we.Message})
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Internal server error"})
			return
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(payload)
	})
}

// ProcessBillingWebhookRequest verifies the Paddle-Signature header, parses the event,
// suppresses duplicate event_ids atomically, and invokes onEvent.
func ProcessBillingWebhookRequest(
	ctx context.Context,
	cfg Config,
	dedup DedupStore,
	r *http.Request,
	now time.Time,
	onEvent BillingWebhookCallback,
) (int, map[string]any, error) {
	if !cfg.Enabled {
		return 0, nil, ErrWebhookDisabled
	}
	if r.Method != http.MethodPost {
		return 0, nil, ErrWebhookMethodNotAllowed
	}
	env, err := cfg.Environment()
	if err != nil {
		return 0, nil, ErrWebhookUnconfigured
	}
	tolSecs, err := cfg.ToleranceSeconds()
	if err != nil {
		return 0, nil, ErrWebhookUnconfigured
	}
	secret := cfg.BillingWebhookSecret()
	if secret == "" {
		return 0, nil, ErrWebhookUnconfigured
	}

	sigHeader := r.Header.Get("Paddle-Signature")
	if strings.TrimSpace(sigHeader) == "" {
		return 0, nil, ErrWebhookMissingSignature
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, billingMaxWebhookBodyBytes))
	if err != nil {
		return 0, nil, ErrWebhookInvalidPayload
	}

	verifiedTS, err := VerifyBillingWebhook(secret, sigHeader, body, now, time.Duration(tolSecs)*time.Second)
	if err != nil {
		return 0, nil, err
	}

	event, err := ParseBillingWebhookEvent(body)
	if err != nil {
		return 0, nil, err
	}
	event.VerifiedTimestamp = verifiedTS

	dedupID := event.EventID
	if dedupID == "" {
		dedupID = event.NotificationID
	}

	completed := false
	if dedup != nil && dedupID != "" {
		dedupKey := fmt.Sprintf("paddle:billing:%s:%s", env, dedupID)
		inflightKey := dedupKey + ":inflight"
		dedupTTL := cfg.DedupTTL()

		releaseKey := func(key string) {
			baseCtx := ctx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
			defer cancel()
			_ = dedup.Release(relCtx, key)
		}

		inflightTTL := min(dedupTTL, 5*time.Minute)
		if inflightTTL < time.Second {
			inflightTTL = time.Second
		}
		inflightClaimed, err := dedup.Claim(ctx, inflightKey, inflightTTL)
		if err != nil {
			return 0, nil, err
		}
		if !inflightClaimed {
			return 0, nil, ErrWebhookInProgress
		}
		defer releaseKey(inflightKey)

		claimed, err := dedup.Claim(ctx, dedupKey, dedupTTL)
		if err != nil {
			return 0, nil, err
		}
		if !claimed {
			return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
		}
		defer func() {
			if !completed {
				releaseKey(dedupKey)
			}
		}()
	}

	if onEvent != nil {
		if err := onEvent(ctx, event); err != nil {
			return 0, nil, err
		}
	}
	completed = true

	return http.StatusOK, map[string]any{"received": true}, nil
}
