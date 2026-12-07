package paddle

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"go.laravel.com/web"
)

const classicMaxWebhookBodyBytes = 2 << 20

var classicEventTimeRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$`)

// ClassicWebhookEvent represents parsed Paddle Classic x-www-form-urlencoded webhook fields
// where repeated keys preserve all values (matching Node querystring.parse).
type ClassicWebhookEvent map[string][]string

// Field returns the single string value for key, or ("", false) if absent or repeated.
func (e ClassicWebhookEvent) Field(key string) (string, bool) {
	vals, ok := e[key]
	if !ok || len(vals) != 1 {
		return "", false
	}
	return vals[0], true
}

// FieldString returns the single string value for key, or "" if absent or repeated.
func (e ClassicWebhookEvent) FieldString(key string) string {
	v, _ := e.Field(key)
	return v
}

// AlertName returns the Paddle Classic alert_name field.
func (e ClassicWebhookEvent) AlertName() string {
	return strings.TrimSpace(e.FieldString("alert_name"))
}

// AlertID returns the Paddle Classic alert_id field.
func (e ClassicWebhookEvent) AlertID() string {
	return strings.TrimSpace(e.FieldString("alert_id"))
}

// EventTime returns the raw Paddle Classic event_time field.
func (e ClassicWebhookEvent) EventTime() string {
	return strings.TrimSpace(e.FieldString("event_time"))
}

// ParseEventTime parses event_time ("YYYY-MM-DD HH:MM:SS" UTC or RFC3339).
func (e ClassicWebhookEvent) ParseEventTime() (time.Time, bool) {
	return ParseClassicEventTime(e.EventTime())
}

// Passthrough parses the passthrough JSON field into a typed Passthrough struct.
func (e ClassicWebhookEvent) Passthrough() Passthrough {
	return ParsePassthrough(e.FieldString("passthrough"))
}

// ParseClassicEventTime parses Paddle Classic UTC timestamps ("2006-01-02 15:04:05")
// as well as RFC3339 / RFC3339Nano strings.
func ParseClassicEventTime(raw string) (time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, false
	}
	if classicEventTimeRe.MatchString(trimmed) {
		t, err := time.Parse("2006-01-02 15:04:05", trimmed)
		if err != nil {
			return time.Time{}, false
		}
		if t.UTC().Format("2006-01-02 15:04:05") != trimmed {
			return time.Time{}, false
		}
		return t.UTC(), true
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ParseClassicForm parses an application/x-www-form-urlencoded Paddle Classic webhook body.
func ParseClassicForm(raw string) (ClassicWebhookEvent, error) {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return nil, err
	}
	out := make(ClassicWebhookEvent, len(vals))
	for k, v := range vals {
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out, nil
}

// ParsePublicKey extracts a normalized PEM RSA public key from either:
//   - raw PEM text ("-----BEGIN PUBLIC KEY-----...")
//   - JSON-wrapped {"text": "-----BEGIN PUBLIC KEY-----..."} (matching JSON.parse(raw).text)
//
// Literal "\n" sequences inside the PEM are normalized to newlines.
// Returns "" if input is empty, invalid JSON, or does not contain a PEM public key.
func ParsePublicKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	candidate := trimmed
	if strings.HasPrefix(trimmed, "{") {
		var wrapper struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
			return ""
		}
		candidate = wrapper.Text
	}
	normalized := strings.TrimSpace(strings.ReplaceAll(candidate, `\n`, "\n"))
	if !strings.Contains(normalized, "-----BEGIN") || !strings.Contains(normalized, "PUBLIC KEY-----") {
		return ""
	}
	return normalized
}

// ParseRSAPublicKey parses an RSA public key from either raw PEM or JSON {"text": "<pem>"}.
// Supports both PKIX ("PUBLIC KEY") and PKCS#1 ("RSA PUBLIC KEY") PEM blocks.
func ParseRSAPublicKey(raw string) (*rsa.PublicKey, error) {
	pemText := ParsePublicKey(raw)
	if pemText == "" {
		return nil, errors.New("paddle: invalid or empty RSA public key")
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("paddle: invalid PEM block in public key")
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("paddle: public key is not RSA")
		}
		return rsaPub, nil
	}
	rsaPub, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("paddle: parse RSA public key: %w", err)
	}
	return rsaPub, nil
}

// CompareUTF16 compares two strings in UTF-16 code-unit order (matching JavaScript/Node
// string comparison and Paddle Classic ksort compatibility for BMP and surrogate pairs).
func CompareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

// SerializeClassicPayload PHP-serializes every field except p_signature, sorted by key
// in UTF-16 code-unit order, with repeated field values comma-joined.
// PHP's s:<byteLen>:"<rawBytes>"; format uses UTF-8 byte lengths and raw unescaped bytes.
func SerializeClassicPayload(fields ClassicWebhookEvent) string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		if k == "p_signature" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return CompareUTF16(keys[i], keys[j]) < 0
	})
	var sb strings.Builder
	fmt.Fprintf(&sb, "a:%d:{", len(keys))
	for _, k := range keys {
		val := strings.Join(fields[k], ",")
		fmt.Fprintf(&sb, "s:%d:\"%s\";s:%d:\"%s\";", len(k), k, len(val), val)
	}
	sb.WriteByte('}')
	return sb.String()
}

// SignClassicPayload signs fields (excluding p_signature) with RSA-SHA1 PKCS1v15
// over the PHP-serialized payload and returns the base64-encoded p_signature value.
func SignClassicPayload(priv *rsa.PrivateKey, fields ClassicWebhookEvent) (string, error) {
	if priv == nil {
		return "", errors.New("paddle: private key is nil")
	}
	serialized := SerializeClassicPayload(fields)
	digest := sha1.Sum([]byte(serialized))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, digest[:])
	if err != nil {
		return "", fmt.Errorf("paddle: sign classic payload: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyClassicSignature verifies a Paddle Classic RSA-SHA1 p_signature over the
// UTF-16 key-sorted PHP-serialized payload. Accepts raw PEM or JSON {"text": "<pem>"}.
func VerifyClassicSignature(fields ClassicWebhookEvent, publicKeyRaw string) bool {
	return VerifyClassicWebhook(fields, publicKeyRaw) == nil
}

// VerifyClassicWebhook verifies a Paddle Classic webhook event and returns a structured
// WebhookError on failure. Accepts raw PEM or JSON {"text": "<pem>"}.
func VerifyClassicWebhook(fields ClassicWebhookEvent, publicKeyRaw string) error {
	if strings.TrimSpace(publicKeyRaw) == "" {
		return ErrWebhookUnconfigured
	}
	pubKey, err := ParseRSAPublicKey(publicKeyRaw)
	if err != nil {
		return ErrWebhookUnconfigured
	}
	sigStr, ok := fields.Field("p_signature")
	if !ok || strings.TrimSpace(sigStr) == "" {
		return ErrWebhookMissingSignature
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigStr))
	if err != nil || len(sigBytes) == 0 {
		return ErrWebhookInvalidSignature
	}
	serialized := SerializeClassicPayload(fields)
	digest := sha1.Sum([]byte(serialized))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA1, digest[:], sigBytes); err != nil {
		return ErrWebhookInvalidSignature
	}
	return nil
}

// ClassicWebhookCallback handles a verified Paddle Classic webhook event.
type ClassicWebhookCallback func(ctx context.Context, event ClassicWebhookEvent) error

// NewClassicWebhookHandler returns a Laravel web.Handler verifying Paddle Classic RSA-SHA1
// signatures, suppressing duplicate alert_ids atomically, and invoking onEvent.
func NewClassicWebhookHandler(cfg Config, dedup DedupStore, onEvent ClassicWebhookCallback) web.Handler {
	if dedup == nil {
		dedup = NewMemoryDedupStore()
	}
	return func(r *web.Request) *web.Response {
		status, payload, err := ProcessClassicWebhookRequest(r.Context(), cfg, dedup, r.Request, onEvent)
		if err != nil {
			if we, ok := err.(WebhookError); ok {
				return web.JSON(map[string]any{"error": we.Message}).WithStatus(we.Code)
			}
			return web.Fail(err)
		}
		return web.JSON(payload).WithStatus(status)
	}
}

// NewClassicWebhookHTTPHandler returns a standard net/http Handler for Paddle Classic webhooks.
func NewClassicWebhookHTTPHandler(cfg Config, dedup DedupStore, onEvent ClassicWebhookCallback) http.Handler {
	if dedup == nil {
		dedup = NewMemoryDedupStore()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, payload, err := ProcessClassicWebhookRequest(r.Context(), cfg, dedup, r, onEvent)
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

// ProcessClassicWebhookRequest validates, verifies, deduplicates (when alert_id is present),
// and dispatches a Paddle Classic webhook *http.Request.
func ProcessClassicWebhookRequest(
	ctx context.Context,
	cfg Config,
	dedup DedupStore,
	r *http.Request,
	onEvent ClassicWebhookCallback,
) (int, map[string]any, error) {
	if !cfg.Enabled {
		return 0, nil, ErrWebhookDisabled
	}
	if r.Method != http.MethodPost {
		return 0, nil, ErrWebhookMethodNotAllowed
	}
	if ParsePublicKey(cfg.PublicKey) == "" {
		return 0, nil, ErrWebhookUnconfigured
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, classicMaxWebhookBodyBytes))
	if err != nil {
		return 0, nil, ErrWebhookInvalidPayload
	}
	fields, err := ParseClassicForm(string(rawBody))
	if err != nil || len(fields) == 0 {
		return 0, nil, ErrWebhookInvalidPayload
	}

	if err := VerifyClassicWebhook(fields, cfg.PublicKey); err != nil {
		return 0, nil, err
	}

	env, err := cfg.Environment()
	if err != nil {
		return 0, nil, ErrWebhookUnconfigured
	}

	alertID := fields.AlertID()
	completed := false
	if dedup != nil && alertID != "" {
		dedupKey := fmt.Sprintf("paddle:classic:%s:%s", env, alertID)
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
		if err := onEvent(ctx, fields); err != nil {
			return 0, nil, err
		}
	}
	completed = true

	return http.StatusOK, map[string]any{"received": true}, nil
}
