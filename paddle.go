// Package paddle provides Paddle Classic 2.0 and Paddle Billing (v1/v2) API
// clients, UTF-16 PHP-serialized RSA-SHA1 Classic webhook verification,
// HMAC-SHA256 Paddle Billing webhook verification with replay protection,
// passthrough helpers, and Laravel for Go package integration.
package paddle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const (
	MinWebhookToleranceSeconds     = 1
	MaxWebhookToleranceSeconds     = 3600
	DefaultWebhookToleranceSeconds = 300
	DefaultWebhookDedupTTLSeconds  = 86400
	DefaultClassicWebhookPath      = "/webhooks/paddle/classic"
	DefaultBillingWebhookPath      = "/webhooks/paddle"
	DefaultClassicPlansCacheTTL    = time.Hour
	maxAPIResponseBytes            = 8 << 20
)

// Environment selects Paddle sandbox or production endpoints.
type Environment string

const (
	EnvSandbox    Environment = "sandbox"
	EnvProduction Environment = "production"
)

// ParseEnvironment strictly parses PADDLE_ENV ("sandbox" or "production").
func ParseEnvironment(raw string) (Environment, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "sandbox":
		return EnvSandbox, nil
	case "production", "prod", "live":
		return EnvProduction, nil
	default:
		return "", fmt.Errorf("paddle: invalid PADDLE_ENV %q; expected \"sandbox\" or \"production\"", raw)
	}
}

// ClassicVendorsBaseURL returns the Paddle Classic Vendor API 2.0 base URL.
func (e Environment) ClassicVendorsBaseURL() string {
	if e == EnvProduction {
		return "https://vendors.paddle.com/api/2.0"
	}
	return "https://sandbox-vendors.paddle.com/api/2.0"
}

// ClassicCheckoutBaseURL returns the Paddle Classic Checkout API 2.0 base URL.
func (e Environment) ClassicCheckoutBaseURL() string {
	if e == EnvProduction {
		return "https://checkout.paddle.com/api/2.0"
	}
	return "https://sandbox-checkout.paddle.com/api/2.0"
}

// BillingAPIBaseURL returns the Paddle Billing REST API base URL.
func (e Environment) BillingAPIBaseURL() string {
	if e == EnvProduction {
		return "https://api.paddle.com"
	}
	return "https://sandbox-api.paddle.com"
}

// APIError represents an error returned by the Paddle Classic or Paddle Billing API,
// or a local request/configuration validation error.
type APIError struct {
	Operation  string
	Status     int
	Code       string
	Detail     string
	Message    string
	RetryAfter time.Duration
	Err        error
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Detail != "" {
		return e.Detail
	}
	if e.Code != "" {
		return fmt.Sprintf("paddle: %s failed (code %s, status %d)", e.Operation, e.Code, e.Status)
	}
	return fmt.Sprintf("paddle: %s failed with status %d", e.Operation, e.Status)
}

// Unwrap returns the underlying transport or I/O error, if any.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// StatusCode maps Paddle API errors to safe HTTP status codes for Laravel responses.
func (e *APIError) StatusCode() int {
	switch e.Status {
	case http.StatusUnauthorized:
		// Upstream API credential errors must not surface as 401 to end users.
		return http.StatusBadGateway
	case http.StatusTooManyRequests:
		return http.StatusTooManyRequests
	case http.StatusUnprocessableEntity:
		return http.StatusUnprocessableEntity
	case http.StatusNotFound:
		return http.StatusNotFound
	case http.StatusForbidden:
		return http.StatusForbidden
	case http.StatusServiceUnavailable:
		return http.StatusServiceUnavailable
	default:
		if e.Status >= 400 && e.Status < 500 {
			return e.Status
		}
		return http.StatusBadGateway
	}
}

var (
	ErrDisabled           = &APIError{Operation: "paddle", Status: http.StatusServiceUnavailable, Message: "Paddle billing is disabled."}
	ErrMissingCredentials = &APIError{Operation: "paddle", Status: http.StatusInternalServerError, Message: "Paddle API credentials are not configured for the active environment."}
	ErrInvalidIdentifier  = &APIError{Operation: "paddle", Status: http.StatusUnprocessableEntity, Message: "paddle: identifier must be a valid non-empty value"}
)

// IsNotFound reports whether err is a Paddle 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// IsUnauthorized reports whether err is a Paddle 401 response.
func IsUnauthorized(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

// IsRateLimited reports whether err is a Paddle 429 response.
func IsRateLimited(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusTooManyRequests
}

// WebhookError represents a Paddle webhook verification or parsing failure.
type WebhookError struct {
	Code    int
	Message string
}

func (e WebhookError) Error() string   { return e.Message }
func (e WebhookError) StatusCode() int { return e.Code }

var (
	ErrWebhookDisabled         = WebhookError{Code: http.StatusNotFound, Message: "Paddle webhooks are disabled."}
	ErrWebhookUnconfigured     = WebhookError{Code: http.StatusServiceUnavailable, Message: "Paddle webhook secret or public key is not configured."}
	ErrWebhookMissingSignature = WebhookError{Code: http.StatusUnauthorized, Message: "Missing Paddle webhook signature."}
	ErrWebhookInvalidTimestamp = WebhookError{Code: http.StatusUnauthorized, Message: "Paddle webhook timestamp is invalid or outside the allowed replay window."}
	ErrWebhookInvalidSignature = WebhookError{Code: http.StatusUnauthorized, Message: "Paddle webhook signature verification failed."}
	ErrWebhookInvalidPayload   = WebhookError{Code: http.StatusBadRequest, Message: "Paddle webhook body is malformed."}
	ErrWebhookMethodNotAllowed = WebhookError{Code: http.StatusMethodNotAllowed, Message: "Method not allowed; expected POST."}
	ErrWebhookInProgress       = WebhookError{Code: http.StatusServiceUnavailable, Message: "Paddle webhook delivery is currently in progress."}
)

// DedupStore atomically claims webhook event IDs to suppress duplicate deliveries.
type DedupStore interface {
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
	Release(ctx context.Context, key string) error
}

// DedupChecker is an optional interface implemented by DedupStore backends that
// can check for an existing completion record without prematurely claiming it.
type DedupChecker interface {
	Has(ctx context.Context, key string) (bool, error)
}

// OwnedLeaseStore is an optional interface implemented by DedupStore backends that
// track lease ownership so an expired worker cannot release another worker's lease.
type OwnedLeaseStore interface {
	AcquireLease(ctx context.Context, key, owner string, ttl time.Duration) (bool, error)
	ReleaseLease(ctx context.Context, key, owner string) error
}

type dedupEntry struct {
	expires time.Time
	owner   string
}

// MemoryDedupStore is a thread-safe in-memory DedupStore with TTL eviction and lease ownership.
type MemoryDedupStore struct {
	mu        sync.Mutex
	entries   map[string]dedupEntry
	lastSweep time.Time
	nowFn     func() time.Time
}

// NewMemoryDedupStore creates a thread-safe in-memory webhook deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{entries: make(map[string]dedupEntry)}
}

// NewMemoryDedupStoreWithClock creates an in-memory store using a custom clock (useful for tests).
func NewMemoryDedupStoreWithClock(nowFn func() time.Time) *MemoryDedupStore {
	return &MemoryDedupStore{
		entries: make(map[string]dedupEntry),
		nowFn:   nowFn,
	}
}

func (s *MemoryDedupStore) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *MemoryDedupStore) sweepLocked(now time.Time) {
	if len(s.entries) > 0 && (s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= time.Minute) {
		for k, entry := range s.entries {
			if !now.Before(entry.expires) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
}

// Has reports whether key is currently active (unexpired) in the store.
func (s *MemoryDedupStore) Has(_ context.Context, key string) (bool, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	entry, exists := s.entries[key]
	if !exists {
		return false, nil
	}
	if !now.Before(entry.expires) {
		delete(s.entries, key)
		return false, nil
	}
	return true, nil
}

// Claim atomically claims key for ttl if not already active.
func (s *MemoryDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	return s.AcquireLease(context.Background(), key, "", ttl)
}

// AcquireLease atomically acquires an ownership-tagged lease on key for ttl.
func (s *MemoryDedupStore) AcquireLease(_ context.Context, key, owner string, ttl time.Duration) (bool, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]dedupEntry)
	}
	s.sweepLocked(now)
	if entry, exists := s.entries[key]; exists && now.Before(entry.expires) {
		return false, nil
	}
	s.entries[key] = dedupEntry{expires: now.Add(ttl), owner: owner}
	return true, nil
}

// Release removes key unconditionally.
func (s *MemoryDedupStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
	return nil
}

// ReleaseLease removes key only if its current owner matches owner.
func (s *MemoryDedupStore) ReleaseLease(_ context.Context, key, owner string) error {
	s.mu.Lock()
	if entry, exists := s.entries[key]; exists && entry.owner == owner {
		delete(s.entries, key)
	}
	s.mu.Unlock()
	return nil
}

func newLeaseOwnerToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func runWebhookWithDedup(
	ctx context.Context,
	cfg Config,
	dedup DedupStore,
	dedupKey string,
	invoke func() error,
) (status int, payload map[string]any, err error) {
	if dedup == nil || dedupKey == "" {
		if invoke != nil {
			if cbErr := invoke(); cbErr != nil {
				return 0, nil, cbErr
			}
		}
		return http.StatusOK, map[string]any{"received": true}, nil
	}

	inflightKey := dedupKey + ":inflight"
	dedupTTL := cfg.DedupTTL()
	inflightTTL := min(dedupTTL, 5*time.Minute)
	if inflightTTL < time.Second {
		inflightTTL = time.Second
	}

	newRelCtx := func() (context.Context, context.CancelFunc) {
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		return context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
	}

	var releaseInflight func() error
	if leaseStore, ok := dedup.(OwnedLeaseStore); ok {
		owner := newLeaseOwnerToken()
		claimed, claimErr := leaseStore.AcquireLease(ctx, inflightKey, owner, inflightTTL)
		if claimErr != nil {
			return 0, nil, claimErr
		}
		if !claimed {
			return 0, nil, ErrWebhookInProgress
		}
		releaseInflight = func() error {
			relCtx, cancel := newRelCtx()
			defer cancel()
			return leaseStore.ReleaseLease(relCtx, inflightKey, owner)
		}
	} else {
		claimed, claimErr := dedup.Claim(ctx, inflightKey, inflightTTL)
		if claimErr != nil {
			return 0, nil, claimErr
		}
		if !claimed {
			return 0, nil, ErrWebhookInProgress
		}
		releaseInflight = func() error {
			relCtx, cancel := newRelCtx()
			defer cancel()
			return dedup.Release(relCtx, inflightKey)
		}
	}

	defer func() {
		relErr := releaseInflight()
		if relErr != nil {
			if err != nil {
				err = errors.Join(err, relErr)
			} else if status == 0 {
				err = relErr
			}
		}
	}()

	// Completion-after-success lifecycle when store supports Has().
	if checker, ok := dedup.(DedupChecker); ok {
		alreadyDone, hasErr := checker.Has(ctx, dedupKey)
		if hasErr != nil {
			return 0, nil, hasErr
		}
		if alreadyDone {
			return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
		}
		if invoke != nil {
			if cbErr := invoke(); cbErr != nil {
				return 0, nil, cbErr
			}
		}
		claimed, claimErr := dedup.Claim(ctx, dedupKey, dedupTTL)
		if claimErr != nil {
			return 0, nil, claimErr
		}
		if !claimed {
			return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
		}
		return http.StatusOK, map[string]any{"received": true}, nil
	}

	// Legacy DedupStore fallback: claim before invoke and propagate any Release error on failure.
	completed := false
	claimed, claimErr := dedup.Claim(ctx, dedupKey, dedupTTL)
	if claimErr != nil {
		return 0, nil, claimErr
	}
	if !claimed {
		return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
	}
	defer func() {
		if !completed {
			relCtx, cancel := newRelCtx()
			defer cancel()
			if relErr := dedup.Release(relCtx, dedupKey); relErr != nil {
				err = errors.Join(err, relErr)
			}
		}
	}()

	if invoke != nil {
		if cbErr := invoke(); cbErr != nil {
			return 0, nil, cbErr
		}
	}
	completed = true
	return http.StatusOK, map[string]any{"received": true}, nil
}

func readBoundedAPIResponse(r io.Reader, op string) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxAPIResponseBytes+1))
	if err != nil {
		return nil, &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   fmt.Sprintf("paddle: %s read body error", op),
			Err:       err,
		}
	}
	if len(raw) > maxAPIResponseBytes {
		return nil, &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   "paddle: response exceeds size limit",
		}
	}
	return raw, nil
}

// Config configures Paddle Classic, Paddle Billing, webhook handlers, and Laravel integration.
type Config struct {
	Enabled bool
	Env     string

	// Paddle Classic 2.0 settings.
	VendorID               int
	VendorAuthCode         string
	PublicKey              string
	ClassicVendorsBaseURL  string
	ClassicCheckoutBaseURL string
	ClassicWebhookPath     string
	ClassicPlansCacheTTL   time.Duration

	// Paddle Billing (v1/v2 modern) settings.
	APIKeySandbox           string
	APIKeyProd              string
	WebhookSecretSandbox    string
	WebhookSecretProd       string
	BillingAPIBaseURL       string
	BillingAPIVersion       string
	BillingWebhookPath      string
	WebhookToleranceSeconds int
	WebhookDedupTTLSeconds  int

	// Shared HTTP client and webhook hooks.
	HTTPClient       *http.Client
	DedupStore       DedupStore
	OnClassicWebhook ClassicWebhookCallback
	OnBillingWebhook BillingWebhookCallback
}

// Environment parses and validates Config.Env (defaults to EnvSandbox when empty).
func (c Config) Environment() (Environment, error) {
	raw := strings.TrimSpace(c.Env)
	if raw == "" {
		return EnvSandbox, nil
	}
	return ParseEnvironment(raw)
}

// VendorsBaseURL resolves the active Paddle Classic Vendor API 2.0 base URL.
func (c Config) VendorsBaseURL() (string, error) {
	if custom := strings.TrimSpace(c.ClassicVendorsBaseURL); custom != "" {
		return strings.TrimRight(custom, "/"), nil
	}
	env, err := c.Environment()
	if err != nil {
		return "", err
	}
	return env.ClassicVendorsBaseURL(), nil
}

// CheckoutBaseURL resolves the active Paddle Classic Checkout API 2.0 base URL.
func (c Config) CheckoutBaseURL() (string, error) {
	if custom := strings.TrimSpace(c.ClassicCheckoutBaseURL); custom != "" {
		return strings.TrimRight(custom, "/"), nil
	}
	env, err := c.Environment()
	if err != nil {
		return "", err
	}
	return env.ClassicCheckoutBaseURL(), nil
}

// BillingBaseURL resolves the active Paddle Billing API base URL.
func (c Config) BillingBaseURL() (string, error) {
	if custom := strings.TrimSpace(c.BillingAPIBaseURL); custom != "" {
		return strings.TrimRight(custom, "/"), nil
	}
	env, err := c.Environment()
	if err != nil {
		return "", err
	}
	return env.BillingAPIBaseURL(), nil
}

// BillingAPIKey returns the trimmed Paddle Billing API key for the active environment.
func (c Config) BillingAPIKey() string {
	env, err := c.Environment()
	if err != nil {
		return ""
	}
	if env == EnvProduction {
		return strings.TrimSpace(c.APIKeyProd)
	}
	return strings.TrimSpace(c.APIKeySandbox)
}

// BillingWebhookSecret returns the trimmed Paddle Billing webhook secret for the active environment.
func (c Config) BillingWebhookSecret() string {
	env, err := c.Environment()
	if err != nil {
		return ""
	}
	if env == EnvProduction {
		return strings.TrimSpace(c.WebhookSecretProd)
	}
	return strings.TrimSpace(c.WebhookSecretSandbox)
}

// ToleranceSeconds validates and returns the Paddle Billing webhook replay window in seconds.
func (c Config) ToleranceSeconds() (int64, error) {
	secs := c.WebhookToleranceSeconds
	if secs == 0 {
		secs = DefaultWebhookToleranceSeconds
	}
	if secs < MinWebhookToleranceSeconds || secs > MaxWebhookToleranceSeconds {
		return 0, fmt.Errorf("paddle: PADDLE_WEBHOOK_TOLERANCE_SECONDS must be between %d and %d", MinWebhookToleranceSeconds, MaxWebhookToleranceSeconds)
	}
	return int64(secs), nil
}

// DedupTTL returns the deduplication TTL, clamped to at least 2*tolerance+1s.
func (c Config) DedupTTL() time.Duration {
	secs := int64(c.WebhookDedupTTLSeconds)
	if secs <= 0 {
		secs = DefaultWebhookDedupTTLSeconds
	}
	if tol, err := c.ToleranceSeconds(); err == nil {
		minSecs := 2*tol + 1
		if secs < minSecs {
			secs = minSecs
		}
	}
	const maxSecs = int64(math.MaxInt64 / time.Second)
	if secs > maxSecs {
		secs = maxSecs
	}
	return time.Duration(secs) * time.Second
}

// NormalizedClassicWebhookPath validates and normalizes ClassicWebhookPath.
func (c Config) NormalizedClassicWebhookPath() (string, error) {
	return normalizeWebhookPath(c.ClassicWebhookPath, DefaultClassicWebhookPath, "PADDLE_CLASSIC_WEBHOOK_PATH")
}

// NormalizedBillingWebhookPath validates and normalizes BillingWebhookPath.
func (c Config) NormalizedBillingWebhookPath() (string, error) {
	return normalizeWebhookPath(c.BillingWebhookPath, DefaultBillingWebhookPath, "PADDLE_WEBHOOK_PATH")
}

func normalizeWebhookPath(raw, def, envName string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		p = def
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || len(p) < 2 {
		return "", fmt.Errorf("paddle: invalid %s %q; must start with '/'", envName, p)
	}
	return strings.TrimRight(p, "/"), nil
}

// Client unifies both Paddle Classic 2.0 and Paddle Billing REST clients.
type Client struct {
	cfg     Config
	classic *ClassicClient
	billing *BillingClient
}

// NewClient creates a unified Paddle client exposing Classic() and Billing().
func NewClient(cfg Config) *Client {
	return &Client{
		cfg:     cfg,
		classic: NewClassicClient(cfg),
		billing: NewBillingClient(cfg),
	}
}

// Config returns the active configuration snapshot.
func (c *Client) Config() Config { return c.cfg }

// IsEnabled reports whether Paddle integration is enabled.
func (c *Client) IsEnabled() bool { return c.cfg.Enabled }

// Classic returns the Paddle Classic 2.0 API client.
func (c *Client) Classic() *ClassicClient { return c.classic }

// Billing returns the Paddle Billing (v1/v2) REST API client.
func (c *Client) Billing() *BillingClient { return c.billing }

// Package is the Laravel for Go package wrapper for Paddle Classic & Billing.
type Package struct {
	configure []func(*Config)
	cfg       Config
	client    *Client
	dedup     DedupStore
}

// New creates a new Paddle Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register installs Paddle services and optional webhook routes into a Laravel application.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	fallbackBillingKey := firstNonEmpty(env.String("PADDLE_BILLING_API_KEY", ""), env.String("PADDLE_API_KEY", ""))
	fallbackWebhookSecret := env.String("PADDLE_WEBHOOK_SECRET", "")
	paddleEnv := env.String("PADDLE_ENV", "")
	if strings.TrimSpace(paddleEnv) == "" {
		if env.Bool("PADDLE_PROD", false) {
			paddleEnv = string(EnvProduction)
		} else {
			paddleEnv = string(EnvSandbox)
		}
	}

	vendorID := 0
	if rawVID := strings.TrimSpace(env.String("PADDLE_VENDOR_ID", "")); rawVID != "" {
		parsed, err := strconv.Atoi(rawVID)
		if err != nil || parsed <= 0 {
			return errors.New("paddle: PADDLE_VENDOR_ID must be a positive integer")
		}
		vendorID = parsed
	}

	cfg := Config{
		Enabled:                 env.Bool("PADDLE_ENABLED", false),
		Env:                     paddleEnv,
		VendorID:                vendorID,
		VendorAuthCode:          firstNonEmpty(env.String("PADDLE_VENDOR_AUTH_CODE", ""), env.String("PADDLE_API_KEY", "")),
		PublicKey:               env.String("PADDLE_PUBLIC_KEY", ""),
		ClassicVendorsBaseURL:   env.String("PADDLE_CLASSIC_VENDORS_BASE_URL", ""),
		ClassicCheckoutBaseURL:  env.String("PADDLE_CLASSIC_CHECKOUT_BASE_URL", ""),
		ClassicWebhookPath:      env.String("PADDLE_CLASSIC_WEBHOOK_PATH", DefaultClassicWebhookPath),
		APIKeySandbox:           firstNonEmpty(env.String("PADDLE_API_KEY_SANDBOX", ""), fallbackBillingKey),
		APIKeyProd:              firstNonEmpty(env.String("PADDLE_API_KEY_PROD", ""), fallbackBillingKey),
		WebhookSecretSandbox:    firstNonEmpty(env.String("PADDLE_WEBHOOK_SECRET_SANDBOX", ""), fallbackWebhookSecret),
		WebhookSecretProd:       firstNonEmpty(env.String("PADDLE_WEBHOOK_SECRET_PROD", ""), fallbackWebhookSecret),
		BillingAPIBaseURL:       env.String("PADDLE_BILLING_API_BASE_URL", ""),
		BillingAPIVersion:       env.String("PADDLE_API_VERSION", ""),
		BillingWebhookPath:      env.String("PADDLE_WEBHOOK_PATH", DefaultBillingWebhookPath),
		WebhookToleranceSeconds: env.Int("PADDLE_WEBHOOK_TOLERANCE_SECONDS", DefaultWebhookToleranceSeconds),
		WebhookDedupTTLSeconds:  env.Int("PADDLE_WEBHOOK_DEDUP_TTL_SECONDS", DefaultWebhookDedupTTLSeconds),
	}

	for _, fn := range p.configure {
		fn(&cfg)
	}

	if _, err := cfg.Environment(); err != nil {
		return err
	}
	if _, err := cfg.ToleranceSeconds(); err != nil {
		return err
	}
	classicPath, err := cfg.NormalizedClassicWebhookPath()
	if err != nil {
		return err
	}
	billingPath, err := cfg.NormalizedBillingWebhookPath()
	if err != nil {
		return err
	}
	if cfg.OnClassicWebhook != nil && cfg.OnBillingWebhook != nil && classicPath == billingPath {
		return errors.New("paddle: classic and billing webhook paths must differ")
	}

	p.cfg = cfg
	p.client = NewClient(cfg)
	if cfg.DedupStore != nil {
		p.dedup = cfg.DedupStore
	} else {
		p.dedup = NewMemoryDedupStore()
	}

	app.Services(p)
	app.Services(p.client)
	app.Services(p.client.Classic())
	app.Services(p.client.Billing())

	if cfg.OnClassicWebhook != nil {
		handler := p.ClassicWebhookHandler(cfg.OnClassicWebhook)
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Post(classicPath, handler).Name("paddle.webhook.classic")
		})
	}
	if cfg.OnBillingWebhook != nil {
		handler := p.BillingWebhookHandler(cfg.OnBillingWebhook)
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Post(billingPath, handler).Name("paddle.webhook.billing")
		})
	}
	return nil
}

// From returns the registered Paddle *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// ClientFrom returns the registered unified Paddle *Client from ctx.
func ClientFrom(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

// ClassicClientFrom returns the registered Paddle Classic *ClassicClient from ctx.
func ClassicClientFrom(ctx context.Context) *ClassicClient {
	return laravel.ServicesOf[*ClassicClient](ctx)
}

// BillingClientFrom returns the registered Paddle Billing *BillingClient from ctx.
func BillingClientFrom(ctx context.Context) *BillingClient {
	return laravel.ServicesOf[*BillingClient](ctx)
}

// Client returns the unified Paddle client.
func (p *Package) Client() *Client { return p.client }

// Classic returns the Paddle Classic 2.0 client.
func (p *Package) Classic() *ClassicClient { return p.client.Classic() }

// Billing returns the Paddle Billing REST client.
func (p *Package) Billing() *BillingClient { return p.client.Billing() }

// Config returns the active Paddle configuration.
func (p *Package) Config() Config { return p.cfg }

// ClassicWebhookHandler returns a Laravel web.Handler for Paddle Classic webhooks.
func (p *Package) ClassicWebhookHandler(onEvent ClassicWebhookCallback) web.Handler {
	return NewClassicWebhookHandler(p.cfg, p.dedup, onEvent)
}

// ClassicWebhookHTTPHandler returns a net/http Handler for Paddle Classic webhooks.
func (p *Package) ClassicWebhookHTTPHandler(onEvent ClassicWebhookCallback) http.Handler {
	return NewClassicWebhookHTTPHandler(p.cfg, p.dedup, onEvent)
}

// BillingWebhookHandler returns a Laravel web.Handler for Paddle Billing webhooks.
func (p *Package) BillingWebhookHandler(onEvent BillingWebhookCallback) web.Handler {
	return NewBillingWebhookHandler(p.cfg, p.dedup, onEvent)
}

// BillingWebhookHTTPHandler returns a net/http Handler for Paddle Billing webhooks.
func (p *Package) BillingWebhookHTTPHandler(onEvent BillingWebhookCallback) http.Handler {
	return NewBillingWebhookHTTPHandler(p.cfg, p.dedup, onEvent)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func validPathSegment(s string) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed != "" && trimmed != "." && trimmed != ".." && !strings.ContainsAny(trimmed, "/\\")
}

func parseRetryAfter(h string) time.Duration {
	raw := strings.TrimSpace(h)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func absDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a - b)
	}
	return uint64(b - a)
}
