package paddle

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ClassicPlan represents a Paddle Classic subscription plan.
type ClassicPlan struct {
	ID             int            `json:"id"`
	Name           string         `json:"name"`
	BillingType    string         `json:"billing_type"`
	BillingPeriod  int            `json:"billing_period"`
	TrialDays      int            `json:"trial_days"`
	InitialPrice   map[string]any `json:"initial_price"`
	RecurringPrice map[string]any `json:"recurring_price"`
}

// ClassicPaymentSummary represents last/next payment metadata on a Classic subscription.
type ClassicPaymentSummary struct {
	Amount   float64 `json:"amount"`
	Currency string  `json:"currency"`
	Date     string  `json:"date"`
}

// ClassicPayment represents a Paddle Classic subscription payment record.
type ClassicPayment struct {
	ID             int64   `json:"id"`
	SubscriptionID int64   `json:"subscription_id"`
	Amount         float64 `json:"amount"`
	Currency       string  `json:"currency"`
	PayoutDate     string  `json:"payout_date"`
	IsPaid         int     `json:"is_paid"`
	IsOneOffCharge any     `json:"is_one_off_charge,omitempty"`
	ReceiptURL     string  `json:"receipt_url"`
}

// ClassicSubscriptionUser represents a Paddle Classic subscriber record.
type ClassicSubscriptionUser struct {
	SubscriptionID     int                    `json:"subscription_id"`
	PlanID             int                    `json:"plan_id"`
	UserID             int                    `json:"user_id"`
	UserEmail          string                 `json:"user_email"`
	State              string                 `json:"state"`
	SignupDate         string                 `json:"signup_date"`
	Quantity           int                    `json:"quantity"`
	UpdateURL          string                 `json:"update_url"`
	CancelURL          string                 `json:"cancel_url"`
	PausedAt           string                 `json:"paused_at,omitempty"`
	PausedFrom         string                 `json:"paused_from,omitempty"`
	MarketingConsent   bool                   `json:"marketing_consent"`
	LastPayment        *ClassicPaymentSummary `json:"last_payment,omitempty"`
	NextPayment        *ClassicPaymentSummary `json:"next_payment,omitempty"`
	PaymentInformation json.RawMessage        `json:"payment_information,omitempty"`
}

// ClassicCheckoutPrices represents a Paddle Classic Checkout /prices response.
type ClassicCheckoutPrices struct {
	CustomerCountry string `json:"customer_country"`
	Products        []struct {
		ProductID int             `json:"product_id"`
		Currency  string          `json:"currency"`
		Price     json.RawMessage `json:"price,omitempty"`
		ListPrice json.RawMessage `json:"list_price,omitempty"`
	} `json:"products"`
}

// ClassicTransaction represents a Paddle Classic entity transaction record.
type ClassicTransaction struct {
	OrderID        string          `json:"order_id"`
	CheckoutID     string          `json:"checkout_id"`
	Amount         string          `json:"amount"`
	Currency       string          `json:"currency"`
	Status         string          `json:"status"`
	CreatedAt      string          `json:"created_at"`
	Passthrough    string          `json:"passthrough,omitempty"`
	ProductID      int             `json:"product_id,omitempty"`
	IsSubscription bool            `json:"is_subscription,omitempty"`
	ReceiptURL     string          `json:"receipt_url,omitempty"`
	User           json.RawMessage `json:"user,omitempty"`
}

// ClassicWebhookAlert represents a single alert entry returned by POST /alert/webhooks.
type ClassicWebhookAlert struct {
	ID        int64          `json:"id"`
	AlertName string         `json:"alert_name"`
	Status    string         `json:"status"`
	CreatedAt string         `json:"created_at"`
	UpdatedAt string         `json:"updated_at"`
	Attempts  int            `json:"attempts"`
	Fields    map[string]any `json:"fields"`
}

// ClassicWebhookAlertsPage is the paginated response of POST /alert/webhooks.
type ClassicWebhookAlertsPage struct {
	CurrentPage   int                   `json:"current_page"`
	TotalPages    int                   `json:"total_pages"`
	AlertsPerPage int                   `json:"alerts_per_page"`
	TotalAlerts   int                   `json:"total_alerts"`
	QueryHead     string                `json:"query_head,omitempty"`
	QueryTail     string                `json:"query_tail,omitempty"`
	Data          []ClassicWebhookAlert `json:"data"`
}

// ListClassicSubscriptionUsersOptions filters POST /subscription/users.
type ListClassicSubscriptionUsersOptions struct {
	SubscriptionID int
	PlanID         int
	State          string
	Page           int
	ResultsPerPage int
}

// ListClassicPaymentsOptions filters POST /subscription/payments.
type ListClassicPaymentsOptions struct {
	SubscriptionID int
	PlanID         int
	IsPaid         *int
	From           string
	To             string
	IsOneOffCharge *bool
}

// ListClassicWebhookAlertsOptions filters POST /alert/webhooks.
type ListClassicWebhookAlertsOptions struct {
	Page          int
	AlertsPerPage int
	QueryHead     string
	QueryTail     string
}

type classicEnvelope struct {
	Success  bool            `json:"success"`
	Response json.RawMessage `json:"response"`
	Error    *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type plansFlight struct {
	done  chan struct{}
	gen   uint64
	plans []ClassicPlan
	err   error
}

// ClassicClient calls Paddle Classic Vendor API 2.0 and Checkout API 2.0.
type ClassicClient struct {
	cfg           Config
	http          *http.Client
	plansCacheTTL time.Duration

	plansMu       sync.Mutex
	cachedPlans   []ClassicPlan
	plansExpires  time.Time
	plansGen      uint64
	plansInflight *plansFlight
}

// NewClassicClient creates a Paddle Classic 2.0 API client.
func NewClassicClient(cfg Config) *ClassicClient {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	ttl := cfg.ClassicPlansCacheTTL
	if ttl <= 0 {
		ttl = DefaultClassicPlansCacheTTL
	}
	return &ClassicClient{
		cfg:           cfg,
		http:          hc,
		plansCacheTTL: ttl,
	}
}

// Config returns the client's configuration snapshot.
func (c *ClassicClient) Config() Config { return c.cfg }

// ClearPlansCache empties the in-memory Paddle Classic plans cache and invalidates in-flight refreshes.
func (c *ClassicClient) ClearPlansCache() {
	c.plansMu.Lock()
	c.plansGen++
	c.cachedPlans = nil
	c.plansExpires = time.Time{}
	c.plansInflight = nil
	c.plansMu.Unlock()
}

// GetSubscriptionUsers fetches Paddle Classic subscription users (POST /subscription/users).
func (c *ClassicClient) GetSubscriptionUsers(ctx context.Context, opts ListClassicSubscriptionUsersOptions) ([]ClassicSubscriptionUser, error) {
	params := map[string]any{}
	if opts.SubscriptionID > 0 {
		params["subscription_id"] = opts.SubscriptionID
	}
	if opts.PlanID > 0 {
		params["plan_id"] = opts.PlanID
	}
	if strings.TrimSpace(opts.State) != "" {
		params["state"] = strings.TrimSpace(opts.State)
	}
	if opts.Page > 0 {
		params["page"] = opts.Page
	}
	if opts.ResultsPerPage > 0 {
		params["results_per_page"] = opts.ResultsPerPage
	}
	var out []ClassicSubscriptionUser
	if err := c.doVendor(ctx, "classic_subscription_users", "subscription/users", params, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetSubscriptionDetails fetches the first subscription user matching subscriptionID,
// returning (nil, nil) if no records are returned.
func (c *ClassicClient) GetSubscriptionDetails(ctx context.Context, subscriptionID int) (*ClassicSubscriptionUser, error) {
	if subscriptionID <= 0 {
		return nil, &APIError{Operation: "classic_subscription_details", Status: http.StatusUnprocessableEntity, Message: "paddle: subscription_id must be positive"}
	}
	users, err := c.GetSubscriptionUsers(ctx, ListClassicSubscriptionUsersOptions{SubscriptionID: subscriptionID})
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, nil
	}
	return &users[0], nil
}

// CancelSubscription cancels a Paddle Classic subscription (POST /subscription/users_cancel).
func (c *ClassicClient) CancelSubscription(ctx context.Context, subscriptionID int) error {
	if subscriptionID <= 0 {
		return &APIError{Operation: "classic_cancel_subscription", Status: http.StatusUnprocessableEntity, Message: "paddle: subscription_id must be positive"}
	}
	return c.doVendor(ctx, "classic_cancel_subscription", "subscription/users_cancel", map[string]any{
		"subscription_id": subscriptionID,
	}, nil)
}

// UpdateSubscription updates a Paddle Classic subscription (POST /subscription/users/update).
func (c *ClassicClient) UpdateSubscription(ctx context.Context, params map[string]any) (json.RawMessage, error) {
	if len(params) == 0 {
		return nil, &APIError{Operation: "classic_update_subscription", Status: http.StatusUnprocessableEntity, Message: "paddle: update params must not be empty"}
	}
	var raw json.RawMessage
	if err := c.doVendor(ctx, "classic_update_subscription", "subscription/users/update", params, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// PauseSubscription pauses a Paddle Classic subscription.
func (c *ClassicClient) PauseSubscription(ctx context.Context, subscriptionID int) (json.RawMessage, error) {
	if subscriptionID <= 0 {
		return nil, &APIError{Operation: "classic_pause_subscription", Status: http.StatusUnprocessableEntity, Message: "paddle: subscription_id must be positive"}
	}
	return c.UpdateSubscription(ctx, map[string]any{
		"subscription_id": subscriptionID,
		"pause":           true,
	})
}

// UnpauseSubscription resumes a paused Paddle Classic subscription.
func (c *ClassicClient) UnpauseSubscription(ctx context.Context, subscriptionID int) (json.RawMessage, error) {
	if subscriptionID <= 0 {
		return nil, &APIError{Operation: "classic_unpause_subscription", Status: http.StatusUnprocessableEntity, Message: "paddle: subscription_id must be positive"}
	}
	return c.UpdateSubscription(ctx, map[string]any{
		"subscription_id": subscriptionID,
		"pause":           false,
	})
}

// PreviewSubscriptionUpdate previews a Paddle Classic plan/price update (POST /subscription/preview_update).
func (c *ClassicClient) PreviewSubscriptionUpdate(ctx context.Context, params map[string]any) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := c.doVendor(ctx, "classic_preview_update", "subscription/preview_update", params, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ListPayments lists subscription payments (POST /subscription/payments).
func (c *ClassicClient) ListPayments(ctx context.Context, opts ListClassicPaymentsOptions) ([]ClassicPayment, error) {
	params := map[string]any{}
	if opts.SubscriptionID > 0 {
		params["subscription_id"] = opts.SubscriptionID
	}
	if opts.PlanID > 0 {
		params["plan"] = opts.PlanID
	}
	if opts.IsPaid != nil {
		params["is_paid"] = *opts.IsPaid
	}
	if strings.TrimSpace(opts.From) != "" {
		params["from"] = strings.TrimSpace(opts.From)
	}
	if strings.TrimSpace(opts.To) != "" {
		params["to"] = strings.TrimSpace(opts.To)
	}
	if opts.IsOneOffCharge != nil {
		params["is_one_off_charge"] = *opts.IsOneOffCharge
	}
	var out []ClassicPayment
	if err := c.doVendor(ctx, "classic_list_payments", "subscription/payments", params, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GeneratePayLink generates a Paddle Classic custom checkout URL (POST /product/generate_pay_link).
func (c *ClassicClient) GeneratePayLink(ctx context.Context, params map[string]any) (string, error) {
	var out struct {
		URL string `json:"url"`
	}
	if err := c.doVendor(ctx, "classic_generate_pay_link", "product/generate_pay_link", params, &out); err != nil {
		return "", err
	}
	if strings.TrimSpace(out.URL) == "" {
		return "", &APIError{
			Operation: "classic_generate_pay_link",
			Status:    http.StatusBadGateway,
			Message:   "paddle: classic_generate_pay_link returned empty pay link URL",
		}
	}
	return out.URL, nil
}

// GetPlans fetches all Paddle Classic subscription plans (POST /subscription/plans).
func (c *ClassicClient) GetPlans(ctx context.Context) ([]ClassicPlan, error) {
	var out []ClassicPlan
	if err := c.doVendor(ctx, "classic_get_plans", "subscription/plans", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetCachedPlans returns cached Paddle Classic plans for up to ClassicPlansCacheTTL.
// Concurrent cache misses are coalesced, returned maps are deep-copied, and empty catalogs are cached.
func (c *ClassicClient) GetCachedPlans(ctx context.Context) ([]ClassicPlan, error) {
	if !c.cfg.Enabled {
		return nil, ErrDisabled
	}

	now := time.Now()
	c.plansMu.Lock()
	if !c.plansExpires.IsZero() && now.Before(c.plansExpires) {
		cp := cloneClassicPlans(c.cachedPlans)
		c.plansMu.Unlock()
		return cp, nil
	}
	if c.plansInflight != nil && c.plansInflight.gen == c.plansGen {
		flight := c.plansInflight
		c.plansMu.Unlock()
		select {
		case <-flight.done:
			if flight.err != nil {
				return nil, flight.err
			}
			return cloneClassicPlans(flight.plans), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	flight := &plansFlight{
		done: make(chan struct{}),
		gen:  c.plansGen,
	}
	c.plansInflight = flight
	c.plansMu.Unlock()

	fetched, err := c.GetPlans(ctx)

	c.plansMu.Lock()
	if c.plansInflight == flight {
		c.plansInflight = nil
	}
	if err == nil {
		flight.plans = cloneClassicPlans(fetched)
		if c.plansGen == flight.gen {
			c.cachedPlans = cloneClassicPlans(fetched)
			c.plansExpires = time.Now().Add(c.plansCacheTTL)
		}
	} else {
		flight.err = err
	}
	close(flight.done)
	c.plansMu.Unlock()

	if err != nil {
		return nil, err
	}
	return cloneClassicPlans(fetched), nil
}

func cloneClassicPlans(plans []ClassicPlan) []ClassicPlan {
	if plans == nil {
		return nil
	}
	out := make([]ClassicPlan, len(plans))
	for i, p := range plans {
		cp := p
		cp.InitialPrice = cloneAnyMap(p.InitialPrice)
		cp.RecurringPrice = cloneAnyMap(p.RecurringPrice)
		out[i] = cp
	}
	return out
}

func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAnyVal(v)
	}
	return out
}

func cloneAnyVal(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneAnyMap(x)
	case []any:
		if x == nil {
			return nil
		}
		cp := make([]any, len(x))
		for i, elem := range x {
			cp[i] = cloneAnyVal(elem)
		}
		return cp
	default:
		return v
	}
}

// GetCheckoutPrices fetches localized checkout prices from the Paddle Classic Checkout API (GET /prices).
func (c *ClassicClient) GetCheckoutPrices(ctx context.Context, params map[string]any) (*ClassicCheckoutPrices, error) {
	var out ClassicCheckoutPrices
	if err := c.doCheckout(ctx, "classic_checkout_prices", "prices", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListTransactions fetches transactions for an entity ("user", "subscription", "order", "checkout", or "product").
func (c *ClassicClient) ListTransactions(ctx context.Context, entity, id string, page int) ([]ClassicTransaction, error) {
	entity = strings.TrimSpace(entity)
	id = strings.TrimSpace(id)
	if !validPathSegment(entity) || !validPathSegment(id) {
		return nil, ErrInvalidIdentifier
	}
	params := map[string]any{}
	if page > 0 {
		params["page"] = page
	}
	path := url.PathEscape(entity) + "/" + url.PathEscape(id) + "/transactions"
	var out []ClassicTransaction
	if err := c.doVendor(ctx, "classic_list_transactions", path, params, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListWebhookAlerts fetches historical webhook deliveries (POST /alert/webhooks).
func (c *ClassicClient) ListWebhookAlerts(ctx context.Context, opts ListClassicWebhookAlertsOptions) (*ClassicWebhookAlertsPage, error) {
	params := map[string]any{}
	if opts.Page > 0 {
		params["page"] = opts.Page
	}
	if opts.AlertsPerPage > 0 {
		params["alerts_per_page"] = opts.AlertsPerPage
	}
	if strings.TrimSpace(opts.QueryHead) != "" {
		params["query_head"] = strings.TrimSpace(opts.QueryHead)
	}
	if strings.TrimSpace(opts.QueryTail) != "" {
		params["query_tail"] = strings.TrimSpace(opts.QueryTail)
	}
	var out ClassicWebhookAlertsPage
	if err := c.doVendor(ctx, "classic_list_webhook_alerts", "alert/webhooks", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *ClassicClient) doVendor(ctx context.Context, op, path string, params map[string]any, dst any) error {
	if !c.cfg.Enabled {
		return ErrDisabled
	}
	if c.cfg.VendorID <= 0 || strings.TrimSpace(c.cfg.VendorAuthCode) == "" {
		return ErrMissingCredentials
	}
	base, err := c.cfg.VendorsBaseURL()
	if err != nil {
		return &APIError{Operation: op, Status: http.StatusInternalServerError, Message: err.Error()}
	}
	bodyMap := map[string]any{
		"vendor_id":        c.cfg.VendorID,
		"vendor_auth_code": strings.TrimSpace(c.cfg.VendorAuthCode),
	}
	for k, v := range params {
		if v != nil {
			bodyMap[k] = v
		}
	}
	raw, err := json.Marshal(bodyMap)
	if err != nil {
		return fmt.Errorf("paddle: marshal %s request: %w", op, err)
	}
	endpoint := base + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("paddle: build %s request: %w", op, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return c.executeEnvelope(op, req, dst)
}

func (c *ClassicClient) doCheckout(ctx context.Context, op, path string, params map[string]any, dst any) error {
	if !c.cfg.Enabled {
		return ErrDisabled
	}
	base, err := c.cfg.CheckoutBaseURL()
	if err != nil {
		return &APIError{Operation: op, Status: http.StatusInternalServerError, Message: err.Error()}
	}
	q := url.Values{}
	for k, v := range params {
		if v == nil {
			continue
		}
		switch x := v.(type) {
		case []string:
			for _, item := range x {
				q.Add(k+"[]", item)
			}
		case []int:
			for _, item := range x {
				q.Add(k+"[]", strconv.Itoa(item))
			}
		default:
			q.Add(k, fmt.Sprint(x))
		}
	}
	endpoint := base + "/" + strings.TrimLeft(path, "/")
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("paddle: build %s request: %w", op, err)
	}
	req.Header.Set("Accept", "application/json")
	return c.executeEnvelope(op, req, dst)
}

func (c *ClassicClient) executeEnvelope(op string, req *http.Request, dst any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   fmt.Sprintf("paddle: %s transport error", op),
			Err:       err,
		}
	}
	defer resp.Body.Close()

	raw, err := readBoundedAPIResponse(resp.Body, op)
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			Operation: op,
			Status:    resp.StatusCode,
			Message:   fmt.Sprintf("paddle: %s failed with HTTP %d", op, resp.StatusCode),
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			apiErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		}
		var env classicEnvelope
		if json.Unmarshal(raw, &env) == nil && env.Error != nil {
			apiErr.Code = strconv.Itoa(env.Error.Code)
			if env.Error.Message != "" {
				apiErr.Message = env.Error.Message
			}
		}
		return apiErr
	}

	var env classicEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("paddle: decode %s envelope: %w", op, err)
	}
	if !env.Success {
		apiErr := &APIError{
			Operation: op,
			Status:    http.StatusBadRequest,
			Message:   "paddle: classic API returned success=false",
		}
		if env.Error != nil {
			apiErr.Code = strconv.Itoa(env.Error.Code)
			if env.Error.Message != "" {
				apiErr.Message = env.Error.Message
			}
			// Paddle Classic error 107 = Invalid vendor_auth_code / authentication failure.
			if env.Error.Code == 107 {
				apiErr.Status = http.StatusUnauthorized
			}
		}
		return apiErr
	}

	if dst != nil {
		trimmed := bytes.TrimSpace(env.Response)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return &APIError{
				Operation: op,
				Status:    http.StatusBadGateway,
				Message:   fmt.Sprintf("paddle: %s returned empty response payload", op),
			}
		}
		if err := json.Unmarshal(trimmed, dst); err != nil {
			return fmt.Errorf("paddle: decode %s response: %w", op, err)
		}
	}
	return nil
}
