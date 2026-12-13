package paddle

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// BillingPagination holds cursor pagination metadata returned by Paddle Billing list endpoints.
type BillingPagination struct {
	PerPage        int    `json:"per_page"`
	Next           string `json:"next,omitempty"`
	HasMore        bool   `json:"has_more"`
	EstimatedTotal int    `json:"estimated_total,omitempty"`
}

// NextCursor extracts the "after" query parameter from BillingPagination.Next, if present.
func (p BillingPagination) NextCursor() string {
	if !p.HasMore || strings.TrimSpace(p.Next) == "" {
		return ""
	}
	u, err := url.Parse(p.Next)
	if err != nil {
		return ""
	}
	return u.Query().Get("after")
}

// BillingResponseMeta holds response metadata returned by Paddle Billing API endpoints.
type BillingResponseMeta struct {
	RequestID  string             `json:"request_id,omitempty"`
	Pagination *BillingPagination `json:"pagination,omitempty"`
}

// BillingMoney represents a minor-unit amount and ISO currency code in Paddle Billing.
type BillingMoney struct {
	Amount       string `json:"amount"`
	CurrencyCode string `json:"currency_code"`
}

// BillingCycle represents a recurring billing interval and frequency.
type BillingCycle struct {
	Interval  string `json:"interval"` // day, week, month, year
	Frequency int    `json:"frequency"`
}

// BillingTimePeriod represents a start/end timestamp window.
type BillingTimePeriod struct {
	StartsAt string `json:"starts_at,omitempty"`
	EndsAt   string `json:"ends_at,omitempty"`
}

// BillingProduct represents a Paddle Billing product.
type BillingProduct struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	TaxCategory string         `json:"tax_category,omitempty"`
	Type        string         `json:"type,omitempty"`
	Description *string        `json:"description,omitempty"`
	ImageURL    *string        `json:"image_url,omitempty"`
	CustomData  map[string]any `json:"custom_data,omitempty"`
	Status      string         `json:"status,omitempty"`
	CreatedAt   string         `json:"created_at,omitempty"`
	UpdatedAt   string         `json:"updated_at,omitempty"`
	Prices      []BillingPrice `json:"prices,omitempty"`
}

// BillingPrice represents a Paddle Billing price.
type BillingPrice struct {
	ID           string         `json:"id"`
	ProductID    string         `json:"product_id"`
	Name         string         `json:"name,omitempty"`
	Description  string         `json:"description,omitempty"`
	Type         string         `json:"type,omitempty"`
	BillingCycle *BillingCycle  `json:"billing_cycle,omitempty"`
	TrialPeriod  *BillingCycle  `json:"trial_period,omitempty"`
	TaxMode      string         `json:"tax_mode,omitempty"`
	UnitPrice    BillingMoney   `json:"unit_price"`
	CustomData   map[string]any `json:"custom_data,omitempty"`
	Status       string         `json:"status,omitempty"`
	CreatedAt    string         `json:"created_at,omitempty"`
	UpdatedAt    string         `json:"updated_at,omitempty"`
}

// BillingCustomer represents a Paddle Billing customer.
type BillingCustomer struct {
	ID               string         `json:"id"`
	Name             *string        `json:"name,omitempty"`
	Email            string         `json:"email"`
	MarketingConsent bool           `json:"marketing_consent,omitempty"`
	Status           string         `json:"status,omitempty"`
	Locale           string         `json:"locale,omitempty"`
	CustomData       map[string]any `json:"custom_data,omitempty"`
	CreatedAt        string         `json:"created_at,omitempty"`
	UpdatedAt        string         `json:"updated_at,omitempty"`
}

// BillingSubscriptionItem represents a priced line item on a Paddle Billing subscription.
type BillingSubscriptionItem struct {
	Status             string          `json:"status,omitempty"`
	Quantity           int             `json:"quantity"`
	Recurring          bool            `json:"recurring,omitempty"`
	CreatedAt          string          `json:"created_at,omitempty"`
	UpdatedAt          string          `json:"updated_at,omitempty"`
	NextBilledAt       *string         `json:"next_billed_at,omitempty"`
	PreviouslyBilledAt *string         `json:"previously_billed_at,omitempty"`
	Price              BillingPrice    `json:"price"`
	Product            *BillingProduct `json:"product,omitempty"`
}

// BillingScheduledChange represents a scheduled pause, resume, or cancel on a subscription.
type BillingScheduledChange struct {
	Action      string `json:"action"`
	EffectiveAt string `json:"effective_at,omitempty"`
	ResumeAt    string `json:"resume_at,omitempty"`
}

// BillingSubscription represents a Paddle Billing subscription.
type BillingSubscription struct {
	ID                   string                    `json:"id"`
	Status               string                    `json:"status"`
	CustomerID           string                    `json:"customer_id"`
	AddressID            string                    `json:"address_id,omitempty"`
	BusinessID           *string                   `json:"business_id,omitempty"`
	CurrencyCode         string                    `json:"currency_code"`
	CreatedAt            string                    `json:"created_at,omitempty"`
	UpdatedAt            string                    `json:"updated_at,omitempty"`
	StartedAt            *string                   `json:"started_at,omitempty"`
	FirstBilledAt        *string                   `json:"first_billed_at,omitempty"`
	NextBilledAt         *string                   `json:"next_billed_at,omitempty"`
	PausedAt             *string                   `json:"paused_at,omitempty"`
	CanceledAt           *string                   `json:"canceled_at,omitempty"`
	CollectionMode       string                    `json:"collection_mode,omitempty"`
	BillingCycle         *BillingCycle             `json:"billing_cycle,omitempty"`
	CurrentBillingPeriod *BillingTimePeriod        `json:"current_billing_period,omitempty"`
	ScheduledChange      *BillingScheduledChange   `json:"scheduled_change,omitempty"`
	CustomData           map[string]any            `json:"custom_data,omitempty"`
	Items                []BillingSubscriptionItem `json:"items,omitempty"`
}

// BillingTransactionTotals represents totals inside a Paddle Billing transaction.
type BillingTransactionTotals struct {
	Subtotal     string `json:"subtotal,omitempty"`
	Discount     string `json:"discount,omitempty"`
	Tax          string `json:"tax,omitempty"`
	Total        string `json:"total,omitempty"`
	Credit       string `json:"credit,omitempty"`
	Balance      string `json:"balance,omitempty"`
	GrandTotal   string `json:"grand_total,omitempty"`
	Fee          string `json:"fee,omitempty"`
	Earnings     string `json:"earnings,omitempty"`
	CurrencyCode string `json:"currency_code,omitempty"`
}

// BillingTransactionLineItem represents a calculated line item on a Paddle Billing transaction,
// including the line-item ID required to build partial adjustment requests.
type BillingTransactionLineItem struct {
	ID         string                    `json:"id"`
	PriceID    string                    `json:"price_id,omitempty"`
	Quantity   int                       `json:"quantity,omitempty"`
	TaxRate    string                    `json:"tax_rate,omitempty"`
	UnitTotals *BillingTransactionTotals `json:"unit_totals,omitempty"`
	Totals     *BillingTransactionTotals `json:"totals,omitempty"`
}

// BillingTransactionDetails holds calculated totals and line items for a transaction.
type BillingTransactionDetails struct {
	Totals         *BillingTransactionTotals    `json:"totals,omitempty"`
	AdjustedTotals *BillingTransactionTotals    `json:"adjusted_totals,omitempty"`
	LineItems      []BillingTransactionLineItem `json:"line_items,omitempty"`
}

// BillingTransactionItem represents an item on a Paddle Billing transaction.
type BillingTransactionItem struct {
	PriceID  string          `json:"price_id,omitempty"`
	Quantity int             `json:"quantity"`
	Price    *BillingPrice   `json:"price,omitempty"`
	Product  *BillingProduct `json:"product,omitempty"`
}

// BillingTransaction represents a Paddle Billing transaction.
type BillingTransaction struct {
	ID             string                     `json:"id"`
	Status         string                     `json:"status"`
	CustomerID     *string                    `json:"customer_id,omitempty"`
	SubscriptionID *string                    `json:"subscription_id,omitempty"`
	InvoiceID      *string                    `json:"invoice_id,omitempty"`
	InvoiceNumber  *string                    `json:"invoice_number,omitempty"`
	CurrencyCode   string                     `json:"currency_code"`
	Origin         string                     `json:"origin,omitempty"`
	CollectionMode string                     `json:"collection_mode,omitempty"`
	CreatedAt      string                     `json:"created_at,omitempty"`
	UpdatedAt      string                     `json:"updated_at,omitempty"`
	BilledAt       *string                    `json:"billed_at,omitempty"`
	CustomData     map[string]any             `json:"custom_data,omitempty"`
	Items          []BillingTransactionItem   `json:"items,omitempty"`
	Details        *BillingTransactionDetails `json:"details,omitempty"`
	Checkout       *struct {
		URL string `json:"url,omitempty"`
	} `json:"checkout,omitempty"`
}

// BillingAdjustmentItem represents an individual item on a Paddle Billing adjustment.
type BillingAdjustmentItem struct {
	ID     string `json:"id,omitempty"`
	ItemID string `json:"item_id"`
	Type   string `json:"type"` // full, partial, tax, prorated
	Amount string `json:"amount,omitempty"`
}

// BillingAdjustment represents a Paddle Billing refund/credit/chargeback adjustment.
type BillingAdjustment struct {
	ID             string                    `json:"id"`
	Action         string                    `json:"action"` // refund, credit, chargeback, etc.
	TransactionID  string                    `json:"transaction_id"`
	SubscriptionID *string                   `json:"subscription_id,omitempty"`
	CustomerID     string                    `json:"customer_id,omitempty"`
	Reason         string                    `json:"reason,omitempty"`
	CurrencyCode   string                    `json:"currency_code,omitempty"`
	Status         string                    `json:"status,omitempty"`
	Items          []BillingAdjustmentItem   `json:"items,omitempty"`
	Totals         *BillingTransactionTotals `json:"totals,omitempty"`
	CreatedAt      string                    `json:"created_at,omitempty"`
	UpdatedAt      string                    `json:"updated_at,omitempty"`
}

// BillingListResponse wraps a paginated list returned by Paddle Billing API.
type BillingListResponse[T any] struct {
	Data []T                 `json:"data"`
	Meta BillingResponseMeta `json:"meta"`
}

// ListBillingSubscriptionsOptions filters GET /subscriptions.
type ListBillingSubscriptionsOptions struct {
	CustomerID []string
	PriceID    []string
	Status     []string
	After      string
	PerPage    int
	OrderBy    string
}

// ListBillingTransactionsOptions filters GET /transactions.
type ListBillingTransactionsOptions struct {
	CustomerID     []string
	SubscriptionID []string
	Status         []string
	Include        []string
	After          string
	PerPage        int
	OrderBy        string
}

// ListBillingCustomersOptions filters GET /customers.
type ListBillingCustomersOptions struct {
	Email   []string
	Status  []string
	Search  string
	After   string
	PerPage int
}

// ListBillingProductsOptions filters GET /products.
type ListBillingProductsOptions struct {
	Status  []string
	Type    string
	Include []string
	After   string
	PerPage int
}

// ListBillingPricesOptions filters GET /prices.
type ListBillingPricesOptions struct {
	ProductID []string
	Status    []string
	Recurring *bool
	After     string
	PerPage   int
}

// ListBillingAdjustmentsOptions filters GET /adjustments.
type ListBillingAdjustmentsOptions struct {
	TransactionID  []string
	SubscriptionID []string
	CustomerID     []string
	Action         string
	Status         []string
	After          string
	PerPage        int
}

// CreateBillingCustomerRequest is the body for POST /customers.
type CreateBillingCustomerRequest struct {
	Email      string         `json:"email"`
	Name       string         `json:"name,omitempty"`
	Locale     string         `json:"locale,omitempty"`
	CustomData map[string]any `json:"custom_data,omitempty"`
}

// UpdateBillingCustomerRequest is the body for PATCH /customers/{id}.
// Use ClearName, ClearLocale, or ClearCustomData to explicitly emit JSON null
// for nullable fields while leaving unset fields omitted.
type UpdateBillingCustomerRequest struct {
	Email           *string        `json:"email,omitempty"`
	Name            *string        `json:"name,omitempty"`
	Status          *string        `json:"status,omitempty"`
	Locale          *string        `json:"locale,omitempty"`
	CustomData      map[string]any `json:"custom_data,omitempty"`
	ClearName       bool           `json:"-"`
	ClearLocale     bool           `json:"-"`
	ClearCustomData bool           `json:"-"`
}

// MarshalJSON preserves partial-update omission while allowing explicit null clearing
// and empty map serialization for custom_data.
func (r UpdateBillingCustomerRequest) MarshalJSON() ([]byte, error) {
	payload := make(map[string]any)
	if r.Email != nil {
		payload["email"] = *r.Email
	}
	if r.ClearName {
		payload["name"] = nil
	} else if r.Name != nil {
		payload["name"] = *r.Name
	}
	if r.Status != nil {
		payload["status"] = *r.Status
	}
	if r.ClearLocale {
		payload["locale"] = nil
	} else if r.Locale != nil {
		payload["locale"] = *r.Locale
	}
	if r.ClearCustomData {
		payload["custom_data"] = nil
	} else if r.CustomData != nil {
		payload["custom_data"] = r.CustomData
	}
	return json.Marshal(payload)
}

// CreateBillingProductRequest is the body for POST /products.
type CreateBillingProductRequest struct {
	Name        string         `json:"name"`
	TaxCategory string         `json:"tax_category"`
	Type        string         `json:"type,omitempty"`
	Description string         `json:"description,omitempty"`
	ImageURL    string         `json:"image_url,omitempty"`
	CustomData  map[string]any `json:"custom_data,omitempty"`
}

// CreateBillingPriceRequest is the body for POST /prices.
type CreateBillingPriceRequest struct {
	ProductID    string         `json:"product_id"`
	Description  string         `json:"description"`
	Name         string         `json:"name,omitempty"`
	Type         string         `json:"type,omitempty"`
	BillingCycle *BillingCycle  `json:"billing_cycle,omitempty"`
	TrialPeriod  *BillingCycle  `json:"trial_period,omitempty"`
	TaxMode      string         `json:"tax_mode,omitempty"`
	UnitPrice    BillingMoney   `json:"unit_price"`
	CustomData   map[string]any `json:"custom_data,omitempty"`
}

// CreateBillingTransactionRequest is the body for POST /transactions.
type CreateBillingTransactionRequest struct {
	Items          []BillingTransactionItem `json:"items"`
	CustomerID     string                   `json:"customer_id,omitempty"`
	CurrencyCode   string                   `json:"currency_code,omitempty"`
	CollectionMode string                   `json:"collection_mode,omitempty"`
	CustomData     map[string]any           `json:"custom_data,omitempty"`
}

// CreateBillingAdjustmentRequest is the body for POST /adjustments.
type CreateBillingAdjustmentRequest struct {
	Action        string                  `json:"action"` // refund, credit, etc.
	TransactionID string                  `json:"transaction_id"`
	Reason        string                  `json:"reason"`
	Type          string                  `json:"type,omitempty"` // full or partial
	Items         []BillingAdjustmentItem `json:"items,omitempty"`
}

// CancelBillingSubscriptionRequest is the body for POST /subscriptions/{id}/cancel.
type CancelBillingSubscriptionRequest struct {
	EffectiveFrom string `json:"effective_from,omitempty"` // "immediately" or "next_billing_period"
}

// PauseBillingSubscriptionRequest is the body for POST /subscriptions/{id}/pause.
type PauseBillingSubscriptionRequest struct {
	EffectiveFrom string `json:"effective_from,omitempty"`
	ResumeAt      string `json:"resume_at,omitempty"`
}

// ResumeBillingSubscriptionRequest is the body for POST /subscriptions/{id}/resume.
type ResumeBillingSubscriptionRequest struct {
	EffectiveFrom string `json:"effective_from"` // "immediately" or RFC3339 timestamp
}

// BillingClient talks to the modern Paddle Billing REST API (api.paddle.com).
type BillingClient struct {
	cfg  Config
	http *http.Client
}

// NewBillingClient creates a Paddle Billing REST API client.
func NewBillingClient(cfg Config) *BillingClient {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &BillingClient{cfg: cfg, http: hc}
}

// Config returns the client's configuration snapshot.
func (c *BillingClient) Config() Config { return c.cfg }

// ListSubscriptions lists Paddle Billing subscriptions (GET /subscriptions).
func (c *BillingClient) ListSubscriptions(ctx context.Context, opts ListBillingSubscriptionsOptions) (*BillingListResponse[BillingSubscription], error) {
	q := url.Values{}
	addCSV(q, "customer_id", opts.CustomerID)
	addCSV(q, "price_id", opts.PriceID)
	addCSV(q, "status", opts.Status)
	addCursorParams(q, opts.After, opts.PerPage, opts.OrderBy)
	var out BillingListResponse[BillingSubscription]
	if err := c.doJSON(ctx, "list_subscriptions", http.MethodGet, withQuery("/subscriptions", q), nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, emptyDataError("list_subscriptions")
	}
	return &out, nil
}

// GetSubscription retrieves a single Paddle Billing subscription (GET /subscriptions/{id}).
func (c *BillingClient) GetSubscription(ctx context.Context, subscriptionID string) (*BillingSubscription, error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingSubscription `json:"data"`
	}
	if err := c.doJSON(ctx, "get_subscription", http.MethodGet, "/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID)), nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("get_subscription")
	}
	return env.Data, nil
}

// UpdateSubscription updates a Paddle Billing subscription (PATCH /subscriptions/{id}).
func (c *BillingClient) UpdateSubscription(ctx context.Context, subscriptionID string, patch map[string]any) (*BillingSubscription, error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingSubscription `json:"data"`
	}
	if err := c.doJSON(ctx, "update_subscription", http.MethodPatch, "/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID)), patch, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("update_subscription")
	}
	return env.Data, nil
}

// CancelSubscription cancels a Paddle Billing subscription (POST /subscriptions/{id}/cancel).
func (c *BillingClient) CancelSubscription(ctx context.Context, subscriptionID string, req CancelBillingSubscriptionRequest) (*BillingSubscription, error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingSubscription `json:"data"`
	}
	if err := c.doJSON(ctx, "cancel_subscription", http.MethodPost, "/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID))+"/cancel", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("cancel_subscription")
	}
	return env.Data, nil
}

// PauseSubscription pauses a Paddle Billing subscription (POST /subscriptions/{id}/pause).
func (c *BillingClient) PauseSubscription(ctx context.Context, subscriptionID string, req PauseBillingSubscriptionRequest) (*BillingSubscription, error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingSubscription `json:"data"`
	}
	if err := c.doJSON(ctx, "pause_subscription", http.MethodPost, "/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID))+"/pause", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("pause_subscription")
	}
	return env.Data, nil
}

// ResumeSubscription resumes a paused Paddle Billing subscription (POST /subscriptions/{id}/resume).
func (c *BillingClient) ResumeSubscription(ctx context.Context, subscriptionID string, req ResumeBillingSubscriptionRequest) (*BillingSubscription, error) {
	if !validPathSegment(subscriptionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingSubscription `json:"data"`
	}
	if err := c.doJSON(ctx, "resume_subscription", http.MethodPost, "/subscriptions/"+url.PathEscape(strings.TrimSpace(subscriptionID))+"/resume", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("resume_subscription")
	}
	return env.Data, nil
}

// ListTransactions lists Paddle Billing transactions (GET /transactions).
func (c *BillingClient) ListTransactions(ctx context.Context, opts ListBillingTransactionsOptions) (*BillingListResponse[BillingTransaction], error) {
	q := url.Values{}
	addCSV(q, "customer_id", opts.CustomerID)
	addCSV(q, "subscription_id", opts.SubscriptionID)
	addCSV(q, "status", opts.Status)
	addCSV(q, "include", opts.Include)
	addCursorParams(q, opts.After, opts.PerPage, opts.OrderBy)
	var out BillingListResponse[BillingTransaction]
	if err := c.doJSON(ctx, "list_transactions", http.MethodGet, withQuery("/transactions", q), nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, emptyDataError("list_transactions")
	}
	return &out, nil
}

// GetTransaction retrieves a single Paddle Billing transaction (GET /transactions/{id}).
func (c *BillingClient) GetTransaction(ctx context.Context, transactionID string) (*BillingTransaction, error) {
	if !validPathSegment(transactionID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingTransaction `json:"data"`
	}
	if err := c.doJSON(ctx, "get_transaction", http.MethodGet, "/transactions/"+url.PathEscape(strings.TrimSpace(transactionID)), nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("get_transaction")
	}
	return env.Data, nil
}

// CreateTransaction creates a new Paddle Billing transaction (POST /transactions).
func (c *BillingClient) CreateTransaction(ctx context.Context, req CreateBillingTransactionRequest) (*BillingTransaction, error) {
	if len(req.Items) == 0 {
		return nil, &APIError{Operation: "create_transaction", Status: http.StatusUnprocessableEntity, Message: "paddle: items must not be empty"}
	}
	var env struct {
		Data *BillingTransaction `json:"data"`
	}
	if err := c.doJSON(ctx, "create_transaction", http.MethodPost, "/transactions", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("create_transaction")
	}
	return env.Data, nil
}

// ListCustomers lists Paddle Billing customers (GET /customers).
func (c *BillingClient) ListCustomers(ctx context.Context, opts ListBillingCustomersOptions) (*BillingListResponse[BillingCustomer], error) {
	q := url.Values{}
	addCSV(q, "email", opts.Email)
	addCSV(q, "status", opts.Status)
	if strings.TrimSpace(opts.Search) != "" {
		q.Set("search", strings.TrimSpace(opts.Search))
	}
	addCursorParams(q, opts.After, opts.PerPage, "")
	var out BillingListResponse[BillingCustomer]
	if err := c.doJSON(ctx, "list_customers", http.MethodGet, withQuery("/customers", q), nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, emptyDataError("list_customers")
	}
	return &out, nil
}

// GetCustomer retrieves a single Paddle Billing customer (GET /customers/{id}).
func (c *BillingClient) GetCustomer(ctx context.Context, customerID string) (*BillingCustomer, error) {
	if !validPathSegment(customerID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingCustomer `json:"data"`
	}
	if err := c.doJSON(ctx, "get_customer", http.MethodGet, "/customers/"+url.PathEscape(strings.TrimSpace(customerID)), nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("get_customer")
	}
	return env.Data, nil
}

// CreateCustomer creates a Paddle Billing customer (POST /customers).
func (c *BillingClient) CreateCustomer(ctx context.Context, req CreateBillingCustomerRequest) (*BillingCustomer, error) {
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" {
		return nil, &APIError{Operation: "create_customer", Status: http.StatusUnprocessableEntity, Message: "paddle: customer email is required"}
	}
	var env struct {
		Data *BillingCustomer `json:"data"`
	}
	if err := c.doJSON(ctx, "create_customer", http.MethodPost, "/customers", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("create_customer")
	}
	return env.Data, nil
}

// UpdateCustomer updates a Paddle Billing customer (PATCH /customers/{id}).
func (c *BillingClient) UpdateCustomer(ctx context.Context, customerID string, req UpdateBillingCustomerRequest) (*BillingCustomer, error) {
	if !validPathSegment(customerID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingCustomer `json:"data"`
	}
	if err := c.doJSON(ctx, "update_customer", http.MethodPatch, "/customers/"+url.PathEscape(strings.TrimSpace(customerID)), req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("update_customer")
	}
	return env.Data, nil
}

// ListProducts lists Paddle Billing products (GET /products).
func (c *BillingClient) ListProducts(ctx context.Context, opts ListBillingProductsOptions) (*BillingListResponse[BillingProduct], error) {
	q := url.Values{}
	addCSV(q, "status", opts.Status)
	if strings.TrimSpace(opts.Type) != "" {
		q.Set("type", strings.TrimSpace(opts.Type))
	}
	addCSV(q, "include", opts.Include)
	addCursorParams(q, opts.After, opts.PerPage, "")
	var out BillingListResponse[BillingProduct]
	if err := c.doJSON(ctx, "list_products", http.MethodGet, withQuery("/products", q), nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, emptyDataError("list_products")
	}
	return &out, nil
}

// GetProduct retrieves a Paddle Billing product (GET /products/{id}).
func (c *BillingClient) GetProduct(ctx context.Context, productID string) (*BillingProduct, error) {
	if !validPathSegment(productID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingProduct `json:"data"`
	}
	if err := c.doJSON(ctx, "get_product", http.MethodGet, "/products/"+url.PathEscape(strings.TrimSpace(productID)), nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("get_product")
	}
	return env.Data, nil
}

// CreateProduct creates a Paddle Billing product (POST /products).
func (c *BillingClient) CreateProduct(ctx context.Context, req CreateBillingProductRequest) (*BillingProduct, error) {
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.TaxCategory) == "" {
		return nil, &APIError{Operation: "create_product", Status: http.StatusUnprocessableEntity, Message: "paddle: product name and tax_category are required"}
	}
	var env struct {
		Data *BillingProduct `json:"data"`
	}
	if err := c.doJSON(ctx, "create_product", http.MethodPost, "/products", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("create_product")
	}
	return env.Data, nil
}

// ListPrices lists Paddle Billing prices (GET /prices).
func (c *BillingClient) ListPrices(ctx context.Context, opts ListBillingPricesOptions) (*BillingListResponse[BillingPrice], error) {
	q := url.Values{}
	addCSV(q, "product_id", opts.ProductID)
	addCSV(q, "status", opts.Status)
	if opts.Recurring != nil {
		q.Set("recurring", strconv.FormatBool(*opts.Recurring))
	}
	addCursorParams(q, opts.After, opts.PerPage, "")
	var out BillingListResponse[BillingPrice]
	if err := c.doJSON(ctx, "list_prices", http.MethodGet, withQuery("/prices", q), nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, emptyDataError("list_prices")
	}
	return &out, nil
}

// GetPrice retrieves a Paddle Billing price (GET /prices/{id}).
func (c *BillingClient) GetPrice(ctx context.Context, priceID string) (*BillingPrice, error) {
	if !validPathSegment(priceID) {
		return nil, ErrInvalidIdentifier
	}
	var env struct {
		Data *BillingPrice `json:"data"`
	}
	if err := c.doJSON(ctx, "get_price", http.MethodGet, "/prices/"+url.PathEscape(strings.TrimSpace(priceID)), nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("get_price")
	}
	return env.Data, nil
}

// CreatePrice creates a Paddle Billing price (POST /prices).
func (c *BillingClient) CreatePrice(ctx context.Context, req CreateBillingPriceRequest) (*BillingPrice, error) {
	if strings.TrimSpace(req.ProductID) == "" || strings.TrimSpace(req.Description) == "" {
		return nil, &APIError{Operation: "create_price", Status: http.StatusUnprocessableEntity, Message: "paddle: product_id and description are required"}
	}
	var env struct {
		Data *BillingPrice `json:"data"`
	}
	if err := c.doJSON(ctx, "create_price", http.MethodPost, "/prices", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("create_price")
	}
	return env.Data, nil
}

// ListAdjustments lists Paddle Billing adjustments (GET /adjustments).
func (c *BillingClient) ListAdjustments(ctx context.Context, opts ListBillingAdjustmentsOptions) (*BillingListResponse[BillingAdjustment], error) {
	q := url.Values{}
	addCSV(q, "transaction_id", opts.TransactionID)
	addCSV(q, "subscription_id", opts.SubscriptionID)
	addCSV(q, "customer_id", opts.CustomerID)
	if strings.TrimSpace(opts.Action) != "" {
		q.Set("action", strings.TrimSpace(opts.Action))
	}
	addCSV(q, "status", opts.Status)
	addCursorParams(q, opts.After, opts.PerPage, "")
	var out BillingListResponse[BillingAdjustment]
	if err := c.doJSON(ctx, "list_adjustments", http.MethodGet, withQuery("/adjustments", q), nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		return nil, emptyDataError("list_adjustments")
	}
	return &out, nil
}

// CreateAdjustment creates a Paddle Billing adjustment such as a refund or credit (POST /adjustments).
func (c *BillingClient) CreateAdjustment(ctx context.Context, req CreateBillingAdjustmentRequest) (*BillingAdjustment, error) {
	if strings.TrimSpace(req.Action) == "" || strings.TrimSpace(req.TransactionID) == "" || strings.TrimSpace(req.Reason) == "" {
		return nil, &APIError{Operation: "create_adjustment", Status: http.StatusUnprocessableEntity, Message: "paddle: action, transaction_id, and reason are required"}
	}
	var env struct {
		Data *BillingAdjustment `json:"data"`
	}
	if err := c.doJSON(ctx, "create_adjustment", http.MethodPost, "/adjustments", req, &env); err != nil {
		return nil, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.ID) == "" {
		return nil, emptyDataError("create_adjustment")
	}
	return env.Data, nil
}

func emptyDataError(op string) *APIError {
	return &APIError{
		Operation: op,
		Status:    http.StatusBadGateway,
		Message:   fmt.Sprintf("paddle: %s returned empty or missing data payload", op),
	}
}

func (c *BillingClient) doJSON(ctx context.Context, op, method, path string, reqBody, out any) error {
	if !c.cfg.Enabled {
		return ErrDisabled
	}
	base, err := c.cfg.BillingBaseURL()
	if err != nil {
		return &APIError{Operation: op, Status: http.StatusInternalServerError, Message: err.Error()}
	}
	apiKey := c.cfg.BillingAPIKey()
	if apiKey == "" {
		return ErrMissingCredentials
	}

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("paddle: marshal %s request: %w", op, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, base+path, bodyReader)
	if err != nil {
		return fmt.Errorf("paddle: build %s request: %w", op, err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if ver := strings.TrimSpace(c.cfg.BillingAPIVersion); ver != "" {
		req.Header.Set("Paddle-Version", ver)
	}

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

	respBytes, err := readBoundedAPIResponse(resp.Body, op)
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
		var errEnv struct {
			Error *struct {
				Type   string `json:"type"`
				Code   string `json:"code"`
				Detail string `json:"detail"`
			} `json:"error"`
		}
		if json.Unmarshal(respBytes, &errEnv) == nil && errEnv.Error != nil {
			apiErr.Code = errEnv.Error.Code
			apiErr.Detail = errEnv.Error.Detail
			if errEnv.Error.Detail != "" {
				apiErr.Message = errEnv.Error.Detail
			}
		}
		return apiErr
	}

	if out != nil {
		trimmed := bytes.TrimSpace(respBytes)
		if len(trimmed) == 0 {
			return &APIError{
				Operation: op,
				Status:    http.StatusBadGateway,
				Message:   fmt.Sprintf("paddle: %s returned empty response body", op),
			}
		}
		if err := json.Unmarshal(trimmed, out); err != nil {
			return fmt.Errorf("paddle: decode %s response: %w", op, err)
		}
	}
	return nil
}

func addCSV(q url.Values, key string, vals []string) {
	var clean []string
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) > 0 {
		q.Set(key, strings.Join(clean, ","))
	}
}

func addCursorParams(q url.Values, after string, perPage int, orderBy string) {
	if strings.TrimSpace(after) != "" {
		q.Set("after", strings.TrimSpace(after))
	}
	if perPage > 0 {
		q.Set("per_page", strconv.Itoa(perPage))
	}
	if strings.TrimSpace(orderBy) != "" {
		q.Set("order_by", strings.TrimSpace(orderBy))
	}
}

func withQuery(path string, q url.Values) string {
	if encoded := q.Encode(); encoded != "" {
		return path + "?" + encoded
	}
	return path
}
