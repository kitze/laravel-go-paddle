package paddle

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// PassthroughMaxLength is Paddle Classic's documented maximum passthrough byte length.
const PassthroughMaxLength = 1000

// ErrPassthroughTooLong is returned when serialized passthrough exceeds the configured byte limit
// even after dropping all optional attribution keys.
var ErrPassthroughTooLong = errors.New("paddle: passthrough exceeds maximum byte length")

// DefaultPassthroughDropOrder lists optional attribution keys dropped from lowest
// to highest priority when shrinking passthrough JSON to fit Paddle's byte limit.
var DefaultPassthroughDropOrder = []string{
	"rdt_cid",
	"twclid",
	"datafast_session_id",
	"datafast_visitor_id",
	"utm_term",
	"utm_content",
	"fbclid",
	"gclid",
	"ph_session_id",
	"posthog_session_id",
	"utm_campaign",
	"utm_medium",
	"utm_source",
	"ph_distinct_id",
	"posthog_distinct_id",
	"posthog_device_id",
	"affiliate_ref",
	"affonso_referral",
}

// Passthrough represents structured Paddle Classic passthrough metadata,
// retaining arbitrary custom fields in Extra.
type Passthrough struct {
	UserID             string         `json:"userId,omitempty"`
	UserIDSnake        string         `json:"user_id,omitempty"`
	Plan               string         `json:"plan,omitempty"`
	Country            string         `json:"country,omitempty"`
	CouponCode         string         `json:"couponCode,omitempty"`
	CouponCodeSnake    string         `json:"coupon_code,omitempty"`
	CheckoutSource     string         `json:"checkout_source,omitempty"`
	IPAddress          string         `json:"ipAddress,omitempty"`
	Trial              *bool          `json:"trial,omitempty"`
	AffiliateRef       string         `json:"affiliate_ref,omitempty"`
	AffonsoReferral    string         `json:"affonso_referral,omitempty"`
	AnalyticsOptOutRaw any            `json:"analytics_opt_out,omitempty"`
	UTMSource          string         `json:"utm_source,omitempty"`
	UTMMedium          string         `json:"utm_medium,omitempty"`
	UTMCampaign        string         `json:"utm_campaign,omitempty"`
	UTMContent         string         `json:"utm_content,omitempty"`
	UTMTerm            string         `json:"utm_term,omitempty"`
	Fbclid             string         `json:"fbclid,omitempty"`
	Gclid              string         `json:"gclid,omitempty"`
	Twclid             string         `json:"twclid,omitempty"`
	RdtCid             string         `json:"rdt_cid,omitempty"`
	PhDistinctID       string         `json:"ph_distinct_id,omitempty"`
	PhSessionID        string         `json:"ph_session_id,omitempty"`
	PostHogDeviceID    string         `json:"posthog_device_id,omitempty"`
	PostHogDistinctID  string         `json:"posthog_distinct_id,omitempty"`
	PostHogSessionID   string         `json:"posthog_session_id,omitempty"`
	DatafastSessionID  string         `json:"datafast_session_id,omitempty"`
	DatafastVisitorID  string         `json:"datafast_visitor_id,omitempty"`
	Synthetic          bool           `json:"synthetic,omitempty"`
	IsTest             bool           `json:"is_test,omitempty"`
	TelemetryTest      bool           `json:"telemetry_test,omitempty"`
	Extra              map[string]any `json:"-"`
}

// EffectiveUserID returns UserID if set, falling back to UserIDSnake.
func (p Passthrough) EffectiveUserID() string {
	if strings.TrimSpace(p.UserID) != "" {
		return strings.TrimSpace(p.UserID)
	}
	return strings.TrimSpace(p.UserIDSnake)
}

// EffectiveCouponCode returns CouponCode if set, falling back to CouponCodeSnake.
func (p Passthrough) EffectiveCouponCode() string {
	if strings.TrimSpace(p.CouponCode) != "" {
		return strings.TrimSpace(p.CouponCode)
	}
	return strings.TrimSpace(p.CouponCodeSnake)
}

// AnalyticsOptOut reports whether analytics opt-out was requested in passthrough metadata.
func (p Passthrough) AnalyticsOptOut() bool {
	if IsTruthyFlag(p.AnalyticsOptOutRaw) {
		return true
	}
	if p.Extra != nil {
		return IsTruthyFlag(p.Extra["analyticsOptOut"])
	}
	return false
}

// IsSynthetic reports whether the checkout was flagged as synthetic or test traffic.
func (p Passthrough) IsSynthetic() bool {
	return p.Synthetic || p.IsTest || p.TelemetryTest
}

// ToMap converts Passthrough into a map[string]any suitable for BuildPassthrough.
func (p Passthrough) ToMap() map[string]any {
	out := make(map[string]any)
	for k, v := range p.Extra {
		if v != nil {
			out[k] = v
		}
	}
	setStr := func(k, v string) {
		if v != "" {
			out[k] = v
		}
	}
	setStr("userId", p.UserID)
	setStr("user_id", p.UserIDSnake)
	setStr("plan", p.Plan)
	setStr("country", p.Country)
	setStr("couponCode", p.CouponCode)
	setStr("coupon_code", p.CouponCodeSnake)
	setStr("checkout_source", p.CheckoutSource)
	setStr("ipAddress", p.IPAddress)
	if p.Trial != nil {
		out["trial"] = *p.Trial
	}
	setStr("affiliate_ref", p.AffiliateRef)
	setStr("affonso_referral", p.AffonsoReferral)
	if p.AnalyticsOptOutRaw != nil {
		out["analytics_opt_out"] = p.AnalyticsOptOutRaw
	}
	setStr("utm_source", p.UTMSource)
	setStr("utm_medium", p.UTMMedium)
	setStr("utm_campaign", p.UTMCampaign)
	setStr("utm_content", p.UTMContent)
	setStr("utm_term", p.UTMTerm)
	setStr("fbclid", p.Fbclid)
	setStr("gclid", p.Gclid)
	setStr("twclid", p.Twclid)
	setStr("rdt_cid", p.RdtCid)
	setStr("ph_distinct_id", p.PhDistinctID)
	setStr("ph_session_id", p.PhSessionID)
	setStr("posthog_device_id", p.PostHogDeviceID)
	setStr("posthog_distinct_id", p.PostHogDistinctID)
	setStr("posthog_session_id", p.PostHogSessionID)
	setStr("datafast_session_id", p.DatafastSessionID)
	setStr("datafast_visitor_id", p.DatafastVisitorID)
	if p.Synthetic {
		out["synthetic"] = true
	}
	if p.IsTest {
		out["is_test"] = true
	}
	if p.TelemetryTest {
		out["telemetry_test"] = true
	}
	return out
}

// Marshal encodes Passthrough to a compact JSON string respecting maxLength
// (defaulting to PassthroughMaxLength when <= 0).
func (p Passthrough) Marshal(maxLength int) (string, error) {
	return BuildPassthrough(p.ToMap(), maxLength)
}

// BuildPassthrough serializes non-empty fields to JSON and trims optional attribution
// keys in DefaultPassthroughDropOrder to fit maxLength (default 1000 bytes).
func BuildPassthrough(fields map[string]any, maxLength int) (string, error) {
	return BuildPassthroughWithDropOrder(fields, maxLength, DefaultPassthroughDropOrder)
}

// BuildPassthroughWithDropOrder serializes non-empty fields to JSON and trims
// keys in dropOrder until the encoded byte length is <= maxLength.
func BuildPassthroughWithDropOrder(fields map[string]any, maxLength int, dropOrder []string) (string, error) {
	if maxLength <= 0 {
		maxLength = PassthroughMaxLength
	}
	clean := make(map[string]any, len(fields))
	for k, v := range fields {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			continue
		}
		clean[k] = v
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return "", err
	}
	for _, key := range dropOrder {
		if len(b) <= maxLength {
			break
		}
		if _, exists := clean[key]; exists {
			delete(clean, key)
			b, err = json.Marshal(clean)
			if err != nil {
				return "", err
			}
		}
	}
	if len(b) > maxLength {
		return "", ErrPassthroughTooLong
	}
	return string(b), nil
}

// ParsePassthroughMap decodes a Paddle passthrough JSON string into a map,
// preserving exact integer precision via json.Number.
// Returns an empty map on empty, malformed, or multi-value JSON.
func ParsePassthroughMap(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil || out == nil {
		return map[string]any{}
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return map[string]any{}
	}
	return out
}

var knownPassthroughKeys = map[string]struct{}{
	"userId":              {},
	"user_id":             {},
	"plan":                {},
	"country":             {},
	"couponCode":          {},
	"coupon_code":         {},
	"checkout_source":     {},
	"ipAddress":           {},
	"trial":               {},
	"affiliate_ref":       {},
	"affonso_referral":    {},
	"analytics_opt_out":   {},
	"utm_source":          {},
	"utm_medium":          {},
	"utm_campaign":        {},
	"utm_content":         {},
	"utm_term":            {},
	"fbclid":              {},
	"gclid":               {},
	"twclid":              {},
	"rdt_cid":             {},
	"ph_distinct_id":      {},
	"ph_session_id":       {},
	"posthog_device_id":   {},
	"posthog_distinct_id": {},
	"posthog_session_id":  {},
	"datafast_session_id": {},
	"datafast_visitor_id": {},
	"synthetic":           {},
	"is_test":             {},
	"telemetry_test":      {},
}

// ParsePassthrough decodes Paddle passthrough JSON into a typed Passthrough struct,
// preserving any unknown keys in Extra. Returns a zero Passthrough on invalid JSON.
func ParsePassthrough(raw string) Passthrough {
	m := ParsePassthroughMap(raw)
	if len(m) == 0 {
		return Passthrough{}
	}
	str := func(k string) string {
		if s, ok := m[k].(string); ok {
			return s
		}
		return ""
	}
	bl := func(k string) bool {
		if b, ok := m[k].(bool); ok {
			return b
		}
		return false
	}
	var trial *bool
	if b, ok := m["trial"].(bool); ok {
		trial = &b
	}

	var extra map[string]any
	for k, v := range m {
		if _, known := knownPassthroughKeys[k]; !known {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra[k] = v
		}
	}

	return Passthrough{
		UserID:             str("userId"),
		UserIDSnake:        str("user_id"),
		Plan:               str("plan"),
		Country:            str("country"),
		CouponCode:         str("couponCode"),
		CouponCodeSnake:    str("coupon_code"),
		CheckoutSource:     str("checkout_source"),
		IPAddress:          str("ipAddress"),
		Trial:              trial,
		AffiliateRef:       str("affiliate_ref"),
		AffonsoReferral:    str("affonso_referral"),
		AnalyticsOptOutRaw: m["analytics_opt_out"],
		UTMSource:          str("utm_source"),
		UTMMedium:          str("utm_medium"),
		UTMCampaign:        str("utm_campaign"),
		UTMContent:         str("utm_content"),
		UTMTerm:            str("utm_term"),
		Fbclid:             str("fbclid"),
		Gclid:              str("gclid"),
		Twclid:             str("twclid"),
		RdtCid:             str("rdt_cid"),
		PhDistinctID:       str("ph_distinct_id"),
		PhSessionID:        str("ph_session_id"),
		PostHogDeviceID:    str("posthog_device_id"),
		PostHogDistinctID:  str("posthog_distinct_id"),
		PostHogSessionID:   str("posthog_session_id"),
		DatafastSessionID:  str("datafast_session_id"),
		DatafastVisitorID:  str("datafast_visitor_id"),
		Synthetic:          bl("synthetic"),
		IsTest:             bl("is_test"),
		TelemetryTest:      bl("telemetry_test"),
		Extra:              extra,
	}
}

// IsTruthyFlag interprets boolean, numeric (1), and string ("true", "1", "yes") metadata flags.
func IsTruthyFlag(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i == 1
		}
		if f, err := t.Float64(); err == nil {
			return f == 1
		}
		return false
	case float64:
		return t == 1
	case int:
		return t == 1
	case int64:
		return t == 1
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "true" || s == "1" || s == "yes"
	default:
		return false
	}
}
