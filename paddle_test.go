package paddle_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-paddle"
)

func generateRSAKeypair(t *testing.T) (*rsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkixDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pkixPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER}))

	pkcs1DER := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: pkcs1DER}))
	return priv, pkixPEM, pkcs1PEM
}

func TestUTF16SortAndClassicPHPSerializer(t *testing.T) {
	t.Parallel()

	// Exact PHP serialization vectors (UTF-8 byte lengths, comma-joined repeated values, ASCII case order, raw quotes).
	if got := paddle.SerializeClassicPayload(paddle.ClassicWebhookEvent{
		"b":           {"2"},
		"a":           {"é"},
		"p_signature": {"ignored"},
	}); got != `a:2:{s:1:"a";s:2:"é";s:1:"b";s:1:"2";}` {
		t.Fatalf("utf8 php-serialize = %q", got)
	}
	if got := paddle.SerializeClassicPayload(paddle.ClassicWebhookEvent{
		"a": {"1", "2"},
	}); got != `a:1:{s:1:"a";s:3:"1,2";}` {
		t.Fatalf("array join php-serialize = %q", got)
	}
	if got := paddle.SerializeClassicPayload(paddle.ClassicWebhookEvent{
		"B": {"2"},
		"b": {"1"},
	}); got != `a:2:{s:1:"B";s:1:"2";s:1:"b";s:1:"1";}` {
		t.Fatalf("case sort php-serialize = %q", got)
	}
	if got := paddle.SerializeClassicPayload(paddle.ClassicWebhookEvent{
		"passthrough": {`{"userId":"u1"}`},
	}); got != `a:1:{s:11:"passthrough";s:15:"{"userId":"u1"}";}` {
		t.Fatalf("quotes php-serialize = %q", got)
	}

	// Surrogate pair vs high-BMP edge case:
	// U+1F600 ("😀") encodes to UTF-16 surrogate pair [0xD83D, 0xDE00].
	// U+E000 ("\uE000") and U+FF01 ("！") encode to [0xE000] and [0xFF01].
	// In UTF-16 code-unit order: 0xD83D < 0xE000 < 0xFF01, whereas in UTF-8 order U+FF01 < U+1F600.
	emojiKey := "😀"     // UTF-16: 0xD83D 0xDE00 (4 UTF-8 bytes)
	rocketKey := "🚀"    // UTF-16: 0xD83D 0xDE80 (4 UTF-8 bytes)
	puaKey := "\uE000"  // UTF-16: 0xE000 (3 UTF-8 bytes)
	fullKey := "\uFF01" // UTF-16: 0xFF01 (3 UTF-8 bytes)

	if paddle.CompareUTF16(emojiKey, puaKey) >= 0 {
		t.Fatalf("expected UTF-16 order %q < %q", emojiKey, puaKey)
	}
	if paddle.CompareUTF16(emojiKey, fullKey) >= 0 {
		t.Fatalf("expected UTF-16 order %q < %q", emojiKey, fullKey)
	}
	if paddle.CompareUTF16(emojiKey, rocketKey) >= 0 {
		t.Fatalf("expected UTF-16 order %q < %q", emojiKey, rocketKey)
	}
	if paddle.CompareUTF16("a", "ab") >= 0 || paddle.CompareUTF16("ab", "a") <= 0 || paddle.CompareUTF16("a", "a") != 0 {
		t.Fatal("CompareUTF16 length/equality comparison failed")
	}

	gotSurrogate := paddle.SerializeClassicPayload(paddle.ClassicWebhookEvent{
		fullKey:   {"full"},
		puaKey:    {"pua"},
		rocketKey: {"rocket"},
		emojiKey:  {"emoji"},
	})
	wantSurrogate := `a:4:{` +
		`s:4:"` + emojiKey + `";s:5:"emoji";` +
		`s:4:"` + rocketKey + `";s:6:"rocket";` +
		`s:3:"` + puaKey + `";s:3:"pua";` +
		`s:3:"` + fullKey + `";s:4:"full";` +
		`}`
	if gotSurrogate != wantSurrogate {
		t.Fatalf("surrogate UTF-16 serialization mismatch:\ngot:  %s\nwant: %s", gotSurrogate, wantSurrogate)
	}
}

func TestClassicRSASHA1SignatureAndPublicKeyFormats(t *testing.T) {
	t.Parallel()

	priv, pkixPEM, pkcs1PEM := generateRSAKeypair(t)
	otherPriv, otherPKIX, _ := generateRSAKeypair(t)
	_ = otherPriv

	jsonWrapped, err := json.Marshal(map[string]string{"text": pkixPEM})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	escapedNewlinesPEM := strings.ReplaceAll(pkixPEM, "\n", `\n`)

	event := paddle.ClassicWebhookEvent{
		"alert_id":    {"123456"},
		"alert_name":  {"subscription_created"},
		"event_time":  {"2026-12-07 09:00:00"},
		"passthrough": {`{"userId":"u1","plan":"pro"}`},
		"unit_price":  {"14.00"},
		"😀":           {"surrogate"},
		"\uFF01":      {"bmp"},
	}

	sig, err := paddle.SignClassicPayload(priv, event)
	if err != nil {
		t.Fatalf("SignClassicPayload: %v", err)
	}
	signed := paddle.ClassicWebhookEvent{}
	for k, v := range event {
		signed[k] = append([]string(nil), v...)
	}
	signed["p_signature"] = []string{sig}

	// Verify with PKIX raw PEM, PKCS#1 raw PEM, JSON {"text": ...}, and escaped \n PEM.
	for name, key := range map[string]string{
		"raw_pkix":     pkixPEM,
		"raw_pkcs1":    pkcs1PEM,
		"json_wrapped": string(jsonWrapped),
		"escaped_nl":   escapedNewlinesPEM,
	} {
		if !paddle.VerifyClassicSignature(signed, key) {
			t.Fatalf("VerifyClassicSignature failed for key format %s", name)
		}
		if err := paddle.VerifyClassicWebhook(signed, key); err != nil {
			t.Fatalf("VerifyClassicWebhook(%s) returned err: %v", name, err)
		}
	}

	// ParseClassicForm roundtrip.
	form := url.Values{}
	for k, vs := range signed {
		for _, v := range vs {
			form.Add(k, v)
		}
	}
	parsedForm, err := paddle.ParseClassicForm(form.Encode())
	if err != nil {
		t.Fatalf("ParseClassicForm: %v", err)
	}
	if !paddle.VerifyClassicSignature(parsedForm, string(jsonWrapped)) {
		t.Fatal("VerifyClassicSignature failed after urlencoded form roundtrip")
	}
	if parsedForm.AlertName() != "subscription_created" || parsedForm.AlertID() != "123456" {
		t.Fatalf("unexpected alert metadata: name=%q id=%q", parsedForm.AlertName(), parsedForm.AlertID())
	}
	if ts, ok := parsedForm.ParseEventTime(); !ok || ts.Format("2006-01-02 15:04:05") != "2026-12-07 09:00:00" {
		t.Fatalf("unexpected ParseEventTime: %v %v", ts, ok)
	}

	// Tampered field must fail.
	tampered := paddle.ClassicWebhookEvent{}
	for k, v := range signed {
		tampered[k] = append([]string(nil), v...)
	}
	tampered["unit_price"] = []string{"0.01"}
	if err := paddle.VerifyClassicWebhook(tampered, pkixPEM); !errors.Is(err, paddle.ErrWebhookInvalidSignature) {
		t.Fatalf("tampered payload err = %v, want ErrWebhookInvalidSignature", err)
	}

	// Wrong public key must fail.
	if err := paddle.VerifyClassicWebhook(signed, otherPKIX); !errors.Is(err, paddle.ErrWebhookInvalidSignature) {
		t.Fatalf("wrong key err = %v, want ErrWebhookInvalidSignature", err)
	}

	// Missing, empty, repeated, garbage signatures must fail closed.
	if err := paddle.VerifyClassicWebhook(event, pkixPEM); !errors.Is(err, paddle.ErrWebhookMissingSignature) {
		t.Fatalf("missing sig err = %v, want ErrWebhookMissingSignature", err)
	}
	if err := paddle.VerifyClassicWebhook(paddle.ClassicWebhookEvent{"alert_id": {"1"}, "p_signature": {""}}, pkixPEM); !errors.Is(err, paddle.ErrWebhookMissingSignature) {
		t.Fatalf("empty sig err = %v, want ErrWebhookMissingSignature", err)
	}
	if err := paddle.VerifyClassicWebhook(paddle.ClassicWebhookEvent{"alert_id": {"1"}, "p_signature": {"a", "b"}}, pkixPEM); !errors.Is(err, paddle.ErrWebhookMissingSignature) {
		t.Fatalf("repeated sig err = %v, want ErrWebhookMissingSignature", err)
	}
	if err := paddle.VerifyClassicWebhook(paddle.ClassicWebhookEvent{"alert_id": {"1"}, "p_signature": {"!!!not-base64"}}, pkixPEM); !errors.Is(err, paddle.ErrWebhookInvalidSignature) {
		t.Fatalf("garbage sig err = %v, want ErrWebhookInvalidSignature", err)
	}

	// Unconfigured / invalid public key formats must fail closed.
	for _, badKey := range []string{"", "   ", "{bad json", `{"text":""}`, "not a pem"} {
		if paddle.ParsePublicKey(badKey) != "" {
			t.Fatalf("ParsePublicKey(%q) expected empty", badKey)
		}
		if err := paddle.VerifyClassicWebhook(signed, badKey); !errors.Is(err, paddle.ErrWebhookUnconfigured) {
			t.Fatalf("bad key %q err = %v, want ErrWebhookUnconfigured", badKey, err)
		}
	}
}

func TestPassthroughRoundtripAndTruncation(t *testing.T) {
	t.Parallel()

	trialTrue := true
	in := paddle.Passthrough{
		UserID:             "usr_42",
		Plan:               "annual",
		Country:            "DE",
		CouponCode:         "SAVE20",
		Trial:              &trialTrue,
		AffonsoReferral:    "aff_123",
		AnalyticsOptOutRaw: "true",
		UTMSource:          "youtube",
		UTMCampaign:        "launch",
		Fbclid:             "fb_click",
		Synthetic:          true,
		Extra:              map[string]any{"workspaceId": "ws_99"},
	}

	encoded, err := in.Marshal(paddle.PassthroughMaxLength)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	parsed := paddle.ParsePassthrough(encoded)
	if parsed.EffectiveUserID() != "usr_42" || parsed.Plan != "annual" || parsed.Country != "DE" || parsed.EffectiveCouponCode() != "SAVE20" {
		t.Fatalf("unexpected parsed passthrough: %+v", parsed)
	}
	if parsed.Trial == nil || !*parsed.Trial {
		t.Fatalf("expected Trial=true, got %v", parsed.Trial)
	}
	if !parsed.AnalyticsOptOut() || !parsed.IsSynthetic() {
		t.Fatalf("expected AnalyticsOptOut and IsSynthetic true: %+v", parsed)
	}
	if parsed.Extra["workspaceId"] != "ws_99" {
		t.Fatalf("expected Extra.workspaceId=ws_99, got %+v", parsed.Extra)
	}

	// Trimming drops low-priority attribution keys first to fit maxLength.
	trimmed, err := paddle.BuildPassthrough(map[string]any{
		"userId":           "usr_42",
		"rdt_cid":          strings.Repeat("r", 90),
		"twclid":           strings.Repeat("t", 90),
		"utm_term":         strings.Repeat("u", 90),
		"affonso_referral": "keep_me",
	}, 100)
	if err != nil {
		t.Fatalf("BuildPassthrough trim: %v", err)
	}
	if len(trimmed) > 100 {
		t.Fatalf("trimmed length %d exceeds 100: %s", len(trimmed), trimmed)
	}
	parsedTrimmed := paddle.ParsePassthrough(trimmed)
	if parsedTrimmed.UserID != "usr_42" || parsedTrimmed.AffonsoReferral != "keep_me" || parsedTrimmed.RdtCid != "" {
		t.Fatalf("unexpected trimmed result: %+v", parsedTrimmed)
	}

	// Non-droppable payload exceeding maxLength must return ErrPassthroughTooLong.
	if _, err := paddle.BuildPassthrough(map[string]any{"userId": strings.Repeat("x", 120)}, 50); !errors.Is(err, paddle.ErrPassthroughTooLong) {
		t.Fatalf("expected ErrPassthroughTooLong, got %v", err)
	}

	// Empty and invalid JSON return zero struct safely.
	if p := paddle.ParsePassthrough(""); p.UserID != "" {
		t.Fatalf("expected empty passthrough, got %+v", p)
	}
	if p := paddle.ParsePassthrough("{invalid"); p.UserID != "" {
		t.Fatalf("expected zero passthrough on invalid JSON, got %+v", p)
	}
}

func TestBillingWebhookSignatureReplayAndEventParsing(t *testing.T) {
	t.Parallel()

	secret := "pdl_ntfset_01j9testsecretkeyvalue"
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	body := []byte(`{
		"event_id":"evt_01h1",
		"event_type":"transaction.completed",
		"occurred_at":"2026-12-07T10:00:00.000Z",
		"notification_id":"ntf_01",
		"data":{
			"id":"txn_01",
			"status":"completed",
			"customer_id":"ctm_01",
			"currency_code":"USD",
			"custom_data":{"userId":"u_7"},
			"details":{"totals":{"total":"4900","currency_code":"USD"}}
		}
	}`)

	sigHeader, err := paddle.SignBillingWebhook(secret, now.Unix(), body)
	if err != nil {
		t.Fatalf("SignBillingWebhook: %v", err)
	}

	// Valid single signature.
	ts, err := paddle.VerifyBillingWebhook(secret, sigHeader, body, now.Add(30*time.Second), 5*time.Minute)
	if err != nil || ts != now.Unix() {
		t.Fatalf("VerifyBillingWebhook valid = (%d, %v)", ts, err)
	}

	// Multi-signature key rotation + uppercase hex.
	_, h1, _ := strings.Cut(sigHeader, ";h1=")
	rotated := "ts=" + strconv.FormatInt(now.Unix(), 10) + ";h1=deadbeef;h1=" + strings.ToUpper(h1)
	if _, err := paddle.VerifyBillingWebhook(secret, rotated, body, now, 5*time.Minute); err != nil {
		t.Fatalf("VerifyBillingWebhook rotated = %v", err)
	}

	// Replay tolerance: past expired and future outside window.
	expiredSig, _ := paddle.SignBillingWebhook(secret, now.Add(-6*time.Minute).Unix(), body)
	if _, err := paddle.VerifyBillingWebhook(secret, expiredSig, body, now, 5*time.Minute); !errors.Is(err, paddle.ErrWebhookInvalidTimestamp) {
		t.Fatalf("expired err = %v, want ErrWebhookInvalidTimestamp", err)
	}
	futureSig, _ := paddle.SignBillingWebhook(secret, now.Add(6*time.Minute).Unix(), body)
	if _, err := paddle.VerifyBillingWebhook(secret, futureSig, body, now, 5*time.Minute); !errors.Is(err, paddle.ErrWebhookInvalidTimestamp) {
		t.Fatalf("future err = %v, want ErrWebhookInvalidTimestamp", err)
	}

	// Tampered body / wrong secret / malformed headers.
	tampered := bytes.ReplaceAll(body, []byte("4900"), []byte("100"))
	if _, err := paddle.VerifyBillingWebhook(secret, sigHeader, tampered, now, 5*time.Minute); !errors.Is(err, paddle.ErrWebhookInvalidSignature) {
		t.Fatalf("tampered err = %v, want ErrWebhookInvalidSignature", err)
	}
	if _, err := paddle.VerifyBillingWebhook("wrong_secret", sigHeader, body, now, 5*time.Minute); !errors.Is(err, paddle.ErrWebhookInvalidSignature) {
		t.Fatalf("wrong secret err = %v, want ErrWebhookInvalidSignature", err)
	}
	for _, bad := range []string{"", "garbage", "h1=abc", "ts=notanint;h1=abc", "ts=100;ts=200;h1=abc", "ts=" + strconv.FormatInt(now.Unix(), 10)} {
		if _, err := paddle.VerifyBillingWebhook(secret, bad, body, now, 5*time.Minute); err == nil {
			t.Fatalf("expected malformed header %q to fail", bad)
		}
	}

	// Typed event parsing.
	ev, err := paddle.ParseBillingWebhookEvent(body)
	if err != nil {
		t.Fatalf("ParseBillingWebhookEvent: %v", err)
	}
	if ev.EventID != "evt_01h1" || ev.Transaction == nil || ev.Transaction.ID != "txn_01" || ev.Transaction.Details.Totals.Total != "4900" {
		t.Fatalf("unexpected parsed transaction event: %+v", ev)
	}

	subEv, err := paddle.ParseBillingWebhookEvent([]byte(`{"event_id":"evt_2","event_type":"subscription.activated","data":{"id":"sub_01","status":"active","customer_id":"ctm_01","currency_code":"USD"}}`))
	if err != nil || subEv.Subscription == nil || subEv.Subscription.ID != "sub_01" {
		t.Fatalf("unexpected parsed subscription event: %+v %v", subEv, err)
	}

	adjEv, err := paddle.ParseBillingWebhookEvent([]byte(`{"event_id":"evt_3","event_type":"adjustment.created","data":{"id":"adj_01","action":"refund","transaction_id":"txn_01","status":"approved"}}`))
	if err != nil || adjEv.Adjustment == nil || adjEv.Adjustment.Action != "refund" {
		t.Fatalf("unexpected parsed adjustment event: %+v %v", adjEv, err)
	}
}

func TestClassicClientEndpointsAndCaching(t *testing.T) {
	t.Parallel()

	var plansCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/vendors/subscription/users":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if int(body["vendor_id"].(float64)) != 12345 || body["vendor_auth_code"] != "classic_secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"response": []map[string]any{{
					"subscription_id": 9001,
					"plan_id":         500,
					"user_id":         77,
					"user_email":      "buyer@example.com",
					"state":           "active",
					"quantity":        3,
				}},
			})
		case "/vendors/subscription/users_cancel":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case "/vendors/subscription/users/update":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "response": map[string]any{"subscription_id": 9001, "plan_id": 501}})
		case "/vendors/subscription/preview_update":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "response": map[string]any{"immediate_payment": map[string]any{"amount": 12.5}}})
		case "/vendors/subscription/payments":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"response": []map[string]any{{
					"id": 7001, "subscription_id": 9001, "amount": 29.0, "currency": "USD", "is_paid": 1,
				}},
			})
		case "/vendors/product/generate_pay_link":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "response": map[string]any{"url": "https://checkout.paddle.com/pay/abc"}})
		case "/vendors/subscription/plans":
			plansCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"response": []map[string]any{{"id": 500, "name": "Pro Monthly", "billing_type": "month", "billing_period": 1}},
			})
		case "/vendors/subscription/9001/transactions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":  true,
				"response": []map[string]any{{"order_id": "ord_9001", "amount": "29.00", "currency": "USD", "status": "completed"}},
			})
		case "/vendors/alert/webhooks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"response": map[string]any{
					"current_page": 1, "total_pages": 1,
					"data": []map[string]any{{"id": 11, "alert_name": "subscription_payment_refunded", "fields": map[string]any{"amount": "10.00"}}},
				},
			})
		case "/checkout/prices":
			if got := r.URL.Query()["product_ids[]"]; len(got) != 2 || got[0] != "500" || got[1] != "501" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"response": map[string]any{
					"customer_country": "DE",
					"products":         []map[string]any{{"product_id": 500, "currency": "EUR"}},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   map[string]any{"code": 107, "message": "Invalid vendor_auth_code"},
			})
		}
	}))
	defer srv.Close()

	client := paddle.NewClassicClient(paddle.Config{
		Enabled:                true,
		Env:                    "sandbox",
		VendorID:               12345,
		VendorAuthCode:         "classic_secret",
		ClassicVendorsBaseURL:  srv.URL + "/vendors",
		ClassicCheckoutBaseURL: srv.URL + "/checkout",
		HTTPClient:             srv.Client(),
	})

	ctx := context.Background()
	sub, err := client.GetSubscriptionDetails(ctx, 9001)
	if err != nil || sub == nil || sub.UserEmail != "buyer@example.com" || sub.Quantity != 3 {
		t.Fatalf("GetSubscriptionDetails = (%+v, %v)", sub, err)
	}
	if err := client.CancelSubscription(ctx, 9001); err != nil {
		t.Fatalf("CancelSubscription: %v", err)
	}
	if _, err := client.PauseSubscription(ctx, 9001); err != nil {
		t.Fatalf("PauseSubscription: %v", err)
	}
	if _, err := client.UnpauseSubscription(ctx, 9001); err != nil {
		t.Fatalf("UnpauseSubscription: %v", err)
	}
	if _, err := client.PreviewSubscriptionUpdate(ctx, map[string]any{"subscription_id": 9001}); err != nil {
		t.Fatalf("PreviewSubscriptionUpdate: %v", err)
	}
	paid := 1
	payments, err := client.ListPayments(ctx, paddle.ListClassicPaymentsOptions{SubscriptionID: 9001, IsPaid: &paid})
	if err != nil || len(payments) != 1 || payments[0].ID != 7001 {
		t.Fatalf("ListPayments = (%+v, %v)", payments, err)
	}
	payURL, err := client.GeneratePayLink(ctx, map[string]any{"product_id": 500})
	if err != nil || payURL != "https://checkout.paddle.com/pay/abc" {
		t.Fatalf("GeneratePayLink = (%q, %v)", payURL, err)
	}
	txns, err := client.ListTransactions(ctx, "subscription", "9001", 1)
	if err != nil || len(txns) != 1 || txns[0].OrderID != "ord_9001" {
		t.Fatalf("ListTransactions = (%+v, %v)", txns, err)
	}
	alerts, err := client.ListWebhookAlerts(ctx, paddle.ListClassicWebhookAlertsOptions{Page: 1, AlertsPerPage: 200})
	if err != nil || len(alerts.Data) != 1 || alerts.Data[0].AlertName != "subscription_payment_refunded" {
		t.Fatalf("ListWebhookAlerts = (%+v, %v)", alerts, err)
	}
	prices, err := client.GetCheckoutPrices(ctx, map[string]any{"product_ids": []string{"500", "501"}})
	if err != nil || prices.CustomerCountry != "DE" || len(prices.Products) != 1 {
		t.Fatalf("GetCheckoutPrices = (%+v, %v)", prices, err)
	}

	// Plans cache & concurrent reads under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			plans, err := client.GetCachedPlans(ctx)
			if err != nil || len(plans) != 1 || plans[0].ID != 500 {
				t.Errorf("GetCachedPlans = (%+v, %v)", plans, err)
			}
		}()
	}
	wg.Wait()
	callsBeforeClear := plansCalls.Load()
	plans2, err := client.GetCachedPlans(ctx)
	if err != nil || len(plans2) != 1 || plansCalls.Load() != callsBeforeClear {
		t.Fatalf("expected cached plans hit without new HTTP call")
	}
	client.ClearPlansCache()
	if _, err := client.GetCachedPlans(ctx); err != nil || plansCalls.Load() != callsBeforeClear+1 {
		t.Fatalf("expected fresh fetch after ClearPlansCache")
	}
}

func TestBillingClientEndpointsAndErrors(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pdl_sdbx_apikey_123" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "authentication_missing", "detail": "Invalid API key"}})
			return
		}
		if r.Header.Get("Paddle-Version") != "1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/subscriptions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"id": "sub_1", "status": "active", "customer_id": "ctm_1", "currency_code": "USD"}},
				"meta": map[string]any{"pagination": map[string]any{"per_page": 50, "has_more": true, "next": "https://api.paddle.com/subscriptions?after=sub_1&per_page=50"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/subscriptions/sub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sub_1", "status": "active"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/subscriptions/sub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sub_1", "status": "active", "currency_code": "EUR"}})
		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions/sub_1/cancel":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sub_1", "status": "canceled"}})
		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions/sub_1/pause":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sub_1", "status": "paused"}})
		case r.Method == http.MethodPost && r.URL.Path == "/subscriptions/sub_1/resume":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "sub_1", "status": "active"}})
		case r.Method == http.MethodGet && r.URL.Path == "/transactions":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "txn_1", "status": "completed", "currency_code": "USD"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/transactions/txn_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "txn_1", "status": "completed"}})
		case r.Method == http.MethodPost && r.URL.Path == "/transactions":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "txn_new", "status": "ready"}})
		case r.Method == http.MethodGet && r.URL.Path == "/customers":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "ctm_1", "email": "alice@example.com"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/customers":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "ctm_2", "email": "bob@example.com"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/customers/ctm_2":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "ctm_2", "email": "bob2@example.com"}})
		case r.Method == http.MethodGet && r.URL.Path == "/products":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "pro_1", "name": "Starter"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/products":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "pro_2", "name": "Pro"}})
		case r.Method == http.MethodGet && r.URL.Path == "/prices":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "pri_1", "product_id": "pro_1", "unit_price": map[string]any{"amount": "1900", "currency_code": "USD"}}}})
		case r.Method == http.MethodPost && r.URL.Path == "/prices":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "pri_2", "product_id": "pro_2"}})
		case r.Method == http.MethodGet && r.URL.Path == "/adjustments":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "adj_1", "action": "refund", "transaction_id": "txn_1"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/adjustments":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "adj_2", "action": "refund", "transaction_id": "txn_1"}})
		case r.URL.Path == "/customers/rate_limited":
			w.Header().Set("Retry-After", "12")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "too_many_requests", "detail": "Slow down"}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "entity_not_found", "detail": "Not found"}})
		}
	}))
	defer srv.Close()

	client := paddle.NewBillingClient(paddle.Config{
		Enabled:           true,
		Env:               "sandbox",
		APIKeySandbox:     "pdl_sdbx_apikey_123",
		BillingAPIBaseURL: srv.URL,
		BillingAPIVersion: "1",
		HTTPClient:        srv.Client(),
	})

	ctx := context.Background()
	subs, err := client.ListSubscriptions(ctx, paddle.ListBillingSubscriptionsOptions{Status: []string{"active"}, PerPage: 50})
	if err != nil || len(subs.Data) != 1 || subs.Meta.Pagination.NextCursor() != "sub_1" {
		t.Fatalf("ListSubscriptions = (%+v, %v)", subs, err)
	}
	if s, err := client.GetSubscription(ctx, "sub_1"); err != nil || s.ID != "sub_1" {
		t.Fatalf("GetSubscription = (%+v, %v)", s, err)
	}
	if s, err := client.UpdateSubscription(ctx, "sub_1", map[string]any{"currency_code": "EUR"}); err != nil || s.CurrencyCode != "EUR" {
		t.Fatalf("UpdateSubscription = (%+v, %v)", s, err)
	}
	if s, err := client.CancelSubscription(ctx, "sub_1", paddle.CancelBillingSubscriptionRequest{EffectiveFrom: "immediately"}); err != nil || s.Status != "canceled" {
		t.Fatalf("CancelSubscription = (%+v, %v)", s, err)
	}
	if s, err := client.PauseSubscription(ctx, "sub_1", paddle.PauseBillingSubscriptionRequest{EffectiveFrom: "next_billing_period"}); err != nil || s.Status != "paused" {
		t.Fatalf("PauseSubscription = (%+v, %v)", s, err)
	}
	if s, err := client.ResumeSubscription(ctx, "sub_1", paddle.ResumeBillingSubscriptionRequest{EffectiveFrom: "immediately"}); err != nil || s.Status != "active" {
		t.Fatalf("ResumeSubscription = (%+v, %v)", s, err)
	}
	if txns, err := client.ListTransactions(ctx, paddle.ListBillingTransactionsOptions{CustomerID: []string{"ctm_1"}}); err != nil || len(txns.Data) != 1 {
		t.Fatalf("ListTransactions = (%+v, %v)", txns, err)
	}
	if txn, err := client.GetTransaction(ctx, "txn_1"); err != nil || txn.ID != "txn_1" {
		t.Fatalf("GetTransaction = (%+v, %v)", txn, err)
	}
	if txn, err := client.CreateTransaction(ctx, paddle.CreateBillingTransactionRequest{Items: []paddle.BillingTransactionItem{{PriceID: "pri_1", Quantity: 1}}}); err != nil || txn.ID != "txn_new" {
		t.Fatalf("CreateTransaction = (%+v, %v)", txn, err)
	}
	if custs, err := client.ListCustomers(ctx, paddle.ListBillingCustomersOptions{Email: []string{"alice@example.com"}}); err != nil || len(custs.Data) != 1 {
		t.Fatalf("ListCustomers = (%+v, %v)", custs, err)
	}
	if cust, err := client.CreateCustomer(ctx, paddle.CreateBillingCustomerRequest{Email: "bob@example.com"}); err != nil || cust.ID != "ctm_2" {
		t.Fatalf("CreateCustomer = (%+v, %v)", cust, err)
	}
	newEmail := "bob2@example.com"
	if cust, err := client.UpdateCustomer(ctx, "ctm_2", paddle.UpdateBillingCustomerRequest{Email: &newEmail}); err != nil || cust.Email != "bob2@example.com" {
		t.Fatalf("UpdateCustomer = (%+v, %v)", cust, err)
	}
	if prods, err := client.ListProducts(ctx, paddle.ListBillingProductsOptions{}); err != nil || len(prods.Data) != 1 {
		t.Fatalf("ListProducts = (%+v, %v)", prods, err)
	}
	if prod, err := client.CreateProduct(ctx, paddle.CreateBillingProductRequest{Name: "Pro", TaxCategory: "standard"}); err != nil || prod.ID != "pro_2" {
		t.Fatalf("CreateProduct = (%+v, %v)", prod, err)
	}
	rec := true
	if prices, err := client.ListPrices(ctx, paddle.ListBillingPricesOptions{ProductID: []string{"pro_1"}, Recurring: &rec}); err != nil || len(prices.Data) != 1 {
		t.Fatalf("ListPrices = (%+v, %v)", prices, err)
	}
	if price, err := client.CreatePrice(ctx, paddle.CreateBillingPriceRequest{ProductID: "pro_2", Description: "Monthly", UnitPrice: paddle.BillingMoney{Amount: "2900", CurrencyCode: "USD"}}); err != nil || price.ID != "pri_2" {
		t.Fatalf("CreatePrice = (%+v, %v)", price, err)
	}
	if adjs, err := client.ListAdjustments(ctx, paddle.ListBillingAdjustmentsOptions{TransactionID: []string{"txn_1"}}); err != nil || len(adjs.Data) != 1 {
		t.Fatalf("ListAdjustments = (%+v, %v)", adjs, err)
	}
	if adj, err := client.CreateAdjustment(ctx, paddle.CreateBillingAdjustmentRequest{Action: "refund", TransactionID: "txn_1", Reason: "customer request", Type: "full"}); err != nil || adj.ID != "adj_2" {
		t.Fatalf("CreateAdjustment = (%+v, %v)", adj, err)
	}

	// Error helpers: 404, 429 Retry-After, 401->502 mapping, path traversal, context cancellation.
	if _, err := client.GetCustomer(ctx, "ctm_missing"); !paddle.IsNotFound(err) {
		t.Fatalf("expected IsNotFound, got %v", err)
	}
	if _, err := client.GetCustomer(ctx, "rate_limited"); !paddle.IsRateLimited(err) {
		t.Fatalf("expected IsRateLimited, got %v", err)
	} else {
		var apiErr *paddle.APIError
		if !errors.As(err, &apiErr) || apiErr.RetryAfter != 12*time.Second {
			t.Fatalf("expected RetryAfter=12s, got %+v", apiErr)
		}
	}
	badClient := paddle.NewBillingClient(paddle.Config{
		Enabled:           true,
		Env:               "sandbox",
		APIKeySandbox:     "wrong",
		BillingAPIBaseURL: srv.URL,
		HTTPClient:        srv.Client(),
	})
	if _, err := badClient.GetCustomer(ctx, "ctm_1"); !paddle.IsUnauthorized(err) {
		t.Fatalf("expected IsUnauthorized, got %v", err)
	} else {
		var apiErr *paddle.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode() != http.StatusBadGateway {
			t.Fatalf("upstream 401 must map to 502, got %+v", apiErr)
		}
	}
	for _, badID := range []string{"", ".", "..", "a/b"} {
		if _, err := client.GetProduct(ctx, badID); !errors.Is(err, paddle.ErrInvalidIdentifier) {
			t.Fatalf("GetProduct(%q) err = %v, want ErrInvalidIdentifier", badID, err)
		}
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := client.ListProducts(canceledCtx, paddle.ListBillingProductsOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled unwrap, got %v", err)
	}
}

func TestLaravelPackageRegistrationAndWebhooks(t *testing.T) {
	t.Parallel()

	priv, pkixPEM, _ := generateRSAKeypair(t)
	pubJSON, _ := json.Marshal(map[string]string{"text": pkixPEM})
	billingSecret := "pdl_ntfset_laravel_test_secret"

	var classicCalls, billingCalls atomic.Int32
	var failFirstBilling atomic.Bool
	failFirstBilling.Store(true)

	env := config.NewEnv(map[string]string{
		"APP_ENV":                       "testing",
		"APP_KEY":                       "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":                "memory",
		"CACHE_STORE":                   "memory",
		"PADDLE_ENABLED":                "true",
		"PADDLE_ENV":                    "sandbox",
		"PADDLE_VENDOR_ID":              "12345",
		"PADDLE_VENDOR_AUTH_CODE":       "classic_auth",
		"PADDLE_PUBLIC_KEY":             string(pubJSON),
		"PADDLE_API_KEY_SANDBOX":        "pdl_sdbx_key",
		"PADDLE_WEBHOOK_SECRET_SANDBOX": billingSecret,
	})

	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Packages: []laravel.Package{
			paddle.New(func(cfg *paddle.Config) {
				cfg.OnClassicWebhook = func(_ context.Context, ev paddle.ClassicWebhookEvent) error {
					classicCalls.Add(1)
					if ev.AlertName() != "payment_succeeded" {
						return errors.New("unexpected classic alert")
					}
					return nil
				}
				cfg.OnBillingWebhook = func(_ context.Context, ev *paddle.BillingWebhookEvent) error {
					billingCalls.Add(1)
					if failFirstBilling.Swap(false) {
						return errors.New("transient error")
					}
					if ev.Transaction == nil || ev.Transaction.ID != "txn_99" {
						return errors.New("unexpected billing transaction")
					}
					return nil
				}
			}),
		},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Get("/check-services", func(req *web.Request) *web.Response {
					ctx := req.Context()
					return web.JSON(map[string]bool{
						"pkg":     paddle.From(ctx) != nil,
						"client":  paddle.ClientFrom(ctx) != nil,
						"classic": paddle.ClassicClientFrom(ctx) != nil,
						"billing": paddle.BillingClientFrom(ctx) != nil,
					})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// Verify services resolve from request context.
	recSvc := httptest.NewRecorder()
	app.ServeHTTP(recSvc, httptest.NewRequest(http.MethodGet, "http://localhost/check-services", nil))
	if recSvc.Code != http.StatusOK {
		t.Fatalf("/check-services status = %d", recSvc.Code)
	}
	var svcMap map[string]bool
	_ = json.Unmarshal(recSvc.Body.Bytes(), &svcMap)
	if !svcMap["pkg"] || !svcMap["client"] || !svcMap["classic"] || !svcMap["billing"] {
		t.Fatalf("missing registered services: %+v", svcMap)
	}

	// Classic webhook: valid delivery + duplicate suppression.
	classicFields := paddle.ClassicWebhookEvent{
		"alert_id":   {"777"},
		"alert_name": {"payment_succeeded"},
		"sale_gross": {"49.00"},
	}
	sig, err := paddle.SignClassicPayload(priv, classicFields)
	if err != nil {
		t.Fatalf("SignClassicPayload: %v", err)
	}
	form := url.Values{
		"alert_id":    {"777"},
		"alert_name":  {"payment_succeeded"},
		"sale_gross":  {"49.00"},
		"p_signature": {sig},
	}
	sendClassic := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/paddle/classic", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec
	}
	if r1 := sendClassic(); r1.Code != http.StatusOK || classicCalls.Load() != 1 {
		t.Fatalf("classic 1st = %d calls=%d body=%s", r1.Code, classicCalls.Load(), r1.Body.String())
	}
	if r2 := sendClassic(); r2.Code != http.StatusOK || classicCalls.Load() != 1 || !strings.Contains(r2.Body.String(), `"duplicate":true`) {
		t.Fatalf("classic 2nd = %d calls=%d body=%s", r2.Code, classicCalls.Load(), r2.Body.String())
	}

	// Billing webhook: transient error releases dedup -> retry succeeds -> 3rd is deduplicated.
	bBody := []byte(`{"event_id":"evt_99","event_type":"transaction.completed","data":{"id":"txn_99","status":"completed","currency_code":"USD"}}`)
	bSig, err := paddle.SignBillingWebhook(billingSecret, time.Now().UTC().Unix(), bBody)
	if err != nil {
		t.Fatalf("SignBillingWebhook: %v", err)
	}
	sendBilling := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/paddle", bytes.NewReader(bBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Paddle-Signature", bSig)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec
	}
	if r1 := sendBilling(); r1.Code != http.StatusInternalServerError {
		t.Fatalf("billing 1st status = %d, want 500", r1.Code)
	}
	if r2 := sendBilling(); r2.Code != http.StatusOK {
		t.Fatalf("billing 2nd status = %d, body=%s", r2.Code, r2.Body.String())
	}
	if r3 := sendBilling(); r3.Code != http.StatusOK || billingCalls.Load() != 2 || !strings.Contains(r3.Body.String(), `"duplicate":true`) {
		t.Fatalf("billing 3rd status = %d calls=%d body=%s", r3.Code, billingCalls.Load(), r3.Body.String())
	}
}

func TestWebhookHTTPHandlersAndConcurrency(t *testing.T) {
	t.Parallel()

	secret := "pdl_ntfset_concurrency_secret"
	cfg := paddle.Config{
		Enabled:                 true,
		Env:                     "sandbox",
		WebhookSecretSandbox:    secret,
		WebhookToleranceSeconds: 300,
		WebhookDedupTTLSeconds:  10, // must clamp to >= 601s
	}
	if got := cfg.DedupTTL(); got < 601*time.Second {
		t.Fatalf("DedupTTL = %v, want >= 601s", got)
	}

	// Standard http.Handler rejects GET with 405 Allow: POST.
	h := paddle.NewBillingWebhookHTTPHandler(cfg, nil, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/webhooks/paddle", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET status=%d Allow=%q, want 405 POST", rec.Code, rec.Header().Get("Allow"))
	}

	// Concurrent in-flight duplicate receives 503 ErrWebhookInProgress.
	dedup := paddle.NewMemoryDedupStore()
	now := time.Now().UTC()
	body := []byte(`{"event_id":"evt_race","event_type":"customer.created","data":{"id":"ctm_race","email":"race@example.com"}}`)
	sig, _ := paddle.SignBillingWebhook(secret, now.Unix(), body)
	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paddle", bytes.NewReader(body))
		req.Header.Set("Paddle-Signature", sig)
		return req
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseWorker := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseWorker)

	errA := make(chan error, 1)
	go func() {
		_, _, err := paddle.ProcessBillingWebhookRequest(context.Background(), cfg, dedup, makeReq(), now, func(context.Context, *paddle.BillingWebhookEvent) error {
			close(entered)
			<-release
			return nil
		})
		errA <- err
	}()
	select {
	case <-entered:
	case err := <-errA:
		t.Fatalf("first delivery exited before callback: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for callback entry")
	}

	var wg sync.WaitGroup
	var inProgressCount atomic.Int32
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := paddle.ProcessBillingWebhookRequest(context.Background(), cfg, dedup, makeReq(), now, nil)
			if errors.Is(err, paddle.ErrWebhookInProgress) {
				inProgressCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if inProgressCount.Load() != 5 {
		t.Fatalf("expected 5 ErrWebhookInProgress responses, got %d", inProgressCount.Load())
	}

	releaseWorker()
	if err := <-errA; err != nil {
		t.Fatalf("first delivery failed: %v", err)
	}
}

func TestEnvironmentURLsClassicErrorsAndWebhookPanicRelease(t *testing.T) {
	t.Parallel()

	// Environment parsing and sandbox vs prod URLs.
	envProd, err := paddle.ParseEnvironment("production")
	if err != nil || envProd != paddle.EnvProduction {
		t.Fatalf("ParseEnvironment(production) = (%q, %v)", envProd, err)
	}
	if envProd.ClassicVendorsBaseURL() != "https://vendors.paddle.com/api/2.0" ||
		envProd.ClassicCheckoutBaseURL() != "https://checkout.paddle.com/api/2.0" ||
		envProd.BillingAPIBaseURL() != "https://api.paddle.com" {
		t.Fatalf("unexpected prod URLs")
	}
	envSbx, err := paddle.ParseEnvironment("sandbox")
	if err != nil || envSbx != paddle.EnvSandbox {
		t.Fatalf("ParseEnvironment(sandbox) = (%q, %v)", envSbx, err)
	}
	if envSbx.ClassicVendorsBaseURL() != "https://sandbox-vendors.paddle.com/api/2.0" ||
		envSbx.ClassicCheckoutBaseURL() != "https://sandbox-checkout.paddle.com/api/2.0" ||
		envSbx.BillingAPIBaseURL() != "https://sandbox-api.paddle.com" {
		t.Fatalf("unexpected sandbox URLs")
	}
	if _, err := paddle.ParseEnvironment("staging"); err == nil {
		t.Fatal("expected invalid environment error")
	}

	// Classic client missing credentials & error code 107 mapping.
	emptyClassic := paddle.NewClassicClient(paddle.Config{Enabled: true})
	if _, err := emptyClassic.GetPlans(context.Background()); !errors.Is(err, paddle.ErrMissingCredentials) {
		t.Fatalf("expected ErrMissingCredentials, got %v", err)
	}
	if _, err := emptyClassic.ListTransactions(context.Background(), "..", "123", 1); !errors.Is(err, paddle.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier, got %v", err)
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": false,
			"error":   map[string]any{"code": 107, "message": "Invalid vendor_auth_code"},
		})
	}))
	defer errSrv.Close()

	badClassic := paddle.NewClassicClient(paddle.Config{
		Enabled:               true,
		VendorID:              999,
		VendorAuthCode:        "bad_code",
		ClassicVendorsBaseURL: errSrv.URL,
		HTTPClient:            errSrv.Client(),
	})
	if _, err := badClassic.GetPlans(context.Background()); !paddle.IsUnauthorized(err) {
		t.Fatalf("expected code 107 to map to IsUnauthorized, got %v", err)
	} else {
		var apiErr *paddle.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode() != http.StatusBadGateway {
			t.Fatalf("code 107 StatusCode() = %d, want 502", apiErr.StatusCode())
		}
	}

	// Classic HTTP handler: disabled -> 404, GET -> 405, bad sig -> 401, panic releases dedup claim.
	priv, pkixPEM, _ := generateRSAKeypair(t)
	disabledHandler := paddle.NewClassicWebhookHTTPHandler(paddle.Config{Enabled: false, PublicKey: pkixPEM}, nil, nil)
	rec := httptest.NewRecorder()
	disabledHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/paddle/classic", strings.NewReader("alert_id=1")))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled classic status = %d, want 404", rec.Code)
	}

	dedup := paddle.NewMemoryDedupStore()
	cfg := paddle.Config{Enabled: true, Env: "sandbox", PublicKey: pkixPEM}
	getHandler := paddle.NewClassicWebhookHTTPHandler(cfg, dedup, nil)
	recGet := httptest.NewRecorder()
	getHandler.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/webhooks/paddle/classic", nil))
	if recGet.Code != http.StatusMethodNotAllowed || recGet.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("classic GET = %d Allow=%q, want 405 POST", recGet.Code, recGet.Header().Get("Allow"))
	}

	fields := paddle.ClassicWebhookEvent{"alert_id": {"panic_1"}, "alert_name": {"payment_succeeded"}}
	sig, err := paddle.SignClassicPayload(priv, fields)
	if err != nil {
		t.Fatalf("SignClassicPayload: %v", err)
	}
	form := url.Values{"alert_id": {"panic_1"}, "alert_name": {"payment_succeeded"}, "p_signature": {sig}}
	makeClassicReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paddle/classic", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	func() {
		defer func() { _ = recover() }()
		_, _, _ = paddle.ProcessClassicWebhookRequest(context.Background(), cfg, dedup, makeClassicReq(), func(context.Context, paddle.ClassicWebhookEvent) error {
			panic("classic boom")
		})
	}()

	ranRetry := false
	status, _, err := paddle.ProcessClassicWebhookRequest(context.Background(), cfg, dedup, makeClassicReq(), func(context.Context, paddle.ClassicWebhookEvent) error {
		ranRetry = true
		return nil
	})
	if err != nil || status != http.StatusOK || !ranRetry {
		t.Fatalf("classic retry after panic = (%d, %v, ran=%v)", status, err, ranRetry)
	}

	// Billing callback panic must also release dedup claim.
	bSecret := "pdl_ntfset_panic_secret"
	bCfg := paddle.Config{Enabled: true, Env: "sandbox", WebhookSecretSandbox: bSecret}
	bBody := []byte(`{"event_id":"evt_panic","event_type":"product.created","data":{"id":"pro_panic","name":"Panic"}}`)
	now := time.Now().UTC()
	bSig, _ := paddle.SignBillingWebhook(bSecret, now.Unix(), bBody)
	makeBillingReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paddle", bytes.NewReader(bBody))
		req.Header.Set("Paddle-Signature", bSig)
		return req
	}
	func() {
		defer func() { _ = recover() }()
		_, _, _ = paddle.ProcessBillingWebhookRequest(context.Background(), bCfg, dedup, makeBillingReq(), now, func(context.Context, *paddle.BillingWebhookEvent) error {
			panic("billing boom")
		})
	}()
	ranBillingRetry := false
	status, _, err = paddle.ProcessBillingWebhookRequest(context.Background(), bCfg, dedup, makeBillingReq(), now, func(_ context.Context, ev *paddle.BillingWebhookEvent) error {
		ranBillingRetry = ev.Product != nil && ev.Product.ID == "pro_panic"
		return nil
	})
	if err != nil || status != http.StatusOK || !ranBillingRetry {
		t.Fatalf("billing retry after panic = (%d, %v, ran=%v)", status, err, ranBillingRetry)
	}
}

type failingReleaseDedupStore struct {
	inner       *paddle.MemoryDedupStore
	failRelease bool
}

func (s *failingReleaseDedupStore) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return s.inner.Claim(ctx, key, ttl)
}

func (s *failingReleaseDedupStore) Release(ctx context.Context, key string) error {
	if s.failRelease {
		return errors.New("release failed")
	}
	return s.inner.Release(ctx, key)
}

func TestAuditRegressionWebhookDedupLeasesAndCleanupErrors(t *testing.T) {
	t.Parallel()

	// 1. Completion-after-success & lease ownership with fake clock:
	// Worker A acquires lease, lease expires before A finishes, Worker B acquires lease,
	// Worker A finishes/releases — Worker B must retain its lease and NOT be deleted by A.
	var clkMu sync.Mutex
	curTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		curTime = curTime.Add(d)
		clkMu.Unlock()
	}

	store := paddle.NewMemoryDedupStoreWithClock(nowFn)
	secret := "pdl_ntfset_lease_test"
	cfg := paddle.Config{
		Enabled:                 true,
		Env:                     "sandbox",
		WebhookSecretSandbox:    secret,
		WebhookToleranceSeconds: 300,
		WebhookDedupTTLSeconds:  86400,
	}
	body := []byte(`{"event_id":"evt_lease_1","event_type":"customer.created","data":{"id":"ctm_1","email":"a@b.com"}}`)

	// Simulate crash after lease acquisition (without completion record):
	// Completion record is NOT created until callback succeeds.
	ok, err := store.AcquireLease(context.Background(), "paddle:billing:sandbox:evt_crash:inflight", "dead-worker", 5*time.Minute)
	if err != nil || !ok {
		t.Fatalf("AcquireLease: %v %v", ok, err)
	}
	advance(6 * time.Minute)
	crashBody := []byte(`{"event_id":"evt_crash","event_type":"customer.created","data":{"id":"ctm_crash","email":"c@d.com"}}`)
	crashSig, _ := paddle.SignBillingWebhook(secret, nowFn().Unix(), crashBody)
	crashReq := httptest.NewRequest(http.MethodPost, "/webhooks/paddle", bytes.NewReader(crashBody))
	crashReq.Header.Set("Paddle-Signature", crashSig)
	invoked := false
	st, payload, err := paddle.ProcessBillingWebhookRequest(context.Background(), cfg, store, crashReq, nowFn(), func(context.Context, *paddle.BillingWebhookEvent) error {
		invoked = true
		return nil
	})
	if err != nil || st != http.StatusOK || !invoked || payload["duplicate"] == true {
		t.Fatalf("post-crash retry failed: st=%d payload=%v err=%v invoked=%v", st, payload, err, invoked)
	}

	// Worker A vs Worker B lease ownership test.
	sigA, _ := paddle.SignBillingWebhook(secret, nowFn().Unix(), body)
	makeReqA := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paddle", bytes.NewReader(body))
		req.Header.Set("Paddle-Signature", sigA)
		return req
	}
	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	errA := make(chan error, 1)
	go func() {
		_, _, e := paddle.ProcessBillingWebhookRequest(context.Background(), cfg, store, makeReqA(), nowFn(), func(context.Context, *paddle.BillingWebhookEvent) error {
			close(enteredA)
			<-releaseA
			return errors.New("worker A failed")
		})
		errA <- e
	}()
	select {
	case <-enteredA:
	case e := <-errA:
		t.Fatalf("worker A exited before callback: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker A")
	}

	// Expire Worker A's 5-minute lease while A is still stuck.
	advance(6 * time.Minute)
	sig2, _ := paddle.SignBillingWebhook(secret, nowFn().Unix(), body)
	makeReq2 := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paddle", bytes.NewReader(body))
		req.Header.Set("Paddle-Signature", sig2)
		return req
	}

	enteredB := make(chan struct{})
	releaseB := make(chan struct{})
	errB := make(chan error, 1)
	go func() {
		_, _, e := paddle.ProcessBillingWebhookRequest(context.Background(), cfg, store, makeReq2(), nowFn(), func(context.Context, *paddle.BillingWebhookEvent) error {
			close(enteredB)
			<-releaseB
			return nil
		})
		errB <- e
	}()
	select {
	case <-enteredB:
	case e := <-errB:
		t.Fatalf("worker B exited before callback: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker B")
	}

	// Worker A fails and tries to release its old lease; Worker B's lease must remain intact.
	close(releaseA)
	if e := <-errA; e == nil {
		t.Fatal("expected worker A error")
	}

	// Worker C arriving while B is still running must get ErrWebhookInProgress.
	if _, _, e := paddle.ProcessBillingWebhookRequest(context.Background(), cfg, store, makeReq2(), nowFn(), nil); !errors.Is(e, paddle.ErrWebhookInProgress) {
		t.Fatalf("expected ErrWebhookInProgress while worker B holds lease, got %v", e)
	}
	close(releaseB)
	if e := <-errB; e != nil {
		t.Fatalf("worker B failed: %v", e)
	}

	// 2. Cleanup failure on legacy DedupStore must be joined and surfaced rather than silently dropped.
	faulty := &failingReleaseDedupStore{inner: paddle.NewMemoryDedupStore(), failRelease: true}
	cbErr := errors.New("handler boom")
	_, _, gotErr := paddle.ProcessBillingWebhookRequest(context.Background(), cfg, faulty, makeReq2(), nowFn(), func(context.Context, *paddle.BillingWebhookEvent) error {
		return cbErr
	})
	if !errors.Is(gotErr, cbErr) || !strings.Contains(gotErr.Error(), "release failed") {
		t.Fatalf("expected joined callback + release error, got %v", gotErr)
	}
}

func TestAuditRegressionClassicDisabledCacheCloningEmptyCatalogAndInvalidation(t *testing.T) {
	t.Parallel()

	// 1. Disabled Classic client must return ErrDisabled without making any network requests.
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	disabled := paddle.NewClassicClient(paddle.Config{
		Enabled:                false,
		VendorID:               123,
		VendorAuthCode:         "secret",
		ClassicVendorsBaseURL:  srv.URL,
		ClassicCheckoutBaseURL: srv.URL,
		HTTPClient:             srv.Client(),
	})
	if _, err := disabled.GetPlans(context.Background()); !errors.Is(err, paddle.ErrDisabled) {
		t.Fatalf("disabled GetPlans = %v, want ErrDisabled", err)
	}
	if _, err := disabled.GetCachedPlans(context.Background()); !errors.Is(err, paddle.ErrDisabled) {
		t.Fatalf("disabled GetCachedPlans = %v, want ErrDisabled", err)
	}
	if err := disabled.CancelSubscription(context.Background(), 42); !errors.Is(err, paddle.ErrDisabled) {
		t.Fatalf("disabled CancelSubscription = %v, want ErrDisabled", err)
	}
	if _, err := disabled.GetCheckoutPrices(context.Background(), map[string]any{"product_ids": "1"}); !errors.Is(err, paddle.ErrDisabled) {
		t.Fatalf("disabled GetCheckoutPrices = %v, want ErrDisabled", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("disabled Classic client made %d network requests, want 0", calls.Load())
	}

	// 2. Empty plan catalog must be cached (only 1 upstream call).
	var emptyCalls atomic.Int32
	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		emptyCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "response": []any{}})
	}))
	defer emptySrv.Close()

	emptyClient := paddle.NewClassicClient(paddle.Config{
		Enabled:               true,
		VendorID:              1,
		VendorAuthCode:        "tok",
		ClassicVendorsBaseURL: emptySrv.URL,
		HTTPClient:            emptySrv.Client(),
	})
	for range 3 {
		plans, err := emptyClient.GetCachedPlans(context.Background())
		if err != nil || len(plans) != 0 {
			t.Fatalf("GetCachedPlans empty = (%v, %v)", plans, err)
		}
	}
	if emptyCalls.Load() != 1 {
		t.Fatalf("empty catalog fetched %d times, want 1", emptyCalls.Load())
	}

	// 3. Deep-copied price maps + ClearPlansCache during in-flight refresh prevents stale repopulation.
	var phase atomic.Int32
	inFlightStarted := make(chan struct{})
	unblockOld := make(chan struct{})
	planSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := phase.Add(1)
		if p == 1 {
			close(inFlightStarted)
			<-unblockOld
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"response": []map[string]any{{
					"id":              1,
					"name":            "Old Plan",
					"initial_price":   map[string]any{"USD": "10.00"},
					"recurring_price": map[string]any{"USD": "10.00"},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"response": []map[string]any{{
				"id":              2,
				"name":            "New Plan",
				"initial_price":   map[string]any{"USD": "20.00"},
				"recurring_price": map[string]any{"USD": "20.00"},
			}},
		})
	}))
	defer planSrv.Close()

	planClient := paddle.NewClassicClient(paddle.Config{
		Enabled:               true,
		VendorID:              1,
		VendorAuthCode:        "tok",
		ClassicVendorsBaseURL: planSrv.URL,
		HTTPClient:            planSrv.Client(),
	})

	doneOld := make(chan struct{})
	go func() {
		defer close(doneOld)
		_, _ = planClient.GetCachedPlans(context.Background())
	}()
	<-inFlightStarted
	planClient.ClearPlansCache()
	close(unblockOld)
	<-doneOld

	fresh, err := planClient.GetCachedPlans(context.Background())
	if err != nil || len(fresh) != 1 || fresh[0].Name != "New Plan" {
		t.Fatalf("expected New Plan after invalidation during in-flight refresh, got %+v err=%v", fresh, err)
	}
	// Mutating returned price maps must not corrupt cache.
	fresh[0].InitialPrice["USD"] = "999.99"
	fresh[0].RecurringPrice["USD"] = "999.99"
	cachedAgain, err := planClient.GetCachedPlans(context.Background())
	if err != nil || cachedAgain[0].InitialPrice["USD"] != "20.00" || cachedAgain[0].RecurringPrice["USD"] != "20.00" {
		t.Fatalf("price map mutation leaked into cache: %+v", cachedAgain)
	}
}

func TestAuditRegressionEmptyPayloadsSizeLimitsLineItemsPassthroughPatchAndConfig(t *testing.T) {
	t.Parallel()

	// 1. Billing rejects empty body / missing data / null data / oversized body, and decodes Details.LineItems.
	var mode atomic.Int32
	bSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusOK) // empty body
		case 2:
			_, _ = w.Write([]byte(`{"data":null}`))
		case 3:
			_, _ = w.Write([]byte(`{}`))
		case 4:
			// Oversized response > 8 MiB
			w.WriteHeader(http.StatusOK)
			chunk := bytes.Repeat([]byte("a"), 1<<20)
			for range 9 {
				_, _ = w.Write(chunk)
			}
		case 5:
			_, _ = w.Write([]byte(`{"data":{"id":"txn_1","status":"completed","currency_code":"USD","details":{"line_items":[{"id":"txnitm_1","price_id":"pri_1","quantity":2}]}}}`))
		case 6:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	defer bSrv.Close()

	bClient := paddle.NewBillingClient(paddle.Config{
		Enabled:           true,
		Env:               "sandbox",
		APIKeySandbox:     "pdl_sdbx_test",
		BillingAPIBaseURL: bSrv.URL,
		HTTPClient:        bSrv.Client(),
	})

	for _, m := range []int32{1, 2, 3, 4} {
		mode.Store(m)
		if _, err := bClient.GetTransaction(context.Background(), "txn_1"); err == nil {
			t.Errorf("mode %d: expected error for invalid/oversized Billing response", m)
		}
	}
	mode.Store(5)
	txn, err := bClient.GetTransaction(context.Background(), "txn_1")
	if err != nil || txn.Details == nil || len(txn.Details.LineItems) != 1 || txn.Details.LineItems[0].ID != "txnitm_1" {
		t.Fatalf("expected Details.LineItems with txnitm_1, got %+v err=%v", txn, err)
	}
	mode.Store(6)
	emptyList, err := bClient.ListTransactions(context.Background(), paddle.ListBillingTransactionsOptions{})
	if err != nil || len(emptyList.Data) != 0 {
		t.Fatalf("expected valid empty list response, got %+v err=%v", emptyList, err)
	}

	// 2. Classic rejects missing/null response payload when dst != nil, while allowing bodyless CancelSubscription.
	var cMode atomic.Int32
	cSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch cMode.Load() {
		case 1:
			_, _ = w.Write([]byte(`{"success":true}`))
		case 2:
			_, _ = w.Write([]byte(`{"success":true,"response":null}`))
		case 3:
			_, _ = w.Write([]byte(`{"success":true,"response":{"url":""}}`))
		}
	}))
	defer cSrv.Close()
	cClient := paddle.NewClassicClient(paddle.Config{
		Enabled:               true,
		VendorID:              1,
		VendorAuthCode:        "tok",
		ClassicVendorsBaseURL: cSrv.URL,
		HTTPClient:            cSrv.Client(),
	})
	for _, m := range []int32{1, 2, 3} {
		cMode.Store(m)
		if _, err := cClient.GeneratePayLink(context.Background(), map[string]any{"product_id": 1}); err == nil {
			t.Errorf("classic mode %d: expected error for missing/empty pay link", m)
		}
	}
	cMode.Store(1)
	if err := cClient.CancelSubscription(context.Background(), 123); err != nil {
		t.Fatalf("bodyless CancelSubscription should succeed, got %v", err)
	}

	// 3. Passthrough preserves >2^53 int precision and supports json.Number in IsTruthyFlag.
	rawPT := `{"ref_id":9007199254740993,"analytics_opt_out":1}`
	pt := paddle.ParsePassthrough(rawPT)
	num, ok := pt.Extra["ref_id"].(json.Number)
	if !ok || num.String() != "9007199254740993" {
		t.Fatalf("passthrough lost integer precision: %#v", pt.Extra["ref_id"])
	}
	if !paddle.IsTruthyFlag(pt.AnalyticsOptOutRaw) {
		t.Fatalf("IsTruthyFlag failed for json.Number(1): %#v", pt.AnalyticsOptOutRaw)
	}

	// 4. UpdateBillingCustomerRequest supports omitted, empty {}, and explicit null clearing.
	clearReq := paddle.UpdateBillingCustomerRequest{ClearName: true, ClearCustomData: true}
	rawClear, err := json.Marshal(clearReq)
	if err != nil {
		t.Fatalf("marshal clearReq: %v", err)
	}
	if !strings.Contains(string(rawClear), `"name":null`) || !strings.Contains(string(rawClear), `"custom_data":null`) {
		t.Fatalf("expected explicit nulls in %s", string(rawClear))
	}
	emptyMapReq := paddle.UpdateBillingCustomerRequest{CustomData: map[string]any{}}
	rawEmpty, _ := json.Marshal(emptyMapReq)
	if string(rawEmpty) != `{"custom_data":{}}` {
		t.Fatalf("expected empty custom_data object, got %s", string(rawEmpty))
	}

	// 5. Registration rejects malformed PADDLE_VENDOR_ID and colliding webhook paths.
	badVIDEnv := config.NewEnv(map[string]string{
		"APP_ENV":          "testing",
		"APP_KEY":          crypt.GenerateKey(crypt.AES256CBC),
		"PADDLE_VENDOR_ID": "not-a-number",
	})
	if _, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(badVIDEnv),
		Env:      badVIDEnv,
		Packages: []laravel.Package{paddle.New()},
	}); err == nil {
		t.Fatal("expected error for malformed PADDLE_VENDOR_ID")
	}

	collideEnv := config.NewEnv(map[string]string{
		"APP_ENV":                     "testing",
		"APP_KEY":                     crypt.GenerateKey(crypt.AES256CBC),
		"PADDLE_CLASSIC_WEBHOOK_PATH": "/webhooks/same",
		"PADDLE_WEBHOOK_PATH":         "/webhooks/same/",
	})
	if _, err := laravel.New(laravel.Options{
		Config: config.FromEnv(collideEnv),
		Env:    collideEnv,
		Packages: []laravel.Package{paddle.New(func(c *paddle.Config) {
			c.OnClassicWebhook = func(context.Context, paddle.ClassicWebhookEvent) error { return nil }
			c.OnBillingWebhook = func(context.Context, *paddle.BillingWebhookEvent) error { return nil }
		})},
	}); err == nil {
		t.Fatal("expected error for colliding classic and billing webhook paths")
	}
}
