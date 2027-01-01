package billingorder

import "testing"

func TestResolveCapture(t *testing.T) {
	defaults := CaptureDefaults{DefaultExpiryAction: "capture", AllowCaptureOnExpiry: true}
	approved := CaptureTerms{Mode: "one_time", AmountMinor: 1200, Policy: CapturePolicy{CaptureMethod: "manual"}}
	check := func(d CaptureDefaults, terms CaptureTerms, want string) {
		t.Helper()
		got, err := ResolveCapture(d, terms)
		if want == "" {
			if err != ErrCapturePolicy {
				t.Fatalf("expected rejection: %+v %v", got, err)
			}
			return
		}
		if err != nil || got.ExpiryAction != want || got.CaptureMethod != "manual" || len(got.PaymentMethods) != 1 || got.PaymentMethods[0] != "card" {
			t.Fatalf("policy %+v %v", got, err)
		}
	}
	check(CaptureDefaults{}, approved, "release")
	check(defaults, approved, "capture")
	approved.Policy.ExpiryAction = "release"
	check(defaults, approved, "release")
	approved.ExpiryOverride = "capture"
	check(defaults, approved, "")
	approved.OverrideAuthorized = true
	check(defaults, approved, "capture")
	check(CaptureDefaults{}, approved, "")
	approved.ExpiryOverride = "invalid"
	check(defaults, approved, "")
	approved.ExpiryOverride = ""
	for _, methods := range [][]string{{"twint"}, {"card", "twint"}, {"card", "card"}} {
		approved.PaymentMethods = methods
		check(defaults, approved, "")
	}
	approved.PaymentMethods = []string{"card"}
	for _, mode := range []string{"recurring", "local", ""} {
		approved.Mode = mode
		check(defaults, approved, "")
	}
	for _, mode := range []string{"one_time", "recurring", "local"} {
		p, err := ResolveCapture(defaults, CaptureTerms{Mode: mode})
		if err != nil || p.CaptureMethod != "automatic" || p.AllowPartialCapture || p.ExpiryAction != "" {
			t.Fatal(p, err)
		}
	}
}
