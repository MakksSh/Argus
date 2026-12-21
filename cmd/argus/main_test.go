package main

import "testing"

func TestRejectPrivateAndSpecialSubscriptionTargets(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "2001:db8::1"} {
		t.Run(host, func(t *testing.T) {
			if err := rejectPrivateTarget(host); err == nil {
				t.Fatalf("rejectPrivateTarget(%q) unexpectedly succeeded", host)
			}
		})
	}
}

func TestRejectSubscriptionURLWithNonHTTPSOrUserinfo(t *testing.T) {
	for _, rawURL := range []string{"http://example.com/sub", "https://user@example.com/sub", "https:///sub"} {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := fetchSubscription(rawURL, ""); err == nil {
				t.Fatalf("fetchSubscription(%q) unexpectedly succeeded", rawURL)
			}
		})
	}
}
