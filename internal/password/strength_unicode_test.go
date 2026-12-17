package password

import "testing"

// Length must be measured in runes, not bytes: a password of multi-byte
// characters must not appear longer than it is.
func TestEvaluatorCountsRunesNotBytes(t *testing.T) {
	evaluator, err := NewEvaluator(Policy{MinLength: 12})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// 6 runes, 12 bytes in UTF-8.
	_, findings := evaluator.Evaluate("ääääää")
	found := false
	for _, f := range findings {
		if f.Code == "length.minimum" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected length.minimum finding for 6-rune password, got %+v", findings)
	}
}
