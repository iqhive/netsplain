package auth

import "testing"

func TestValidateKeyReturnsIndependentSnapshot(t *testing.T) {
	am, err := NewAuthManager("user-key", "", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer am.Close()
	first, ok := am.ValidateKey("user-key")
	if !ok {
		t.Fatal("valid key rejected")
	}
	_, _ = am.ValidateKey("user-key")
	if first.UsageCount != 1 {
		t.Error("later validation mutated an earlier key snapshot")
	}
	first.Role = RoleAdmin
	first.UsageCount = 1000
	current, ok := am.ValidateKey("user-key")
	if !ok || current.Role != RoleUser || current.UsageCount != 3 {
		t.Fatalf("editing a returned key changed stored authorization or counters: %+v", current)
	}
}
