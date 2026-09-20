package auth

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestJWT(t *testing.T) {
	userID := uuid.New()
	secret := "super-secret-key"
	wrongSecret := "wrong-secret-key"

	// 1. Test successful creation and validation
	token, err := MakeJWT(userID, secret, time.Hour)
	if err != nil {
		t.Fatalf("failed to make jwt: %v", err)
	}

	parsedID, err := ValidateJWT(token, secret)
	if err != nil {
		t.Fatalf("failed to validate jwt: %v", err)
	}

	if parsedID != userID {
		t.Fatalf("expected user ID %v, got %v", userID, parsedID)
	}

	// 2. Test validation with the wrong secret
	_, err = ValidateJWT(token, wrongSecret)
	if err == nil {
		t.Fatal("expected error when validating with wrong secret, got nil")
	}

	// 3. Test validation of an expired token
	expiredToken, err := MakeJWT(userID, secret, -time.Hour)
	if err != nil {
		t.Fatalf("failed to make expired jwt: %v", err)
	}

	_, err = ValidateJWT(expiredToken, secret)
	if err == nil {
		t.Fatal("expected error when validating expired token, got nil")
	}
}

func TestGetBearerToken(t *testing.T) {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer my-secret-token-string")

	token, err := GetBearerToken(headers)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if token != "my-secret-token-string" {
		t.Fatalf("expected 'my-secret-token-string', got '%s'", token)
	}
}
