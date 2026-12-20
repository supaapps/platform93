package oauthserver

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	fositejwt "github.com/ory/fosite/token/jwt"
)

func TestFositeSignedTokenPolicy(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(method jwt.SigningMethod, signingKey any) string {
		t.Helper()
		raw, err := jwt.NewWithClaims(method, jwt.MapClaims{
			"sub": "account", "exp": time.Now().Add(time.Minute).Unix(),
		}).SignedString(signingKey)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	valid := sign(jwt.SigningMethodRS256, key)
	if _, err := fositejwt.Parse(valid, func(*fositejwt.Token) (any, error) {
		return &key.PublicKey, nil
	}); err != nil {
		t.Fatal(err)
	}
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fositejwt.Parse(valid, func(*fositejwt.Token) (any, error) {
		return &wrongKey.PublicKey, nil
	}); err == nil {
		t.Fatal("accepted a different signing key")
	}
	for _, raw := range []string{
		sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType),
		sign(jwt.SigningMethodHS256, make([]byte, 32)),
		sign(jwt.SigningMethodRS512, key),
	} {
		if _, err := fositejwt.Parse(raw, func(*fositejwt.Token) (any, error) {
			t.Fatal("unexpected algorithm reached key selection")
			return nil, nil
		}); err == nil {
			t.Fatal("accepted a non-RS256 token")
		}
	}
}
