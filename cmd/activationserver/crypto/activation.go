package crypto

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// ActivationToken represents the decrypted token data
type ActivationToken struct {
	Email               string    `json:"email"`
	ProductID           string    `json:"productId"`
	HardwareFingerprint string    `json:"hardwareFingerprint"`
	Timestamp           time.Time `json:"timestamp"`
}

// ActivationKey represents a generated activation key
type ActivationKey struct {
	Key       string `json:"key"`
	Signature string `json:"signature"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// ValidateAndDecryptToken validates and decrypts an activation token
func ValidateAndDecryptToken(encryptedToken string, signature string, publicKey *ecdsa.PublicKey) (*ActivationToken, error) {
	// Decode base64 token
	tokenBytes, err := base64.StdEncoding.DecodeString(encryptedToken)
	if err != nil {
		return nil, fmt.Errorf("invalid token encoding: %v", err)
	}

	// Verify signature
	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return nil, fmt.Errorf("invalid signature format: %v", err)
	}

	r := new(big.Int).SetBytes(sigBytes[:len(sigBytes)/2])
	s := new(big.Int).SetBytes(sigBytes[len(sigBytes)/2:])

	hash := sha256.Sum256(tokenBytes)
	if !ecdsa.Verify(publicKey, hash[:], r, s) {
		return nil, fmt.Errorf("invalid token signature")
	}

	// Decrypt token
	var token ActivationToken
	if err := json.Unmarshal(tokenBytes, &token); err != nil {
		return nil, fmt.Errorf("invalid token data: %v", err)
	}

	// Validate token fields
	if err := validateTokenFields(token); err != nil {
		return nil, err
	}

	return &token, nil
}

// validateTokenFields validates the required fields in the activation token
func validateTokenFields(token ActivationToken) error {
	if token.Email == "" {
		return fmt.Errorf("email is required")
	}
	if token.ProductID == "" {
		return fmt.Errorf("product ID is required")
	}
	if token.HardwareFingerprint == "" {
		return fmt.Errorf("hardware fingerprint is required")
	}
	if token.Timestamp.Add(24 * time.Hour).Before(time.Now()) {
		return fmt.Errorf("token has expired")
	}
	return nil
}

// GenerateActivationKey generates a secure activation key
func GenerateActivationKey(token *ActivationToken, privateKey *ecdsa.PrivateKey) (*ActivationKey, error) {
	// Generate a random key
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, fmt.Errorf("failed to generate random key: %v", err)
	}

	// Format key in groups of 5 characters
	key := formatActivationKey(keyBytes)

	// Create activation data for signing
	activationData := fmt.Sprintf("%s:%s:%s:%s",
		token.Email,
		token.ProductID,
		token.HardwareFingerprint,
		key,
	)

	// Sign the activation data
	hash := sha256.Sum256([]byte(activationData))
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, hash[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign activation key: %v", err)
	}

	// Combine r and s into signature
	signature := fmt.Sprintf("%064x%064x", r, s)

	// Set expiration one year from now
	expiresAt := time.Now().AddDate(1, 0, 0).Format(time.RFC3339)

	return &ActivationKey{
		Key:       key,
		Signature: signature,
		ExpiresAt: expiresAt,
	}, nil
}

// formatActivationKey formats a byte slice into a human-readable activation key
func formatActivationKey(keyBytes []byte) string {
	const (
		validChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		groupSize  = 5
		numGroups  = 5
	)

	// Convert random bytes to valid characters
	key := make([]byte, groupSize*numGroups)
	for i := 0; i < len(key); i++ {
		// Use modulo to map byte to valid character
		key[i] = validChars[keyBytes[i%len(keyBytes)]%byte(len(validChars))]
	}

	// Format key with dashes between groups
	var formattedKey string
	for i := 0; i < numGroups; i++ {
		if i > 0 {
			formattedKey += "-"
		}
		formattedKey += string(key[i*groupSize : (i+1)*groupSize])
	}

	return formattedKey
} 