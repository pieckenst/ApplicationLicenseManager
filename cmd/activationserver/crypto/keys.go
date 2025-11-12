package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

var (
	keyPair     *KeyPair
	keyPairOnce sync.Once
)

// KeyPair holds the server's ECC key pair
type KeyPair struct {
	PrivateKey *ecdsa.PrivateKey
	PublicKey  *ecdsa.PublicKey
}

// InitializeKeyPair generates or loads the server's key pair
func InitializeKeyPair(keyDir string) (*KeyPair, error) {
	var initErr error
	keyPairOnce.Do(func() {
		// Create key directory if it doesn't exist
		if err := os.MkdirAll(keyDir, 0700); err != nil {
			initErr = fmt.Errorf("failed to create key directory: %v", err)
			return
		}

		privKeyPath := filepath.Join(keyDir, "private.pem")
		pubKeyPath := filepath.Join(keyDir, "public.pem")

		// Check if keys exist
		if _, err := os.Stat(privKeyPath); os.IsNotExist(err) {
			// Generate new key pair
			keyPair, initErr = generateKeyPair(privKeyPath, pubKeyPath)
		} else {
			// Load existing key pair
			keyPair, initErr = loadKeyPair(privKeyPath, pubKeyPath)
		}
	})

	if initErr != nil {
		return nil, initErr
	}
	return keyPair, nil
}

// generateKeyPair creates a new ECC key pair and saves it to disk
func generateKeyPair(privKeyPath, pubKeyPath string) (*KeyPair, error) {
	// Generate private key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %v", err)
	}

	// Encode private key
	privKeyBytes, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %v", err)
	}

	privKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: privKeyBytes,
	})

	// Encode public key
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %v", err)
	}

	pubKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	})

	// Save keys to disk
	if err := os.WriteFile(privKeyPath, privKeyPEM, 0600); err != nil {
		return nil, fmt.Errorf("failed to save private key: %v", err)
	}

	if err := os.WriteFile(pubKeyPath, pubKeyPEM, 0644); err != nil {
		return nil, fmt.Errorf("failed to save public key: %v", err)
	}

	return &KeyPair{
		PrivateKey: privateKey,
		PublicKey:  &privateKey.PublicKey,
	}, nil
}

// loadKeyPair loads the existing key pair from disk
func loadKeyPair(privKeyPath, pubKeyPath string) (*KeyPair, error) {
	// Read private key
	privKeyPEM, err := os.ReadFile(privKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key: %v", err)
	}

	privKeyBlock, _ := pem.Decode(privKeyPEM)
	if privKeyBlock == nil {
		return nil, fmt.Errorf("failed to decode private key PEM")
	}

	privateKey, err := x509.ParseECPrivateKey(privKeyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %v", err)
	}

	// Read public key
	pubKeyPEM, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read public key: %v", err)
	}

	pubKeyBlock, _ := pem.Decode(pubKeyPEM)
	if pubKeyBlock == nil {
		return nil, fmt.Errorf("failed to decode public key PEM")
	}

	publicKey, err := x509.ParsePKIXPublicKey(pubKeyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %v", err)
	}

	ecdsaPublicKey, ok := publicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not an ECDSA key")
	}

	return &KeyPair{
		PrivateKey: privateKey,
		PublicKey:  ecdsaPublicKey,
	}, nil
}

// GetPublicKeyPEM returns the public key in PEM format
func (kp *KeyPair) GetPublicKeyPEM() ([]byte, error) {
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(kp.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %v", err)
	}

	pubKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	})

	return pubKeyPEM, nil
} 