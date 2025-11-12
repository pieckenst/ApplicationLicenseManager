package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/gorilla/mux"
	"github.com/joho/godotenv"
	"github.com/yourusername/LicenseManager/cmd/activationserver/crypto"
)

// ActivationRequest represents the incoming activation request
type ActivationRequest struct {
	Token     string `json:"token"`
	Signature string `json:"signature"`
}

// ActivationResponse represents the server's response
type ActivationResponse struct {
	Success       bool   `json:"success"`
	ActivationKey string `json:"activationKey,omitempty"`
	Signature     string `json:"signature,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	Error         string `json:"error,omitempty"`
}

var (
	logger  *log.Logger
	keyPair *crypto.KeyPair
)

func init() {
	// Initialize logger
	logFile, err := os.OpenFile("activation_server.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatal(err)
	}
	logger = log.New(logFile, "", log.LstdFlags)

	// Load environment variables
	if err := godotenv.Load(); err != nil {
		logger.Printf("Warning: Error loading .env file: %v", err)
	}

	// Initialize key pair
	keyDir := os.Getenv("KEY_DIR")
	if keyDir == "" {
		keyDir = "keys"
	}
	keyDir = filepath.Join(".", keyDir)

	kp, err := crypto.InitializeKeyPair(keyDir)
	if err != nil {
		logger.Fatalf("Failed to initialize key pair: %v", err)
	}
	keyPair = kp
}

func main() {
	router := mux.NewRouter()
	
	// API routes
	router.HandleFunc("/api/v1/activate", handleActivation).Methods("POST")
	router.HandleFunc("/api/v1/public-key", handlePublicKey).Methods("GET")
	router.HandleFunc("/api/v1/health", handleHealth).Methods("GET")

	// Middleware
	router.Use(loggingMiddleware)
	router.Use(recoveryMiddleware)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	server := &http.Server{
		Addr:         ":" + port,
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	logger.Printf("Starting activation server on port %s", port)
	if err := server.ListenAndServe(); err != nil {
		logger.Fatalf("Server failed to start: %v", err)
	}
}

func handleActivation(w http.ResponseWriter, r *http.Request) {
	var req ActivationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendErrorResponse(w, http.StatusBadRequest, "Invalid request format")
		return
	}

	// Validate and decrypt token
	token, err := crypto.ValidateAndDecryptToken(req.Token, req.Signature, keyPair.PublicKey)
	if err != nil {
		sendErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}

	// Generate activation key
	activationKey, err := crypto.GenerateActivationKey(token, keyPair.PrivateKey)
	if err != nil {
		sendErrorResponse(w, http.StatusInternalServerError, "Failed to generate activation key")
		return
	}

	// Send success response
	response := ActivationResponse{
		Success:       true,
		ActivationKey: activationKey.Key,
		Signature:     activationKey.Signature,
		ExpiresAt:     activationKey.ExpiresAt,
	}
	sendJsonResponse(w, http.StatusOK, response)
}

func handlePublicKey(w http.ResponseWriter, r *http.Request) {
	publicKeyPEM, err := keyPair.GetPublicKeyPEM()
	if err != nil {
		sendErrorResponse(w, http.StatusInternalServerError, "Failed to get public key")
		return
	}

	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(publicKeyPEM)
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	sendJsonResponse(w, http.StatusOK, map[string]string{"status": "healthy"})
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		logger.Printf(
			"%s %s %s %v",
			r.Method,
			r.RequestURI,
			r.RemoteAddr,
			time.Since(start),
		)
	})
}

func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				logger.Printf("panic: %v", err)
				sendErrorResponse(w, http.StatusInternalServerError, "Internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func sendJsonResponse(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logger.Printf("Error encoding response: %v", err)
	}
}

func sendErrorResponse(w http.ResponseWriter, status int, message string) {
	response := ActivationResponse{
		Success: false,
		Error:   message,
	}
	sendJsonResponse(w, status, response)
}
