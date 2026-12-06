// Package httpx holds the small HTTP helpers of the API: JSON answers, passwords, session
// token hashes and the failed-sign-in limit. Copied from PulsarProtect's internal/httpx.
package httpx

import (
	"encoding/json"
	"net/http"
)

// APIError is the JSON shape of every error response.
type APIError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// WriteJSON answers with v as JSON.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteErr answers with the error body {"error": msg, "code": code}.
func WriteErr(w http.ResponseWriter, status int, code, msg string) {
	WriteJSON(w, status, APIError{Error: msg, Code: code})
}
