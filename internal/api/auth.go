package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const (
	sessionCookie = "pc_session"
	sessionTTL    = 12 * time.Hour

	// PulsarProtect's admin sign-in limit, internal/adminapi/server.go: 10 an hour, a burst of 5.
	loginPerHour = 10
	loginBurst   = 5

	// dummyHash is verified for an unknown user so the answer takes as long as for a wrong
	// password.
	dummyHash = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// usernameRule is PulsarProtect's rule for a key name; no other name is a user.
var usernameRule = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)

// clientAddress is the host part of the connection's address and nothing else. No
// X-Forwarded-For or other header is trusted: in stage 1 the service is not behind a proxy.
func clientAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/", HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

// authed runs h for a request with a valid session and puts the user's name into its
// context; any other request is 401.
func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || c.Value == "" {
			httpx.WriteErr(w, http.StatusUnauthorized, "unauthorized", "sign in first")
			return
		}
		user, err := s.st.SessionUser(r.Context(), httpx.TokenHash(c.Value), s.clock())
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteErr(w, http.StatusUnauthorized, "unauthorized", "sign in first")
			return
		}
		if err != nil {
			slog.Error("session lookup failed", "err", err)
			httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not check the session")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, user)))
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	now := s.clock()
	ok, err := httpx.Allow(r.Context(), s.st, "login:"+clientAddress(r), loginPerHour, loginBurst, now)
	if err != nil {
		slog.Error("sign-in limit failed", "err", err)
		httpx.WriteErr(w, http.StatusServiceUnavailable, "unavailable", "sign-in is not available now")
		return
	}
	if !ok {
		httpx.WriteErr(w, http.StatusTooManyRequests, "rate_limited", "Too many sign-in attempts. Try again later.")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the body must be JSON with username and password")
		return
	}
	hash := dummyHash
	var u store.User
	if usernameRule.MatchString(req.Username) { // no lookup for a name that cannot exist
		u, err = s.userByName(r.Context(), req.Username)
	} else {
		err = store.ErrNotFound
	}
	switch {
	case err == nil:
		hash = u.PasswordHash
	case errors.Is(err, store.ErrNotFound):
	default:
		slog.Error("user lookup failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not sign in")
		return
	}
	match, _ := httpx.CheckPassword(hash, req.Password)
	if !match || u.Username == "" {
		httpx.WriteErr(w, http.StatusUnauthorized, "unauthorized", "invalid username or password")
		return
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not create the session")
		return
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	if err := s.st.CreateSession(r.Context(), httpx.TokenHash(tok), u.Username, now.Add(sessionTTL)); err != nil {
		slog.Error("creating a session failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not create the session")
		return
	}
	s.setCookie(w, r, tok, int(sessionTTL.Seconds()))
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"username": u.Username})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if err := s.st.DeleteSession(r.Context(), httpx.TokenHash(c.Value)); err != nil {
			slog.Error("deleting a session failed", "err", err)
			httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not sign out")
			return
		}
	}
	s.setCookie(w, r, "", -1)
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"username": Username(r.Context())})
}
