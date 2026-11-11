// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package auth handles dashboard users: password login, sessions stored in
// Postgres (alexedwards/scs), roles (admin, viewer) and CSRF protection.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/alexedwards/scs/pgxstore"
	"github.com/alexedwards/scs/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/copanhq/copan/internal/server/db"
)

const (
	RoleAdmin  = "admin"
	RoleViewer = "viewer"

	MinPasswordLen = 10
	sessionKey     = "user_id"
)

// Cost is the bcrypt work factor. Tests lower it; bcrypt is deliberately slow.
var Cost = 12

// User is the logged-in user, as handlers and the UI see it.
type User struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
}

func (u User) IsAdmin() bool { return u.Role == RoleAdmin }

type Auth struct {
	Sessions *scs.SessionManager
	q        *db.Queries
	log      *slog.Logger
	limit    *limiter
}

// New sets up sessions in the sessions table. secure marks the cookie
// Secure: set it when the dashboard is served over https (behind nginx).
func New(pool *pgxpool.Pool, secure bool, log *slog.Logger) *Auth {
	sm := scs.New()
	sm.Store = pgxstore.New(pool)
	sm.Lifetime = 30 * 24 * time.Hour
	sm.IdleTimeout = 7 * 24 * time.Hour
	sm.Cookie.Name = "copan_session"
	sm.Cookie.HttpOnly = true
	sm.Cookie.SameSite = http.SameSiteLaxMode
	sm.Cookie.Secure = secure
	sm.Cookie.Path = "/"
	if log == nil {
		log = slog.Default()
	}
	return &Auth{Sessions: sm, q: db.New(pool), log: log, limit: newLimiter(10, 15*time.Minute)}
}

// HashPassword enforces the minimum length and hashes with bcrypt.
func HashPassword(pw string) (string, error) {
	if len([]rune(pw)) < MinPasswordLen {
		return "", errors.New("password must be at least 10 characters")
	}
	if len(pw) > 72 {
		return "", errors.New("password must be at most 72 bytes (bcrypt's limit)")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), Cost)
	return string(h), err
}

// NormalizeEmail lowercases and trims; users.email is stored lowercase.
func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// A hash to compare against when the email doesn't exist, so a failed
// login takes the same time either way (no account enumeration by timing).
var dummyHash = sync.OnceValue(func() []byte {
	h, _ := bcrypt.GenerateFromPassword([]byte("copan-dummy-password"), Cost)
	return h
})

// ---- handlers ----

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// Login: POST {"email","password"} → 200 {user} with a session cookie.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	email := NormalizeEmail(req.Email)
	key := clientIP(r) + "|" + email
	if !a.limit.allow(key) {
		writeError(w, http.StatusTooManyRequests, "too many failed logins; try again in 15 minutes")
		return
	}

	u, err := a.q.UserByEmail(r.Context(), email)
	hash := dummyHash()
	if err == nil {
		hash = []byte(u.PasswordHash)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusServiceUnavailable, "login unavailable")
		return
	}
	ok := bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) == nil
	if !ok || err != nil || u.Disabled {
		a.limit.fail(key)
		a.log.Warn("login failed", "email", email, "ip", clientIP(r))
		writeError(w, http.StatusUnauthorized, "wrong email or password")
		return
	}
	a.limit.reset(key)

	// New token on login: a session id planted before login (fixation) is useless.
	if err := a.Sessions.RenewToken(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "login unavailable")
		return
	}
	a.Sessions.Put(r.Context(), sessionKey, u.ID)
	now := time.Now()
	a.q.TouchUserLogin(r.Context(), db.TouchUserLoginParams{ID: u.ID, At: &now})
	a.log.Info("login", "user", u.Email)
	writeJSON(w, http.StatusOK, User{ID: u.ID, Email: u.Email, Name: u.Name, Role: u.Role})
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if err := a.Sessions.Destroy(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "logout failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) Me(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	writeJSON(w, http.StatusOK, u)
}

// ---- middleware ----

type userKey struct{}

func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey{}).(User)
	return u, ok
}

// RequireUser loads the session's user (every request: a disabled or deleted
// user loses access immediately) or answers 401.
func (a *Auth) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := a.Sessions.GetInt64(r.Context(), sessionKey)
		if id == 0 {
			writeError(w, http.StatusUnauthorized, "not logged in")
			return
		}
		u, err := a.q.UserByID(r.Context(), id)
		if err != nil || u.Disabled {
			a.Sessions.Destroy(r.Context())
			writeError(w, http.StatusUnauthorized, "not logged in")
			return
		}
		ctx := context.WithValue(r.Context(), userKey{}, User{ID: u.ID, Email: u.Email, Name: u.Name, Role: u.Role})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireAdmin must run after RequireUser.
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, ok := UserFrom(r.Context()); !ok || !u.IsAdmin() {
			writeError(w, http.StatusForbidden, "admins only")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SameOrigin rejects state-changing requests from other sites (CSRF). The
// session cookie is SameSite=Lax already; this also covers old browsers and
// subdomain siblings: Sec-Fetch-Site must be same-origin, or the Origin
// header must match the request host.
func SameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
			if site != "same-origin" && site != "none" {
				writeError(w, http.StatusForbidden, "cross-site request refused")
				return
			}
		} else if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				writeError(w, http.StatusForbidden, "cross-site request refused")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- helpers ----

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr) // chi's RealIP has applied X-Real-IP / X-Forwarded-For
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// limiter counts failed logins per key in a sliding window.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	fails  map[string][]time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, fails: map[string][]time.Time{}}
}

func (l *limiter) prune(key string, now time.Time) []time.Time {
	kept := l.fails[key][:0]
	for _, t := range l.fails[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, key)
		return nil
	}
	l.fails[key] = kept
	return kept
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, time.Now())) < l.max
}

func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.fails[key] = append(l.prune(key, now), now)
	if len(l.fails) > 10000 { // bound memory under a spray of random emails
		for k := range l.fails {
			l.prune(k, now)
		}
	}
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}
