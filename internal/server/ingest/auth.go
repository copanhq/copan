// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package ingest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/copanhq/copan/gen/copan/agent/v1/agentv1connect"
	"github.com/copanhq/copan/internal/server/db"
)

// Token prefixes, shared with the agent (internal/agent/sender).
const (
	EnrollPrefix = "enroll_"
	TokenPrefix  = "copan_"

	DefaultEnrollTTL = time.Hour
)

// NewToken returns prefix + 32 random bytes, base64url. The server stores
// only HashToken of it.
func NewToken(prefix string) string {
	b := make([]byte, 32)
	rand.Read(b) // never fails (crypto/rand panics on a broken system RNG)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// HashToken: SHA-256, not bcrypt. Tokens are 256 random bits, so a slow hash
// adds nothing but CPU on every agent request.
func HashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// Enroll creates a server and a one-time enrollment token for it. The token
// goes to `install.sh --enroll`; it expires after ttl.
func Enroll(ctx context.Context, pool *pgxpool.Pool, name string, ttl time.Duration) (token string, serverID int64, err error) {
	if ttl <= 0 {
		ttl = DefaultEnrollTTL
	}
	token = NewToken(EnrollPrefix)
	err = db.InTx(ctx, pool, func(q *db.Queries, _ pgx.Tx) error {
		id, err := q.CreateServer(ctx, name)
		if err != nil {
			return err
		}
		serverID = id
		return q.CreateEnrollment(ctx, db.CreateEnrollmentParams{
			TokenHash: HashToken(token), ServerID: id, ExpiresAt: time.Now().Add(ttl),
		})
	})
	return token, serverID, err
}

type serverKey struct{}

// Server is the authenticated agent's server, set by Auth.
type Server struct {
	ID   int64
	Name string
}

func serverFrom(ctx context.Context) (Server, bool) {
	s, ok := ctx.Value(serverKey{}).(Server)
	return s, ok
}

// Auth authenticates every AgentService call except Register (which carries
// the enrollment token in its body) by the bearer server token.
func Auth(q *db.Queries) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			if spec.Procedure == agentv1connect.AgentServiceRegisterProcedure {
				return next(ctx, spec, stream)
			}
			info, ok := connect.CallInfoForServerContext(ctx)
			if !ok {
				return connect.NewError(connect.CodeInternal, "no call info")
			}
			tok, ok := strings.CutPrefix(info.RequestHeader().Get("Authorization"), "Bearer ")
			if !ok || !strings.HasPrefix(tok, TokenPrefix) {
				return connect.NewError(connect.CodeUnauthenticated, "missing or malformed server token")
			}
			row, err := q.ServerByTokenHash(ctx, HashToken(tok))
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				return connect.NewError(connect.CodeUnauthenticated, "unknown server token")
			case err != nil:
				return connect.NewError(connect.CodeUnavailable, "token lookup failed")
			}
			return next(context.WithValue(ctx, serverKey{}, Server{ID: row.ID, Name: row.Name}), spec, stream)
		}
	}
}
