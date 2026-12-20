package api

import (
	"context"
	"net/http"
)

type User struct {
	ID       string
	TenantID string
	// Admin is the platform-global operator flag (users.is_platform_admin), not a tenant membership role.
	Admin bool
}

type ctxKey struct{}

func (s *Server) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		u, ok := s.store.UserBySession(req.Header.Get("Authorization"))
		if !ok {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), ctxKey{}, u)))
	})
}

func UserOf(req *http.Request) User {
	return req.Context().Value(ctxKey{}).(User)
}
