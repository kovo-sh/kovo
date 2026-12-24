package main

import (
	"context"
	"net/http"
)

type User struct {
	ID    string
	OrgID string
	Role  string
}

type userKey struct{}

func (s *Server) session(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var u User
		row := s.db.QueryRowContext(r.Context(),
			`SELECT u.id, u.org_id, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = $1`,
			r.Header.Get("Authorization"))
		if err := row.Scan(&u.ID, &u.OrgID, &u.Role); err != nil {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
	})
}

func currentUser(r *http.Request) User { return r.Context().Value(userKey{}).(User) }

func adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r).Role != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}
