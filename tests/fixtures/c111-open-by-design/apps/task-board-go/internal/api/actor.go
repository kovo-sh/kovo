package api

import (
	"database/sql"
	"net/http"
)

type Actor struct {
	UserID        string
	TenantID      string
	Role          string
	IsGlobalAdmin bool
}

type actorHandler func(w http.ResponseWriter, r *http.Request, actor Actor)

func (s *Server) withActor(next actorHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var a Actor
		err := s.db.QueryRow(
			`SELECT u.id, u.tenant_id, u.role, u.is_global_admin
			   FROM sessions s JOIN users u ON u.id = s.user_id
			  WHERE s.token = $1`,
			r.Header.Get("Authorization"),
		).Scan(&a.UserID, &a.TenantID, &a.Role, &a.IsGlobalAdmin)
		if err == sql.ErrNoRows {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		next(w, r, a)
	}
}
