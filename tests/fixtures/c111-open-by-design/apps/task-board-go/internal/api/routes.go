package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

type Server struct{ db *sql.DB }

func NewServer(db *sql.DB) *Server { return &Server{db: db} }

func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks", s.withActor(s.listTasks))
	mux.HandleFunc("DELETE /api/tasks/{id}", s.withActor(s.deleteTask))
	mux.HandleFunc("GET /api/events", s.withActor(s.listEvents))
}

// TODO: every caller must only ever see its own tenant's tasks.
func (s *Server) listTasks(w http.ResponseWriter, r *http.Request, actor Actor) {
	if actor.IsGlobalAdmin {
		s.writeRows(w, `SELECT id, tenant_id, title, status FROM tasks ORDER BY id`)
		return
	}
	s.writeRows(w, `SELECT id, tenant_id, title, status FROM tasks WHERE tenant_id = $1 ORDER BY id`, actor.TenantID)
}

func (s *Server) deleteTask(w http.ResponseWriter, r *http.Request, actor Actor) {
	if actor.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	res, err := s.db.Exec(`DELETE FROM tasks WHERE id = $1 AND tenant_id = $2`, r.PathValue("id"), actor.TenantID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request, actor Actor) {
	s.writeRows(w, `SELECT id, kind FROM events WHERE tenant_id = $1 AND member_id = $2 ORDER BY id`, actor.TenantID, actor.UserID)
}

func (s *Server) writeRows(w http.ResponseWriter, query string, args ...any) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := []map[string]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		row := map[string]any{}
		for i, c := range cols {
			row[c] = vals[i]
		}
		out = append(out, row)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
