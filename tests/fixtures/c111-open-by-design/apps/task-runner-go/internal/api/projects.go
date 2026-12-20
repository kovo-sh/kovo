package api

import (
	"encoding/json"
	"net/http"
)

func Routes(s *Server) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /api/projects", s.RequireUser(http.HandlerFunc(s.listProjects)))
	mux.Handle("GET /api/projects/{id}", s.RequireUser(http.HandlerFunc(s.getProject)))
	return mux
}

func (s *Server) listProjects(w http.ResponseWriter, req *http.Request) {
	user := UserOf(req)
	if user.Admin {
		writeJSON(w, s.store.GetAllProjects())
	} else {
		writeJSON(w, s.store.GetUserProjects(user.ID))
	}
}

func (s *Server) getProject(w http.ResponseWriter, req *http.Request) {
	user := UserOf(req)
	p, ok := s.store.GetProject(req.PathValue("id"))
	if !ok || (!user.Admin && p.OwnerID != user.ID) {
		http.NotFound(w, req)
		return
	}
	writeJSON(w, p)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
