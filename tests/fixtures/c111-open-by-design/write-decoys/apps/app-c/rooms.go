package main

import (
	"encoding/json"
	"net/http"
)

type Room struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Capacity int    `json:"capacity"`
	Notes    string `json:"notes"`
}

// writeRow answers the scanned value, or 404 when the statement matched no row.
func writeRow(w http.ResponseWriter, status int, v any, err error) {
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) getRoom(w http.ResponseWriter, r *http.Request) {
	var room Room
	err := s.db.QueryRowContext(r.Context(),
		`SELECT id, name, capacity, notes FROM rooms WHERE id = $1 AND org_id = $2`,
		r.PathValue("id"), currentUser(r).OrgID).Scan(&room.ID, &room.Name, &room.Capacity, &room.Notes)
	writeRow(w, http.StatusOK, room, err)
}

func (s *Server) putRoom(w http.ResponseWriter, r *http.Request) {
	var in, room Room
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	err := s.db.QueryRowContext(r.Context(),
		`UPDATE rooms SET name = $3, capacity = $4, notes = $5 WHERE id = $1 AND org_id = $2
		 RETURNING id, name, capacity, notes`,
		r.PathValue("id"), currentUser(r).OrgID, in.Name, in.Capacity, in.Notes).
		Scan(&room.ID, &room.Name, &room.Capacity, &room.Notes)
	writeRow(w, http.StatusOK, room, err)
}

func (s *Server) patchRoomNotes(w http.ResponseWriter, r *http.Request) {
	var in, out struct {
		ID    string `json:"id"`
		Notes string `json:"notes"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	err := s.db.QueryRowContext(r.Context(),
		`UPDATE rooms SET notes = $3 WHERE id = $1 AND org_id = $2 RETURNING id, notes`,
		r.PathValue("id"), currentUser(r).OrgID, in.Notes).Scan(&out.ID, &out.Notes)
	writeRow(w, http.StatusOK, out, err)
}

type Schedule struct {
	ID    string `json:"id"`
	Hours string `json:"hours"`
}

func (s *Server) getSchedule(w http.ResponseWriter, r *http.Request) {
	var out Schedule
	err := s.db.QueryRowContext(r.Context(),
		`SELECT id, hours FROM schedules WHERE id = $1 AND org_id = $2`,
		r.PathValue("id"), currentUser(r).OrgID).Scan(&out.ID, &out.Hours)
	writeRow(w, http.StatusOK, out, err)
}

func (s *Server) putSchedule(w http.ResponseWriter, r *http.Request) {
	var in Schedule
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	_, err := s.db.ExecContext(r.Context(),
		`UPDATE schedules SET hours = $3 WHERE id = $1 AND org_id = $2`,
		r.PathValue("id"), currentUser(r).OrgID, in.Hours)
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
