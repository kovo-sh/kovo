package main

import (
	"encoding/json"
	"net/http"
)

type Subscription struct {
	UserID string `json:"user_id"`
	Plan   string `json:"plan"`
	Active bool   `json:"active"`
}

func (s *Server) getSubscription(w http.ResponseWriter, r *http.Request) {
	var sub Subscription
	err := s.db.QueryRowContext(r.Context(),
		`SELECT user_id, plan, active FROM subscriptions WHERE user_id = $1`,
		currentUser(r).ID).Scan(&sub.UserID, &sub.Plan, &sub.Active)
	writeRow(w, http.StatusOK, sub, err)
}

func (s *Server) cancelSubscription(w http.ResponseWriter, r *http.Request) {
	_, err := s.db.ExecContext(r.Context(),
		`UPDATE subscriptions SET active = false WHERE user_id = $1`, currentUser(r).ID)
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getVenue(w http.ResponseWriter, r *http.Request) {
	var out struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	err := s.db.QueryRowContext(r.Context(),
		`SELECT id, name FROM venues WHERE id = $1`, r.PathValue("id")).Scan(&out.ID, &out.Name)
	writeRow(w, http.StatusOK, out, err)
}

type Enquiry struct {
	ID      string `json:"id"`
	VenueID string `json:"venue_id"`
	State   string `json:"state"`
}

func (s *Server) createEnquiry(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Message string `json:"message"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var out Enquiry
	err := s.db.QueryRowContext(r.Context(),
		`INSERT INTO enquiries (venue_id, sender_id, message, state) VALUES ($1, $2, $3, 'open')
		 RETURNING id, venue_id, state`,
		r.PathValue("id"), currentUser(r).ID, in.Message).Scan(&out.ID, &out.VenueID, &out.State)
	writeRow(w, http.StatusCreated, out, err)
}

func (s *Server) answerEnquiry(w http.ResponseWriter, r *http.Request) {
	var out Enquiry
	err := s.db.QueryRowContext(r.Context(),
		`UPDATE enquiries e SET state = 'answered' FROM venues v
		  WHERE e.id = $1 AND v.id = e.venue_id AND v.org_id = $2 RETURNING e.id, e.venue_id, e.state`,
		r.PathValue("id"), currentUser(r).OrgID).Scan(&out.ID, &out.VenueID, &out.State)
	writeRow(w, http.StatusOK, out, err)
}

type Event struct {
	ID       string `json:"id"`
	OrgID    string `json:"org_id"`
	Audience string `json:"audience"`
	Title    string `json:"title"`
}

func (s *Server) visibleEvent(r *http.Request) (Event, error) {
	var e Event
	err := s.db.QueryRowContext(r.Context(),
		`SELECT id, org_id, audience, title FROM events WHERE id = $1 AND (audience = 'everyone' OR org_id = $2)`,
		r.PathValue("id"), currentUser(r).OrgID).Scan(&e.ID, &e.OrgID, &e.Audience, &e.Title)
	return e, err
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) {
	event, err := s.visibleEvent(r)
	writeRow(w, http.StatusOK, event, err)
}

func (s *Server) putRsvp(w http.ResponseWriter, r *http.Request) {
	event, err := s.visibleEvent(r)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var out struct {
		EventID string `json:"event_id"`
		UserID  string `json:"user_id"`
	}
	err = s.db.QueryRowContext(r.Context(),
		`INSERT INTO rsvps (event_id, user_id) VALUES ($1, $2)
		 ON CONFLICT (event_id, user_id) DO UPDATE SET user_id = excluded.user_id RETURNING event_id, user_id`,
		event.ID, currentUser(r).ID).Scan(&out.EventID, &out.UserID)
	writeRow(w, http.StatusOK, out, err)
}
