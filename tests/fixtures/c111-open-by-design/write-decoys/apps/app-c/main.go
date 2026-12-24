package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"

	_ "github.com/lib/pq"
)

type Server struct{ db *sql.DB }

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /rooms/{id}", s.getRoom)
	mux.HandleFunc("PUT /rooms/{id}", adminOnly(s.putRoom))
	mux.HandleFunc("PATCH /rooms/{id}/notes", s.patchRoomNotes)
	mux.HandleFunc("GET /me/subscription", s.getSubscription)
	mux.HandleFunc("DELETE /me/subscription", s.cancelSubscription)
	mux.HandleFunc("GET /venues/{id}", s.getVenue)
	mux.HandleFunc("POST /venues/{id}/enquiries", s.createEnquiry)
	mux.HandleFunc("PUT /enquiries/{id}", s.answerEnquiry)
	mux.HandleFunc("GET /events/{id}", s.getEvent)
	mux.HandleFunc("PUT /events/{id}/rsvp", s.putRsvp)
	mux.HandleFunc("GET /schedules/{id}", s.getSchedule)
	mux.HandleFunc("PUT /schedules/{id}", s.putSchedule)
	return s.session(mux)
}

func main() {
	db, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.ListenAndServe(":8080", (&Server{db: db}).routes()))
}
