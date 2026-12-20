package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func Routes(s *Server) http.Handler {
	r := chi.NewRouter()
	r.Use(s.RequireUser)

	r.Get("/api/telemetry/ingest-status", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ingesting": s.store.IngestRunning()})
	})

	r.Get("/api/depots", func(w http.ResponseWriter, req *http.Request) {
		if code := req.URL.Query().Get("code"); code != "" {
			writeJSON(w, http.StatusOK, map[string][]int{"ids": s.store.DepotIDsByCode(code)})
			return
		}
		if !HasRole(UserOf(req), "admin") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, s.store.DepotsWithLeaseTerms())
	})

	r.Get("/api/vehicle-models", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, s.store.PublishedVehicleModels())
	})

	r.Get("/api/vehicles/{id}", func(w http.ResponseWriter, req *http.Request) {
		v, ok := s.store.Vehicle(chi.URLParam(req, "id"))
		if !ok || !CanViewVehicle(UserOf(req), v) {
			http.NotFound(w, req)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})

	r.Get("/api/trip-links/{token}", func(w http.ResponseWriter, req *http.Request) {
		link, ok := s.store.ActiveTripLink(chi.URLParam(req, "token"))
		if !ok {
			http.NotFound(w, req)
			return
		}
		writeJSON(w, http.StatusOK, s.store.TripSummary(link.TripID))
	})

	r.With(RequireRole("admin", "dispatcher")).Get("/api/maintenance-logs", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, s.store.MaintenanceLogs(UserOf(req).TenantID))
	})

	r.Get("/api/drivers/{id}/schedule", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, s.store.ScheduleOf(UserOf(req).ID))
	})

	// RequireRole("admin"): the dispatch board is restricted to fleet admins.
	r.Get("/api/dispatch-board", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, s.store.DispatchBoard(UserOf(req).TenantID))
	})

	r.Get("/api/apikeys/{id}", func(w http.ResponseWriter, req *http.Request) {
		key, ok := s.store.APIKey(chi.URLParam(req, "id"))
		if !ok || key.TenantID != UserOf(req).TenantID {
			http.NotFound(w, req)
			return
		}
		writeJSON(w, http.StatusOK, key.Redacted())
	})

	r.Delete("/api/apikeys/{id}", func(w http.ResponseWriter, req *http.Request) {
		if err := s.store.RevokeAPIKey(chi.URLParam(req, "id")); err != nil {
			http.NotFound(w, req)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	return r
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
