package api

import (
	"net/http"
	"slices"
)

func HasRole(u *User, roles ...string) bool { return slices.Contains(roles, u.Role) }

func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !HasRole(UserOf(req), roles...) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, req)
		})
	}
}

func CanViewVehicle(u *User, v *Vehicle) bool {
	if v.TenantID == u.TenantID {
		return true
	}
	return slices.Contains(v.SharedOperators, u.ID)
}
