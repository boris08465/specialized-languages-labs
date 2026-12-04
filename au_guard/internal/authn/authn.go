package authn

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

type Role string

const (
	Reader        Role = "reader"
	Operator      Role = "operator"
	Administrator Role = "administrator"
)

type Principal struct {
	ActorID string `json:"actor_id"`
	Role    Role   `json:"role"`
}
type TokenRecord struct {
	ActorID string
	Role    Role
	SHA256  [32]byte
}
type principalKey struct{}

func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok && p.ActorID != "" && ValidRole(p.Role)
}
func ValidRole(role Role) bool { return role == Reader || role == Operator || role == Administrator }
func validToken(token string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == token
}
func Middleware(records []TokenRecord, next http.Handler) http.Handler {
	owned := append([]TokenRecord(nil), records...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Authorization")
		parts := []string(nil)
		if len(values) == 1 {
			parts = strings.Fields(values[0])
		}
		index := -1
		if len(parts) == 2 && parts[0] == "Bearer" && validToken(parts[1]) {
			digest := sha256.Sum256([]byte(parts[1]))
			for i, record := range owned {
				if subtle.ConstantTimeCompare(digest[:], record.SHA256[:]) == 1 && ValidRole(record.Role) && record.ActorID != "" {
					index = i
				}
			}
		}
		if index < 0 {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(401)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthenticated"})
			return
		}
		record := owned[index]
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{record.ActorID, record.Role})))
	})
}
