package authn

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthenticationBoundary(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	records := []TokenRecord{{"actor", Operator, sha256.Sum256([]byte(token))}}
	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(r.Context())
		if !ok || p.ActorID != "actor" || p.Role != Operator {
			t.Fatal("principal absent")
		}
		calls++
		w.WriteHeader(204)
	})
	handler := Middleware(records, next)
	for _, headers := range [][]string{nil, {"Bearer wrong"}, {"Basic " + token}, {"Bearer " + token, "Bearer " + token}, {"Bearer " + token + ",other"}} {
		req := httptest.NewRequest("GET", "/", nil)
		for _, v := range headers {
			req.Header.Add("Authorization", v)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		if out.Code != 401 || strings.Contains(out.Body.String(), token) {
			t.Fatalf("bad auth status=%d", out.Code)
		}
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Role", "administrator")
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	if out.Code != 204 || calls != 1 {
		t.Fatal("valid credential rejected")
	}
}
func TestTokenFilesAndStrictLoading(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	cfg, err := InitTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tokens.json")
	before, err := os.ReadFile(cfg.Tokens[0].TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InitTokens(dir); err == nil {
		t.Fatal("init replaced existing credentials")
	}
	after, _ := os.ReadFile(cfg.Tokens[0].TokenFile)
	if string(before) != string(after) {
		t.Fatal("credential changed on repeat")
	}
	records, err := LoadTokens(path)
	if err != nil || len(records) != 3 {
		t.Fatal("private config failed", err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), strings.TrimSpace(string(before))) {
		t.Fatal("manifest contains secret")
	}
	cfg.Tokens[1].ActorID = cfg.Tokens[0].ActorID
	bad, _ := json.Marshal(cfg)
	os.WriteFile(path, bad, 0600)
	if _, err := LoadTokens(path); err == nil {
		t.Fatal("duplicate actor accepted")
	}
	cfg.Tokens[1].ActorID = "operator"
	cfg.Tokens[1].Role = "owner"
	bad, _ = json.Marshal(cfg)
	os.WriteFile(path, bad, 0600)
	if _, err := LoadTokens(path); err == nil {
		t.Fatal("unknown role accepted")
	}
	os.WriteFile(path, raw, 0600)
	os.Chmod(path, 0644)
	if _, err := LoadTokens(path); err == nil {
		t.Fatal("broad credential mode accepted")
	}
	repo := t.TempDir()
	os.Mkdir(filepath.Join(repo, ".git"), 0700)
	if _, err := InitTokens(filepath.Join(repo, "private")); err == nil {
		t.Fatal("credentials created in checkout")
	}
	t.Log("token directory 0700, files 0600; manifest has paths only; repeat init denied; checkout forbidden")
}
