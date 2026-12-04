package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/control"
	"example.org/auguard/internal/tools"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func secureFixture(t *testing.T) (*Server, map[string]string, *control.Memory) {
	t.Helper()
	api := testServer()
	secrets := map[string]string{}
	api.Records = nil
	for _, entry := range []struct {
		id   string
		role authn.Role
	}{{"reader", authn.Reader}, {"operator", authn.Operator}, {"admin", authn.Administrator}, {"other", authn.Operator}} {
		token := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(entry.id[:1], 32)))
		if entry.id == "other" {
			token = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("z", 32)))
		}
		secrets[entry.id] = token
		api.Records = append(api.Records, authn.TokenRecord{ActorID: entry.id, Role: entry.role, SHA256: sha256.Sum256([]byte(token))})
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "alpha.txt"), []byte("fixture content"), 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := tools.NewArtifactReader(root, tools.ArtifactLimit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	api.Reader = reader
	api.Hasher, err = tools.NewHashArtifact(reader, tools.DefaultHashConfig())
	if err != nil {
		t.Fatal(err)
	}
	memory := control.NewMemory()
	api.Controls = memory
	return api, secrets, memory
}
func secureCall(handler http.Handler, token, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	return out
}
func TestHTTPAuthenticationToolsAndApprovalFlow(t *testing.T) {
	api, secrets, memory := secureFixture(t)
	handler := api.Handler()
	for _, tt := range []struct {
		actor, path, body string
		status            int
	}{
		{"", "/v1/tools/read_artifact", `{"path":"alpha.txt"}`, 401},
		{"reader", "/v1/tools/read_artifact", `{"path":"alpha.txt"}`, 200},
		{"reader", "/v1/tools/hash_artifact", `{"path":"alpha.txt"}`, 403},
		{"operator", "/v1/tools/hash_artifact", `{"path":"alpha.txt"}`, 200},
		{"operator", "/v1/tools/hash_artifact", `{"path":"alpha.txt","executable":"evil"}`, 400},
		{"operator", "/v1/tools/read_artifact", `{"path":"../outside"}`, 422},
		{"operator", "/v1/tools/mark_reviewed", `{"arguments":{"event_id":"evt-007","resolution_code":"investigated"}}`, 403},
		{"operator", "/v1/approvals", `{"tool":"mark_reviewed","role":"administrator","arguments":{"event_id":"evt-007","resolution_code":"investigated"}}`, 400},
	} {
		out := secureCall(handler, secrets[tt.actor], tt.path, tt.body)
		if out.Code != tt.status {
			t.Fatalf("%s %s => %d want %d body=%s", tt.actor, tt.path, out.Code, tt.status, out.Body.String())
		}
		t.Logf("actor=%s route=%s status=%d", tt.actor, tt.path, out.Code)
	}
	args := `{"event_id":"evt-007","resolution_code":"investigated"}`
	created := secureCall(handler, secrets["operator"], "/v1/approvals", `{"tool":"mark_reviewed","arguments":`+args+`}`)
	if created.Code != 201 {
		t.Fatal(created.Body.String())
	}
	var a control.Approval
	if err := json.Unmarshal(created.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if a.Status != "pending" || a.ActorID != "operator" || len(a.ArgsHash) != 64 {
		t.Fatal("bad approval binding")
	}
	confirm := secureCall(handler, secrets["admin"], "/v1/approvals/"+a.ID+"/confirm", "{}")
	if confirm.Code != 200 {
		t.Fatal(confirm.Body.String())
	}
	changed := secureCall(handler, secrets["operator"], "/v1/tools/mark_reviewed", `{"approval_id":"`+a.ID+`","arguments":{"event_id":"evt-007","resolution_code":"false_positive"}}`)
	if changed.Code != 403 {
		t.Fatal("changed argument accepted")
	}
	wrong := secureCall(handler, secrets["other"], "/v1/tools/mark_reviewed", `{"approval_id":"`+a.ID+`","arguments":`+args+`}`)
	if wrong.Code != 403 {
		t.Fatal("wrong actor accepted")
	}
	performed := secureCall(handler, secrets["operator"], "/v1/tools/mark_reviewed", `{"approval_id":"`+a.ID+`","arguments":`+args+`}`)
	if performed.Code != 200 {
		t.Fatal(performed.Body.String())
	}
	repeated := secureCall(handler, secrets["operator"], "/v1/tools/mark_reviewed", `{"approval_id":"`+a.ID+`","arguments":`+args+`}`)
	if repeated.Code != 409 || len(memory.Reviews()) != 1 {
		t.Fatal("approval replay created effect")
	}
	t.Log("operator request 201 -> separate admin confirm 200 -> changed args/actor 403 -> operator effect 200 -> replay 409; one effect")
}
