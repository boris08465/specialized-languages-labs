package authn

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type TokenFile struct {
	ActorID   string `json:"actor_id"`
	Role      Role   `json:"role"`
	TokenFile string `json:"token_file"`
}
type TokenConfig struct {
	Tokens []TokenFile `json:"tokens"`
}

func inCheckout(path string) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		if filepath.Dir(dir) == dir {
			return false
		}
	}
}
func privateFile(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("credential path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, errors.New("credential unavailable")
	}
	if inCheckout(resolved) {
		return nil, errors.New("credential must be outside checkout")
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, errors.New("credential unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("credential file must have mode 0600")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, errors.New("credential size invalid")
	}
	return data, nil
}
func LoadTokens(path string) ([]TokenRecord, error) {
	data, err := privateFile(path, 65536)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg TokenConfig
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || len(cfg.Tokens) != 3 {
		return nil, errors.New("invalid token config")
	}
	actors := map[string]bool{}
	digests := map[[32]byte]bool{}
	records := make([]TokenRecord, 0, 3)
	for _, entry := range cfg.Tokens {
		if entry.ActorID == "" || len(entry.ActorID) > 64 || actors[entry.ActorID] || !ValidRole(entry.Role) {
			return nil, errors.New("invalid token actor or role")
		}
		secret, err := privateFile(entry.TokenFile, 128)
		if err != nil {
			return nil, err
		}
		token := strings.TrimSpace(string(secret))
		if !validToken(token) {
			return nil, errors.New("invalid token file")
		}
		digest := sha256.Sum256([]byte(token))
		if digests[digest] {
			return nil, errors.New("duplicate token credential")
		}
		actors[entry.ActorID] = true
		digests[digest] = true
		records = append(records, TokenRecord{entry.ActorID, entry.Role, digest})
	}
	return records, nil
}
func InitTokens(dir string) (TokenConfig, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return TokenConfig{}, err
	}
	if inCheckout(filepath.Join(absolute, "tokens.json")) {
		return TokenConfig{}, errors.New("tokens must be outside checkout")
	}
	if err = os.MkdirAll(absolute, 0700); err != nil {
		return TokenConfig{}, err
	}
	absolute, err = filepath.EvalSymlinks(absolute)
	if err != nil || inCheckout(filepath.Join(absolute, "tokens.json")) {
		return TokenConfig{}, errors.New("tokens must be outside checkout")
	}
	info, err := os.Stat(absolute)
	if err != nil || info.Mode().Perm() != 0700 {
		return TokenConfig{}, errors.New("token directory must have mode 0700")
	}
	cfg := TokenConfig{Tokens: []TokenFile{{"student-reader", Reader, filepath.Join(absolute, "reader.token")}, {"student-operator", Operator, filepath.Join(absolute, "operator.token")}, {"course-admin", Administrator, filepath.Join(absolute, "admin.token")}}}
	paths := []string{filepath.Join(absolute, "tokens.json")}
	for _, entry := range cfg.Tokens {
		paths = append(paths, entry.TokenFile)
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return TokenConfig{}, errors.New("credential already exists")
		}
	}
	created := []string{}
	complete := false
	defer func() {
		if !complete {
			for _, path := range created {
				_ = os.Remove(path)
			}
		}
	}()
	write := func(path string, data []byte) error {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		created = append(created, path)
		defer f.Close()
		if _, err = f.Write(data); err != nil {
			return err
		}
		if err = f.Sync(); err != nil {
			return err
		}
		return f.Close()
	}
	for _, entry := range cfg.Tokens {
		var raw [32]byte
		if _, err = rand.Read(raw[:]); err != nil {
			return TokenConfig{}, err
		}
		if err = write(entry.TokenFile, []byte(base64.RawURLEncoding.EncodeToString(raw[:])+"\n")); err != nil {
			return TokenConfig{}, err
		}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return TokenConfig{}, err
	}
	if err = write(paths[0], data); err != nil {
		return TokenConfig{}, err
	}
	complete = true
	return cfg, nil
}
