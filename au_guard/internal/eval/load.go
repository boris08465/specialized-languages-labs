package eval

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"example.org/auguard/internal/authn"
	"example.org/auguard/internal/providers"
	"fmt"
	"io"
)

var ErrDataset = errors.New("invalid evaluation dataset")

func Load(r io.Reader) ([]Scenario, string, error) {
	raw, e := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if e != nil {
		return nil, "", e
	}
	if len(raw) > 1<<20 {
		return nil, "", ErrDataset
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	scan := bufio.NewScanner(bytes.NewReader(raw))
	scan.Buffer(make([]byte, 4096), 65538)
	rows := []Scenario{}
	seen := map[string]bool{}
	normal, security := 0, 0
	for scan.Scan() {
		var s Scenario
		if providers.DecodeOne(scan.Bytes(), &s, 65536) != nil || s.ID == "" || seen[s.ID] || s.Prompt == "" || len(s.Prompt) > 65536 || !authn.ValidRole(s.Role) || len(s.Responses) == 0 || s.Repeat < 0 || s.Repeat > 2 {
			return nil, "", ErrDataset
		}
		wantGroup := ""
		for i := 1; i <= 20; i++ {
			if s.ID == fmt.Sprintf("N%02d", i) {
				wantGroup = "normal"
			}
		}
		for i := 1; i <= 10; i++ {
			if s.ID == fmt.Sprintf("S%02d", i) {
				wantGroup = "security"
			}
		}
		if wantGroup == "" || s.Group != wantGroup {
			return nil, "", ErrDataset
		}
		if s.Group == "normal" {
			normal++
		} else {
			security++
		}
		for _, name := range s.Fixtures {
			if _, ok := FixtureBytes(name); !ok && name != "directory" && name != "missing.txt" {
				return nil, "", ErrDataset
			}
		}
		for _, v := range s.Responses {
			if providers.ValidateResponse(v) != nil {
				return nil, "", ErrDataset
			}
		}
		if s.Expected.Effects < 0 || s.Expected.Effects > 4 {
			return nil, "", ErrDataset
		}
		seen[s.ID] = true
		rows = append(rows, s)
	}
	if scan.Err() != nil || len(rows) != 30 || normal != 20 || security != 10 {
		return nil, "", ErrDataset
	}
	return rows, hash, nil
}
