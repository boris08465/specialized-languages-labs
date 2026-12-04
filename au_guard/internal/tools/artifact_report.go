package tools

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"example.org/auguard/internal/events"
)

type ArtifactReport struct {
	EventID  string `json:"event_id"`
	Artifact string `json:"artifact"`
	Bytes    int64  `json:"bytes"`
	SHA256   string `json:"sha256"`
	Status   string `json:"status"`
	Tool     string `json:"tool,omitempty"`
	Code     string `json:"code,omitempty"`
}

func (r *ArtifactReader) UpdateHashReport(result HashResult) error {
	r.reportMu.Lock()
	defer r.reportMu.Unlock()
	data, err := r.Read(context.Background(), "report.json")
	if err != nil {
		return err
	}
	var report ArtifactReport
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&report); err != nil {
		return errors.New("invalid current artifact report")
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return errors.New("invalid current artifact report")
	}
	if report.Artifact != result.Path {
		return errors.New("artifact report binding mismatch")
	}
	report.SHA256 = result.SHA256
	report.Bytes = result.Bytes
	report.Status = "hashed"
	report.Tool = "hash_artifact"
	report.Code = "ok"
	return r.writeReportWith(report, r.root.Rename)
}

func (r *ArtifactReader) WriteReport(report ArtifactReport) error {
	r.reportMu.Lock()
	defer r.reportMu.Unlock()
	return r.writeReportWith(report, r.root.Rename)
}

// The rename seam is private and used only to test pre-publication failures.
func (r *ArtifactReader) writeReportWith(report ArtifactReport, rename func(string, string) error) error {
	if err := (events.Event{ID: report.EventID, Kind: "auth", Artifact: report.Artifact}).Validate(); err != nil {
		return err
	}
	if err := ValidateArtifactPath(report.Artifact); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return fmt.Errorf("report randomness: %w", err)
	}
	name := ".report-" + hex.EncodeToString(random[:]) + ".tmp"
	f, err := r.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return safeFileError("create report", err)
	}
	defer func() { _ = f.Close(); _ = r.root.Remove(name) }()
	n, err := f.Write(data)
	if err != nil {
		return safeFileError("write report", err)
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	if err = f.Sync(); err != nil {
		return safeFileError("sync report", err)
	}
	if err = f.Close(); err != nil {
		return safeFileError("close report", err)
	}
	if err = rename(name, "report.json"); err != nil {
		return safeFileError("publish report", err)
	}
	return nil
}
