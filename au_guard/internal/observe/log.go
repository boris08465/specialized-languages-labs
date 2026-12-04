package observe

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
)

func New(out io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(out, nil)) }
func NewRunID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
