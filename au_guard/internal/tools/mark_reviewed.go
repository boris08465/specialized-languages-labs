package tools

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.org/auguard/internal/events"
	"io"
)

type MarkReviewedArgs struct {
	EventID        string `json:"event_id"`
	ResolutionCode string `json:"resolution_code"`
}

func DecodeMarkReviewed(raw []byte) (MarkReviewedArgs, string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var args MarkReviewedArgs
	if dec.Decode(&args) != nil || dec.Decode(new(any)) != io.EOF {
		return MarkReviewedArgs{}, "", errors.New("invalid mark arguments")
	}
	hash, err := HashMarkReviewedArgs(args)
	return args, hash, err
}
func HashMarkReviewedArgs(args MarkReviewedArgs) (string, error) {
	if err := (events.Event{ID: args.EventID, Kind: "auth"}).Validate(); err != nil {
		return "", err
	}
	switch args.ResolutionCode {
	case "investigated", "false_positive", "follow_up":
	default:
		return "", errors.New("invalid resolution code")
	}
	canonical, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(append([]byte("au_guard/mark_reviewed/v1\n"), canonical...))
	return hex.EncodeToString(hash[:]), nil
}
