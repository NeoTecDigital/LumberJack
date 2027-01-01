// Written by Richard Christopher, Copyright 2026 NeoTec, LLC
// Package store implements the resident, command-only persistence profile.
package store

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var (
	ErrInvalid     = errors.New("invalid record command")
	ErrConflict    = errors.New("record revision or identity conflict")
	ErrDenied      = errors.New("record access denied")
	ErrAbsent      = errors.New("record not found")
	ErrUnavailable = errors.New("record durability unresolved")
)

const MaxEdits = 256
const MaxBytes = 1 << 20
const Root = "root"

type Expected struct {
	Revision *uint64 `json:"revision,omitempty"`
	Topology *uint64 `json:"topology,omitempty"`
}
type Command struct {
	ID       string              `json:"command_id"`
	Expected map[string]Expected `json:"expected,omitempty"`
	Edits    []Edit              `json:"edits"`
}
type Edit struct {
	Op        string          `json:"op"`
	ID        string          `json:"id,omitempty"`
	Kind      string          `json:"kind,omitempty"`
	Key       string          `json:"key,omitempty"`
	Value     json.RawMessage `json:"value,omitempty"`
	Principal string          `json:"principal,omitempty"`
	Parent    string          `json:"parent,omitempty"`
	Child     string          `json:"child,omitempty"`
}
type Receipt struct {
	ID       string   `json:"command_id"`
	Sequence uint64   `json:"sequence"`
	Created  []string `json:"created,omitempty"`
}
type framedEdit struct {
	Edit
	Prefix  *int   `json:"entry_prefix"`
	RawSlot []byte `json:"raw_slot,omitempty"`
}
type frame struct {
	Version   int                 `json:"version"`
	Sequence  uint64              `json:"sequence"`
	Store     string              `json:"store"`
	Issuer    string              `json:"issuer"`
	CommandID string              `json:"command_id"`
	Digest    string              `json:"digest"`
	Expected  map[string]Expected `json:"expected,omitempty"`
	Edits     []framedEdit        `json:"edits"`
}

func Decode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

// ValidPrincipal checks the authenticated issuer without touching the store.
func ValidPrincipal(s string) bool { return token(s) }

func token(s string) bool {
	return len(s) > 0 && len(s) <= 256 && strings.TrimSpace(s) == s && !strings.ContainsRune(s, 0)
}
func semanticID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func parseCommand(raw []byte, receiptKey []byte) (Command, string, error) {
	var c Command
	if len(raw) > MaxBytes {
		return c, "", ErrInvalid
	}
	if err := Decode(raw, &c); err != nil {
		return c, "", err
	}
	if !token(c.ID) || len(c.Edits) < 1 || len(c.Edits) > MaxEdits || len(c.Expected) > 3*MaxEdits {
		return c, "", ErrInvalid
	}
	var shape struct {
		Edits []editFields `json:"edits"`
	}
	shape.Edits = make([]editFields, 0, len(c.Edits))
	if err := json.Unmarshal(raw, &shape); err != nil {
		return c, "", ErrInvalid
	}
	for i, e := range c.Edits {
		if !validEdit(e, shape.Edits[i]) {
			return c, "", ErrInvalid
		}
	}
	canonical, err := json.Marshal(c)
	if err != nil {
		return c, "", err
	}
	h := hmac.New(sha256.New, receiptKey)
	h.Write([]byte("record-command-v1\x00"))
	h.Write(canonical)
	// Preserve byte identity for opaque slot values, even where JSON encoding compacts them.
	for _, e := range c.Edits {
		if e.Op == "slot" {
			h.Write([]byte{0})
			h.Write(e.Value)
		}
	}
	return c, hex.EncodeToString(h.Sum(nil)), nil
}

// Decode already read the values. Keep only exact field names in the second
// pass: struct decoding folds case and can't distinguish absent from null.
type editFields map[string]editField
type editField struct{}

func (*editField) UnmarshalJSON([]byte) error { return nil }

func (fields editFields) only(names ...string) bool {
	for name := range fields {
		if name != "op" && !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

func validEdit(e Edit, fields editFields) bool {
	switch e.Op {
	case "grant_read", "revoke_read":
		return fields.only("principal", "kind") && token(e.Principal) && token(e.Kind)
	case "create":
		_, hasID := fields["id"]
		return fields.only("kind", "id") && token(e.Kind) && (!hasID || semanticID(e.ID))
	case "link", "unlink":
		return fields.only("parent", "child") && token(e.Parent) && token(e.Child)
	case "field", "slot":
		return fields.only("id", "key", "value") && token(e.ID) && token(e.Key) && len(e.Value) != 0
	case "unset_field", "unset_slot":
		return fields.only("id", "key") && token(e.ID) && token(e.Key)
	case "append":
		return fields.only("id", "value") && token(e.ID) && len(e.Value) != 0
	case "delete":
		return fields.only("id") && token(e.ID)
	default:
		return false
	}
}
