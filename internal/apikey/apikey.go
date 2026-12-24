// Package apikey defines the keys that clients of the API use, and what a key can
// allow.
package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Permission is one thing a key can allow. None includes another.
type Permission string

const (
	Masked Permission = "masked" // evidence with tokens in place of addresses and names
	Read   Permission = "read"   // raw evidence, jobs, and findings
	Write  Permission = "write"  // submitting captures, findings, and delivery decisions
	Admin  Permission = "admin"  // threat lists, settings, and live capture
	Unmask Permission = "unmask" // the real value behind a token
)

var All = []Permission{Masked, Read, Write, Admin, Unmask}

const format = `wm_([0-9a-f]{8})_[0-9a-f]{64}`

var (
	wholeKey  = regexp.MustCompile(`^` + format + `$`)
	insideKey = regexp.MustCompile(format)
)

// New returns a random key and its ID. The ID is part of the key and is not secret.
func New() (id, key string) {
	random := make([]byte, 4+32)
	rand.Read(random) // never fails
	id = hex.EncodeToString(random[:4])
	return id, "wm_" + id + "_" + hex.EncodeToString(random[4:])
}

// ID returns the ID inside a key, or false if the text is not a key.
func ID(key string) (string, bool) {
	match := wholeKey.FindStringSubmatch(key)
	if match == nil {
		return "", false
	}
	return match[1], true
}

// InText reports whether the text contains a key.
func InText(text string) bool { return insideKey.MatchString(text) }

// Hash is what the database keeps. A fast hash is enough, because a key is 32 random
// bytes and cannot be guessed the way a password can.
func Hash(key string) []byte {
	sum := sha256.Sum256([]byte(key))
	return sum[:]
}

// ParsePermissions reads a comma-separated list, such as "read,write".
func ParsePermissions(list string) ([]Permission, error) {
	var out []Permission
	for _, name := range strings.Split(list, ",") {
		p := Permission(strings.TrimSpace(name))
		if !slices.Contains(All, p) {
			return nil, fmt.Errorf("unknown permission %q. Choose from %s", p, Join(All))
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func Join(permissions []Permission) string {
	names := make([]string, len(permissions))
	for i, p := range permissions {
		names[i] = string(p)
	}
	return strings.Join(names, ",")
}
