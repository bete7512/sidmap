// Package sidmap resolves Windows SIDs to Unix uids and gids, and back, on
// Linux hosts joined to a directory such as Active Directory.
//
// It asks the identity service already running on the host (SSSD or winbind),
// so the answers match what the host itself uses. It is pure Go and works
// with CGO_ENABLED=0.
package sidmap

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Kind says whether an ID is a user or a group.
type Kind uint8

const (
	// User is a uid.
	User Kind = iota + 1
	// Group is a gid.
	Group
	// Both is returned by SIDToID when the same number is valid as a uid and
	// as a gid, which some id-mapping setups do. It is not valid for IDToSID.
	Both
)

func (k Kind) String() string {
	switch k {
	case User:
		return "uid"
	case Group:
		return "gid"
	case Both:
		return "uid/gid"
	}
	return "unknown"
}

// ID is a Unix uid or gid.
type ID struct {
	Kind Kind
	ID   uint32
}

func (i ID) String() string { return i.Kind.String() + ":" + strconv.FormatUint(uint64(i.ID), 10) }

// UID returns the ID for a user.
func UID(uid uint32) ID { return ID{Kind: User, ID: uid} }

// GID returns the ID for a group.
func GID(gid uint32) ID { return ID{Kind: Group, ID: gid} }

// Resolver maps between SIDs and Unix ids. It is safe for concurrent use.
type Resolver interface {
	// SIDToID returns the uid or gid that the host maps the SID to.
	SIDToID(ctx context.Context, sid string) (ID, error)
	// IDToSID returns the SID of a user (Kind User) or a group (Kind Group).
	IDToSID(ctx context.Context, id ID) (string, error)
	// Close releases the connection to the identity service.
	Close() error
}

var (
	// ErrNotFound means the identity service answered and has no mapping.
	ErrNotFound = errors.New("sidmap: no mapping")
	// ErrUnavailable means the identity service could not be reached, so
	// nothing is known about the mapping.
	ErrUnavailable = errors.New("sidmap: identity service not reachable")
	// ErrInvalid means the SID or ID passed in is malformed.
	ErrInvalid = errors.New("sidmap: invalid argument")
)

// Option configures a resolver.
type Option func(*config)

type config struct {
	sssdSocket string
	wbinfo     string
	timeout    time.Duration
}

func newConfig(opts []Option) config {
	c := config{
		sssdSocket: "/var/lib/sss/pipes/nss",
		wbinfo:     "wbinfo",
		timeout:    5 * time.Second,
	}
	for _, o := range opts {
		o(&c)
	}
	return c
}

// WithSSSDSocket sets the path of the SSSD NSS socket.
// The default is /var/lib/sss/pipes/nss.
func WithSSSDSocket(path string) Option { return func(c *config) { c.sssdSocket = path } }

// WithWbinfo sets the wbinfo program used by the winbind backend.
// The default is "wbinfo", found on PATH.
func WithWbinfo(path string) Option { return func(c *config) { c.wbinfo = path } }

// WithTimeout sets the time limit for one lookup. The default is 5 seconds.
// A shorter deadline on the context still applies.
func WithTimeout(d time.Duration) Option { return func(c *config) { c.timeout = d } }

// Detect returns a resolver for whichever identity service is running on the
// host. It tries SSSD first, then winbind.
func Detect(opts ...Option) (Resolver, error) {
	r, sssdErr := NewSSSD(opts...)
	if sssdErr == nil {
		return r, nil
	}
	r, winbindErr := NewWinbind(opts...)
	if winbindErr == nil {
		return r, nil
	}
	return nil, fmt.Errorf("%w (%v; %v)", ErrUnavailable, sssdErr, winbindErr)
}

// checkSID reports whether s looks like a SID, such as S-1-5-21-1-2-3-1104.
func checkSID(s string) error {
	parts := strings.Split(s, "-")
	ok := len(parts) >= 3 && len(parts) <= 18 && (parts[0] == "S" || parts[0] == "s") && parts[1] == "1"
	for _, p := range parts[min(2, len(parts)):] {
		if _, err := strconv.ParseUint(p, 10, 48); err != nil {
			ok = false
		}
	}
	if !ok {
		return fmt.Errorf("%w: %q is not a SID", ErrInvalid, s)
	}
	return nil
}

func checkID(id ID) error {
	if id.Kind != User && id.Kind != Group {
		return fmt.Errorf("%w: ID kind must be User or Group", ErrInvalid)
	}
	return nil
}
