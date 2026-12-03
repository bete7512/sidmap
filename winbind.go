package sidmap

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// The winbind backend runs Samba's wbinfo program instead of speaking the
// winbindd socket protocol. That protocol is a C struct whose layout changes
// between Samba versions; wbinfo is the stable way in without cgo.
type winbind struct {
	wbinfo  string
	timeout time.Duration
}

// NewWinbind returns a resolver that asks winbind through the wbinfo program.
// It fails with ErrUnavailable if wbinfo is missing or winbindd does not
// answer.
func NewWinbind(opts ...Option) (Resolver, error) {
	c := newConfig(opts)
	path, err := exec.LookPath(c.wbinfo)
	if err != nil {
		return nil, fmt.Errorf("%w: winbind: %v", ErrUnavailable, err)
	}
	w := &winbind{wbinfo: path, timeout: c.timeout}
	if _, err := w.run(context.Background(), "--ping"); err != nil {
		return nil, fmt.Errorf("%w: winbind: ping failed: %v", ErrUnavailable, err)
	}
	return w, nil
}

func (w *winbind) SIDToID(ctx context.Context, sid string) (ID, error) {
	if err := checkSID(sid); err != nil {
		return ID{}, err
	}
	out, err := w.run(ctx, "--sids-to-unix-ids="+sid)
	if err != nil {
		return ID{}, err
	}
	// Output is one of: "<sid> -> uid 1000", "<sid> -> gid 1000",
	// "<sid> -> uid/gid 1000", "<sid> -> unmapped".
	_, result, ok := strings.Cut(out, " -> ")
	if !ok {
		return ID{}, fmt.Errorf("sidmap: winbind: unexpected output %q", out)
	}
	kind, num, _ := strings.Cut(strings.TrimSpace(result), " ")
	var id ID
	switch kind {
	case "uid":
		id.Kind = User
	case "gid":
		id.Kind = Group
	case "uid/gid":
		id.Kind = Both
	case "unmapped":
		return ID{}, ErrNotFound
	default:
		return ID{}, fmt.Errorf("sidmap: winbind: unexpected output %q", out)
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return ID{}, fmt.Errorf("sidmap: winbind: unexpected output %q", out)
	}
	id.ID = uint32(n)
	return id, nil
}

func (w *winbind) IDToSID(ctx context.Context, id ID) (string, error) {
	if err := checkID(id); err != nil {
		return "", err
	}
	flag := "--uid-to-sid="
	if id.Kind == Group {
		flag = "--gid-to-sid="
	}
	out, err := w.run(ctx, flag+strconv.FormatUint(uint64(id.ID), 10))
	if err != nil {
		return "", err
	}
	sid := strings.TrimSpace(out)
	if checkSID(sid) != nil {
		return "", fmt.Errorf("sidmap: winbind: unexpected output %q", out)
	}
	return sid, nil
}

func (w *winbind) Close() error { return nil }

func (w *winbind) run(ctx context.Context, arg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.wbinfo, arg)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), nil
	}
	msg := strings.TrimSpace(string(out))
	switch {
	case ctx.Err() != nil:
		return "", fmt.Errorf("%w: winbind: %v", ErrUnavailable, ctx.Err())
	case strings.Contains(msg, "WBC_ERR_DOMAIN_NOT_FOUND"), strings.Contains(msg, "NONE_MAPPED"):
		return "", ErrNotFound
	case strings.Contains(msg, "WBC_ERR_WINBIND_NOT_AVAILABLE"), msg == "":
		return "", fmt.Errorf("%w: winbind: %v %s", ErrUnavailable, err, msg)
	}
	return "", fmt.Errorf("sidmap: winbind: %v: %s", err, msg)
}
