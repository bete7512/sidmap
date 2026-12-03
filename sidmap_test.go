package sidmap_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bete7512/sidmap"
	"github.com/bete7512/sidmap/sidmaptest"
)

const (
	aliceSID  = "S-1-5-21-1111-2222-3333-1104"
	adminsSID = "S-1-5-21-1111-2222-3333-512"
	nobodySID = "S-1-5-21-1111-2222-3333-9999"
)

var ctx = context.Background()

func newSSSD(t *testing.T) (*sidmaptest.SSSD, sidmap.Resolver) {
	t.Helper()
	fake := sidmaptest.NewSSSD(t)
	// The same number as a uid and as a gid, to check they stay apart.
	fake.AddUser(10000, aliceSID)
	fake.AddGroup(10000, adminsSID)
	r, err := sidmap.NewSSSD(sidmap.WithSSSDSocket(fake.Socket), sidmap.WithTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return fake, r
}

func TestSSSD(t *testing.T) {
	_, r := newSSSD(t)

	if id, err := r.SIDToID(ctx, aliceSID); err != nil || id != sidmap.UID(10000) {
		t.Errorf("SIDToID(alice) = %v, %v", id, err)
	}
	if id, err := r.SIDToID(ctx, adminsSID); err != nil || id != sidmap.GID(10000) {
		t.Errorf("SIDToID(admins) = %v, %v", id, err)
	}
	if sid, err := r.IDToSID(ctx, sidmap.UID(10000)); err != nil || sid != aliceSID {
		t.Errorf("IDToSID(uid) = %q, %v", sid, err)
	}
	if sid, err := r.IDToSID(ctx, sidmap.GID(10000)); err != nil || sid != adminsSID {
		t.Errorf("IDToSID(gid) = %q, %v", sid, err)
	}
}

func TestSSSDErrors(t *testing.T) {
	fake, r := newSSSD(t)

	if _, err := r.SIDToID(ctx, nobodySID); !errors.Is(err, sidmap.ErrNotFound) {
		t.Errorf("unknown SID: got %v, want ErrNotFound", err)
	}
	if _, err := r.IDToSID(ctx, sidmap.UID(42)); !errors.Is(err, sidmap.ErrNotFound) {
		t.Errorf("unknown uid: got %v, want ErrNotFound", err)
	}
	if _, err := r.SIDToID(ctx, "alice"); !errors.Is(err, sidmap.ErrInvalid) {
		t.Errorf("bad SID: got %v, want ErrInvalid", err)
	}
	if _, err := r.IDToSID(ctx, sidmap.ID{ID: 1}); !errors.Is(err, sidmap.ErrInvalid) {
		t.Errorf("bad kind: got %v, want ErrInvalid", err)
	}

	fake.Stop()
	if _, err := r.SIDToID(ctx, aliceSID); !errors.Is(err, sidmap.ErrUnavailable) {
		t.Errorf("stopped service: got %v, want ErrUnavailable", err)
	}
}

func TestSSSDMissingSocket(t *testing.T) {
	_, err := sidmap.NewSSSD(sidmap.WithSSSDSocket(filepath.Join(t.TempDir(), "nss")))
	if !errors.Is(err, sidmap.ErrUnavailable) {
		t.Errorf("got %v, want ErrUnavailable", err)
	}
}

func TestCache(t *testing.T) {
	fake, sssd := newSSSD(t)
	r := sidmap.WithCache(sssd, time.Minute, time.Minute)

	for range 3 {
		if id, err := r.SIDToID(ctx, aliceSID); err != nil || id != sidmap.UID(10000) {
			t.Fatalf("SIDToID = %v, %v", id, err)
		}
		if _, err := r.SIDToID(ctx, nobodySID); !errors.Is(err, sidmap.ErrNotFound) {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
		if sid, err := r.IDToSID(ctx, sidmap.GID(10000)); err != nil || sid != adminsSID {
			t.Fatalf("IDToSID = %q, %v", sid, err)
		}
	}
	if n := fake.Requests(); n != 3 {
		t.Errorf("service saw %d requests, want 3", n)
	}

	// Outages are not cached: cached answers still work, new ones fail.
	fake.Stop()
	if _, err := r.SIDToID(ctx, aliceSID); err != nil {
		t.Errorf("cached answer after outage: %v", err)
	}
	if _, err := r.SIDToID(ctx, adminsSID); !errors.Is(err, sidmap.ErrUnavailable) {
		t.Errorf("got %v, want ErrUnavailable", err)
	}
}

// fakeWbinfo writes a shell script that behaves like wbinfo for a few inputs.
func fakeWbinfo(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wbinfo")
	script := `#!/bin/sh
case "$1" in
--ping) echo "Ping to winbindd succeeded" ;;
--sids-to-unix-ids=` + aliceSID + `) echo "` + aliceSID + ` -> uid 10000" ;;
--sids-to-unix-ids=` + adminsSID + `) echo "` + adminsSID + ` -> uid/gid 10001" ;;
--sids-to-unix-ids=*) echo "${1#*=} -> unmapped" ;;
--uid-to-sid=10000) echo "` + aliceSID + `" ;;
--gid-to-sid=10001) echo "` + adminsSID + `" ;;
--uid-to-sid=7) echo "failed to call wbcUidToSid: WBC_ERR_WINBIND_NOT_AVAILABLE"; exit 1 ;;
*) echo "failed to call wbcUidToSid: WBC_ERR_DOMAIN_NOT_FOUND"; exit 1 ;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWinbind(t *testing.T) {
	r, err := sidmap.NewWinbind(sidmap.WithWbinfo(fakeWbinfo(t)))
	if err != nil {
		t.Fatal(err)
	}
	if id, err := r.SIDToID(ctx, aliceSID); err != nil || id != sidmap.UID(10000) {
		t.Errorf("SIDToID(alice) = %v, %v", id, err)
	}
	if id, err := r.SIDToID(ctx, adminsSID); err != nil || id != (sidmap.ID{Kind: sidmap.Both, ID: 10001}) {
		t.Errorf("SIDToID(admins) = %v, %v", id, err)
	}
	if sid, err := r.IDToSID(ctx, sidmap.UID(10000)); err != nil || sid != aliceSID {
		t.Errorf("IDToSID(uid) = %q, %v", sid, err)
	}
	if sid, err := r.IDToSID(ctx, sidmap.GID(10001)); err != nil || sid != adminsSID {
		t.Errorf("IDToSID(gid) = %q, %v", sid, err)
	}
	if _, err := r.SIDToID(ctx, nobodySID); !errors.Is(err, sidmap.ErrNotFound) {
		t.Errorf("unknown SID: got %v, want ErrNotFound", err)
	}
	if _, err := r.IDToSID(ctx, sidmap.UID(42)); !errors.Is(err, sidmap.ErrNotFound) {
		t.Errorf("unknown uid: got %v, want ErrNotFound", err)
	}
	if _, err := r.IDToSID(ctx, sidmap.UID(7)); !errors.Is(err, sidmap.ErrUnavailable) {
		t.Errorf("winbindd down: got %v, want ErrUnavailable", err)
	}
}

func TestDetect(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")

	if _, err := sidmap.Detect(sidmap.WithSSSDSocket(missing), sidmap.WithWbinfo(missing)); !errors.Is(err, sidmap.ErrUnavailable) {
		t.Errorf("nothing running: got %v, want ErrUnavailable", err)
	}

	r, err := sidmap.Detect(sidmap.WithSSSDSocket(missing), sidmap.WithWbinfo(fakeWbinfo(t)))
	if err != nil {
		t.Fatal(err)
	}
	if id, err := r.SIDToID(ctx, aliceSID); err != nil || id != sidmap.UID(10000) {
		t.Errorf("SIDToID via winbind = %v, %v", id, err)
	}

	fake := sidmaptest.NewSSSD(t)
	fake.AddUser(500, aliceSID)
	r, err = sidmap.Detect(sidmap.WithSSSDSocket(fake.Socket), sidmap.WithWbinfo(missing))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if id, err := r.SIDToID(ctx, aliceSID); err != nil || id != sidmap.UID(500) {
		t.Errorf("SIDToID via sssd = %v, %v", id, err)
	}
}
