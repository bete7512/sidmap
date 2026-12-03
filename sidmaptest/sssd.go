// Package sidmaptest provides a fake SSSD so that code using sidmap can be
// tested without a real directory.
package sidmaptest

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

// SSSD is a fake SSSD NSS responder listening on a Unix socket.
type SSSD struct {
	// Socket is the path to pass to sidmap.WithSSSDSocket.
	Socket string

	ln net.Listener

	mu       sync.Mutex
	users    map[uint32]string
	groups   map[uint32]string
	conns    map[net.Conn]struct{}
	requests int
}

// NewSSSD starts a fake SSSD with no mappings. It stops when the test ends.
func NewSSSD(t testing.TB) *SSSD {
	t.Helper()
	// Not t.TempDir: its paths can exceed the Unix socket path limit.
	dir, err := os.MkdirTemp("", "sidmap")
	if err != nil {
		t.Fatal(err)
	}
	s := &SSSD{
		Socket: filepath.Join(dir, "nss"),
		users:  map[uint32]string{},
		groups: map[uint32]string{},
		conns:  map[net.Conn]struct{}{},
	}
	if s.ln, err = net.Listen("unix", s.Socket); err != nil {
		os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Stop()
		os.RemoveAll(dir)
	})
	go s.serve()
	return s
}

// AddUser maps a uid to a SID.
func (s *SSSD) AddUser(uid uint32, sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[uid] = sid
}

// AddGroup maps a gid to a SID.
func (s *SSSD) AddGroup(gid uint32, sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups[gid] = sid
}

// Requests returns how many lookups the fake has answered.
func (s *SSSD) Requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// Stop shuts the fake down, as if SSSD had stopped.
func (s *SSSD) Stop() {
	s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		c.Close()
	}
}

func (s *SSSD) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.handle(conn)
	}
}

const (
	cmdGetVersion  = 0x0001
	cmdGetIDBySID  = 0x0114
	cmdGetSIDByUID = 0x0118
	cmdGetSIDByGID = 0x0119
)

var order = binary.NativeEndian

func (s *SSSD) handle(conn net.Conn) {
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	for {
		var hdr [16]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		n, cmd := order.Uint32(hdr[0:]), order.Uint32(hdr[4:])
		if n < 16 || n > 1<<16 {
			return
		}
		body := make([]byte, n-16)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		status, reply := s.answer(cmd, body)
		out := make([]byte, 16, 16+len(reply))
		order.PutUint32(out[0:], uint32(16+len(reply)))
		order.PutUint32(out[4:], cmd)
		order.PutUint32(out[8:], status)
		if _, err := conn.Write(append(out, reply...)); err != nil {
			return
		}
	}
}

func (s *SSSD) answer(cmd uint32, body []byte) (status uint32, reply []byte) {
	if cmd == cmdGetVersion {
		return 0, order.AppendUint32(nil, 1)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++

	// result builds: count, reserved, id type, data.
	result := func(idType uint32, data []byte) (uint32, []byte) {
		r := order.AppendUint32(nil, 1)
		r = order.AppendUint32(r, 0)
		r = order.AppendUint32(r, idType)
		return 0, append(r, data...)
	}
	switch cmd {
	case cmdGetIDBySID:
		sid := string(bytes.TrimRight(body, "\x00"))
		for uid, v := range s.users {
			if v == sid {
				return result(1, order.AppendUint32(nil, uid))
			}
		}
		for gid, v := range s.groups {
			if v == sid {
				return result(2, order.AppendUint32(nil, gid))
			}
		}
	case cmdGetSIDByUID, cmdGetSIDByGID:
		if len(body) != 4 {
			return uint32(syscall.EINVAL), nil
		}
		m, idType := s.users, uint32(1)
		if cmd == cmdGetSIDByGID {
			m, idType = s.groups, 2
		}
		if sid, ok := m[order.Uint32(body)]; ok {
			return result(idType, append([]byte(sid), 0))
		}
	default:
		return uint32(syscall.ENOSYS), nil
	}
	return uint32(syscall.ENOENT), nil
}
