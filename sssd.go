package sidmap

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

// The SSSD NSS responder protocol, from SSSD's src/sss_client/sss_cli.h.
// Every message is a 16-byte header (length, command, status, reserved) and
// a body, with integers in host byte order.
const (
	sssGetVersion  = 0x0001
	sssGetIDBySID  = 0x0114
	sssGetSIDByUID = 0x0118
	sssGetSIDByGID = 0x0119

	sssProtocolVersion = 1
	sssHeaderLen       = 16
	sssMaxReply        = 1 << 20

	sssTypeUID  = 1
	sssTypeGID  = 2
	sssTypeBoth = 3
)

var order = binary.NativeEndian

type sssd struct {
	path    string
	timeout time.Duration

	mu     sync.Mutex
	conn   net.Conn
	closed bool
}

// NewSSSD returns a resolver that talks to SSSD over its NSS socket.
// It fails with ErrUnavailable if SSSD is not reachable.
func NewSSSD(opts ...Option) (Resolver, error) {
	c := newConfig(opts)
	s := &sssd{path: c.sssdSocket, timeout: c.timeout}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	conn, err := s.dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: sssd: %v", ErrUnavailable, err)
	}
	s.conn = conn
	return s, nil
}

func (s *sssd) SIDToID(ctx context.Context, sid string) (ID, error) {
	if err := checkSID(sid); err != nil {
		return ID{}, err
	}
	idType, data, err := s.lookup(ctx, sssGetIDBySID, append([]byte(sid), 0))
	if err != nil {
		return ID{}, err
	}
	if len(data) < 4 {
		return ID{}, fmt.Errorf("sidmap: sssd: short reply")
	}
	id := ID{ID: order.Uint32(data)}
	switch idType {
	case sssTypeUID:
		id.Kind = User
	case sssTypeGID:
		id.Kind = Group
	case sssTypeBoth:
		id.Kind = Both
	default:
		return ID{}, fmt.Errorf("sidmap: sssd: unknown id type %d", idType)
	}
	return id, nil
}

func (s *sssd) IDToSID(ctx context.Context, id ID) (string, error) {
	if err := checkID(id); err != nil {
		return "", err
	}
	// Use the uid-specific and gid-specific commands: the generic "by id"
	// command can return the wrong object when a uid and a gid share a number.
	cmd := uint32(sssGetSIDByUID)
	if id.Kind == Group {
		cmd = sssGetSIDByGID
	}
	_, data, err := s.lookup(ctx, cmd, order.AppendUint32(nil, id.ID))
	if err != nil {
		return "", err
	}
	if i := bytes.IndexByte(data, 0); i >= 0 {
		data = data[:i]
	}
	if len(data) == 0 {
		return "", ErrNotFound
	}
	return string(data), nil
}

func (s *sssd) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

// lookup sends one idmap request and returns the id type and the result data.
func (s *sssd) lookup(ctx context.Context, cmd uint32, body []byte) (uint32, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	status, reply, err := s.request(ctx, cmd, body)
	if err != nil {
		return 0, nil, err
	}
	switch {
	case status == uint32(syscall.ENOENT):
		return 0, nil, ErrNotFound
	case status != 0:
		return 0, nil, fmt.Errorf("sidmap: sssd: %w", syscall.Errno(status))
	}
	// Reply body: result count, reserved, id type, then the data.
	if len(reply) < 12 {
		return 0, nil, fmt.Errorf("sidmap: sssd: short reply")
	}
	if order.Uint32(reply) == 0 {
		return 0, nil, ErrNotFound
	}
	return order.Uint32(reply[8:]), reply[12:], nil
}

// request does one round trip on the shared connection. SSSD closes idle
// connections, so a failed exchange is retried once on a fresh connection.
func (s *sssd) request(ctx context.Context, cmd uint32, body []byte) (uint32, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, nil, fmt.Errorf("%w: resolver is closed", ErrUnavailable)
	}
	var err error
	for range 2 {
		if s.conn == nil {
			if s.conn, err = s.dial(ctx); err != nil {
				break
			}
		}
		var status uint32
		var reply []byte
		if status, reply, err = roundTrip(ctx, s.conn, cmd, body); err == nil {
			return status, reply, nil
		}
		s.conn.Close()
		s.conn = nil
		if ctx.Err() != nil {
			break
		}
	}
	return 0, nil, fmt.Errorf("%w: sssd: %v", ErrUnavailable, err)
}

// dial connects and negotiates the protocol version.
func (s *sssd) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", s.path)
	if err != nil {
		return nil, err
	}
	status, reply, err := roundTrip(ctx, conn, sssGetVersion, order.AppendUint32(nil, sssProtocolVersion))
	if err == nil && (status != 0 || len(reply) < 4 || order.Uint32(reply) != sssProtocolVersion) {
		err = fmt.Errorf("protocol version %d not accepted", sssProtocolVersion)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func roundTrip(ctx context.Context, conn net.Conn, cmd uint32, body []byte) (status uint32, reply []byte, err error) {
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	// Unblock the I/O if the context is cancelled before the deadline.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	msg := make([]byte, sssHeaderLen, sssHeaderLen+len(body))
	order.PutUint32(msg[0:], uint32(sssHeaderLen+len(body)))
	order.PutUint32(msg[4:], cmd)
	msg = append(msg, body...)
	if _, err := conn.Write(msg); err != nil {
		return 0, nil, err
	}

	var hdr [sssHeaderLen]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := order.Uint32(hdr[0:])
	if n < sssHeaderLen || n > sssMaxReply {
		return 0, nil, fmt.Errorf("bad reply length %d", n)
	}
	if got := order.Uint32(hdr[4:]); got != cmd {
		return 0, nil, fmt.Errorf("reply for command %#x, want %#x", got, cmd)
	}
	reply = make([]byte, n-sssHeaderLen)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return 0, nil, err
	}
	return order.Uint32(hdr[8:]), reply, nil
}
