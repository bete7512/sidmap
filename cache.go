package sidmap

import (
	"context"
	"errors"
	"sync"
	"time"
)

// cacheMaxEntries bounds each direction of the cache. When it is reached,
// expired entries are dropped, and if that is not enough the map is reset.
const cacheMaxEntries = 50000

// WithCache wraps r so that answers are remembered for ttl, and "no mapping"
// answers for negativeTTL. A zero duration turns that kind of caching off.
// Failures to reach the identity service are never cached.
func WithCache(r Resolver, ttl, negativeTTL time.Duration) Resolver {
	return &cached{
		r:     r,
		toID:  ttlMap[string, ID]{ttl: ttl, negTTL: negativeTTL},
		toSID: ttlMap[ID, string]{ttl: ttl, negTTL: negativeTTL},
	}
}

type cached struct {
	r     Resolver
	toID  ttlMap[string, ID]
	toSID ttlMap[ID, string]
}

func (c *cached) SIDToID(ctx context.Context, sid string) (ID, error) {
	if id, err, ok := c.toID.get(sid); ok {
		return id, err
	}
	id, err := c.r.SIDToID(ctx, sid)
	c.toID.put(sid, id, err)
	return id, err
}

func (c *cached) IDToSID(ctx context.Context, id ID) (string, error) {
	if sid, err, ok := c.toSID.get(id); ok {
		return sid, err
	}
	sid, err := c.r.IDToSID(ctx, id)
	c.toSID.put(id, sid, err)
	return sid, err
}

func (c *cached) Close() error { return c.r.Close() }

type ttlMap[K comparable, V any] struct {
	ttl, negTTL time.Duration

	mu sync.Mutex
	m  map[K]ttlEntry[V]
}

type ttlEntry[V any] struct {
	v       V
	err     error
	expires time.Time
}

func (t *ttlMap[K, V]) get(k K) (V, error, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[k]
	if !ok || time.Now().After(e.expires) {
		var zero V
		return zero, nil, false
	}
	return e.v, e.err, true
}

func (t *ttlMap[K, V]) put(k K, v V, err error) {
	ttl := t.ttl
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			return
		}
		ttl, err = t.negTTL, ErrNotFound
	}
	if ttl <= 0 {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.m) >= cacheMaxEntries {
		for key, e := range t.m {
			if now.After(e.expires) {
				delete(t.m, key)
			}
		}
		if len(t.m) >= cacheMaxEntries {
			clear(t.m)
		}
	}
	if t.m == nil {
		t.m = make(map[K]ttlEntry[V])
	}
	t.m[k] = ttlEntry[V]{v: v, err: err, expires: now.Add(ttl)}
}
