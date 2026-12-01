package receipts

import (
	"container/list"
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"
)

// storeEntryOverhead approximates the memory of one entry beyond its bytes.
const storeEntryOverhead = 160

// Store keeps signed receipts in memory for a later fetch. It holds the
// envelope (hashes and metadata only) and an HMAC of the bearer token, never
// the token. The oldest entry leaves first when the store is over its size
// limit or an entry is older than the age limit.
type Store struct {
	maxBytes int64
	ttl      time.Duration
	now      func() time.Time

	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // oldest first
	bytes   int64
}

type storeEntry struct {
	id       string
	tokenTag [sha256.Size]byte
	envelope []byte
	stored   time.Time
	size     int64
}

// NewStore returns a store with a size limit in bytes and an age limit.
func NewStore(maxBytes int64, ttl time.Duration, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{maxBytes: maxBytes, ttl: ttl, now: now, entries: make(map[string]*list.Element), order: list.New()}
}

// Put stores an envelope under id. An entry larger than the whole store is
// not stored.
func (s *Store) Put(id string, tokenTag [sha256.Size]byte, envelope []byte) {
	size := int64(len(id)+len(envelope)) + storeEntryOverhead
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.expireLocked(now)
	if size > s.maxBytes {
		return
	}
	if old, ok := s.entries[id]; ok {
		s.removeLocked(old)
	}
	for s.bytes+size > s.maxBytes && s.order.Len() > 0 {
		s.removeLocked(s.order.Front())
	}
	element := s.order.PushBack(&storeEntry{id: id, tokenTag: tokenTag, envelope: envelope, stored: now, size: size})
	s.entries[id] = element
	s.bytes += size
}

// Get returns the envelope of id when tokenTag matches the stored tag. An
// unknown id, an expired entry and another token give the same answer.
func (s *Store) Get(id string, tokenTag [sha256.Size]byte) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.now())
	element, ok := s.entries[id]
	if !ok {
		return nil, false
	}
	entry := element.Value.(*storeEntry)
	if subtle.ConstantTimeCompare(entry.tokenTag[:], tokenTag[:]) != 1 {
		return nil, false
	}
	return entry.envelope, true
}

// Len returns the number of stored receipts.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.order.Len()
}

// Bytes returns the accounted size of the stored receipts.
func (s *Store) Bytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytes
}

func (s *Store) expireLocked(now time.Time) {
	for front := s.order.Front(); front != nil; front = s.order.Front() {
		if now.Sub(front.Value.(*storeEntry).stored) < s.ttl {
			return
		}
		s.removeLocked(front)
	}
}

func (s *Store) removeLocked(element *list.Element) {
	entry := element.Value.(*storeEntry)
	s.order.Remove(element)
	delete(s.entries, entry.id)
	s.bytes -= entry.size
}
