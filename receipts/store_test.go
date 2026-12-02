package receipts

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

func TestStoreEvictsOldestOverSize(t *testing.T) {
	now := time.Unix(1000, 0)
	envelope := make([]byte, 1000)
	entrySize := int64(32+len(envelope)) + storeEntryOverhead
	store := NewStore(3*entrySize, time.Hour, func() time.Time { return now })
	tag := sha256.Sum256([]byte("token"))
	for i := 0; i < 5; i++ {
		store.Put(fmt.Sprintf("%032x", i), tag, envelope)
	}
	if store.Len() != 3 || store.Bytes() != 3*entrySize {
		t.Fatalf("store holds %d receipts, %d bytes", store.Len(), store.Bytes())
	}
	for i := 0; i < 5; i++ {
		_, ok := store.Get(fmt.Sprintf("%032x", i), tag)
		if want := i >= 2; ok != want {
			t.Fatalf("receipt %d stored = %v, want %v", i, ok, want)
		}
	}
	// An entry larger than the store is refused and evicts nothing.
	store.Put(fmt.Sprintf("%032x", 9), tag, make([]byte, 4*entrySize))
	if store.Len() != 3 {
		t.Fatalf("an oversized entry changed the store: %d", store.Len())
	}
}

func TestStoreExpiresByAge(t *testing.T) {
	now := time.Unix(1000, 0)
	store := NewStore(1<<20, time.Minute, func() time.Time { return now })
	tag := sha256.Sum256([]byte("token"))
	store.Put("a", tag, []byte("first"))
	now = now.Add(30 * time.Second)
	store.Put("b", tag, []byte("second"))
	now = now.Add(31 * time.Second)
	if _, ok := store.Get("a", tag); ok {
		t.Fatal("an expired receipt was returned")
	}
	if got, ok := store.Get("b", tag); !ok || string(got) != "second" {
		t.Fatalf("live receipt = %q, %v", got, ok)
	}
	if store.Len() != 1 {
		t.Fatalf("store holds %d receipts", store.Len())
	}
}

func TestStoreChecksToken(t *testing.T) {
	store := NewStore(1<<20, time.Hour, nil)
	store.Put("a", sha256.Sum256([]byte("owner")), []byte("receipt"))
	if _, ok := store.Get("a", sha256.Sum256([]byte("someone else"))); ok {
		t.Fatal("another token got the receipt")
	}
	if got, ok := store.Get("a", sha256.Sum256([]byte("owner"))); !ok || string(got) != "receipt" {
		t.Fatalf("owner got %q, %v", got, ok)
	}
}

func TestTokenTagIsKeyedPerProcess(t *testing.T) {
	first, second := newTestIssuer(t), newTestIssuer(t)
	if first.tokenTag("sk-1") == second.tokenTag("sk-1") {
		t.Fatal("two processes derive the same token tag")
	}
	if first.tokenTag("sk-1") == sha256.Sum256([]byte("sk-1")) {
		t.Fatal("the token tag is a plain hash of the token")
	}
}
