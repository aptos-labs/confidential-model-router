package receipts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"mime"
	"strings"
)

// MaxTail is the number of segment hashes that a receipt of a cut stream
// carries.
const MaxTail = 64

// sseChainLabel is hashed to start every chain.
const sseChainLabel = "aptos-receipt/v1 sse"

// A segment is the bytes up to and including two newline bytes in a row. The
// search for the next pair starts after the end of a segment, so "\n\n\n\n"
// is two segments. Bytes after the last pair form a final, open segment.

// sseChain hashes a byte stream segment by segment:
// c_0 = SHA-256(label), c_i = SHA-256(c_(i-1) || SHA-256(segment_i)).
type sseChain struct {
	chain    [sha256.Size]byte
	segment  hash.Hash
	open     bool // the current segment holds bytes
	lastNL   bool // the last byte of the current segment is '\n'
	segments int64
	tail     [MaxTail][sha256.Size]byte
	tailLen  int
	tailNext int
}

func newSSEChain() *sseChain {
	return &sseChain{chain: sha256.Sum256([]byte(sseChainLabel)), segment: sha256.New()}
}

// Write adds bytes to the chain.
func (c *sseChain) Write(p []byte) {
	for len(p) > 0 {
		end := -1 // index of the newline that ends the current segment
		if c.lastNL && p[0] == '\n' {
			end = 0
		} else if i := bytes.Index(p, []byte("\n\n")); i >= 0 {
			end = i + 1
		}
		if end < 0 {
			c.segment.Write(p)
			c.open = true
			c.lastNL = p[len(p)-1] == '\n'
			return
		}
		c.segment.Write(p[:end+1])
		c.closeSegment()
		p = p[end+1:]
	}
}

func (c *sseChain) closeSegment() {
	var digest [sha256.Size]byte
	c.segment.Sum(digest[:0])
	c.segment.Reset()
	c.chain = extendChain(c.chain, digest)
	c.segments++
	c.tail[c.tailNext] = digest
	c.tailNext = (c.tailNext + 1) % MaxTail
	if c.tailLen < MaxTail {
		c.tailLen++
	}
	c.open = false
	c.lastNL = false
}

// finish closes an open segment and returns the digest. withTail adds the
// hashes of the last segments.
func (c *sseChain) finish(withTail bool) *SSEDigest {
	if c.open {
		c.closeSegment()
	}
	digest := &SSEDigest{Segments: c.segments, Chain: hex.EncodeToString(c.chain[:]), Tail: []string{}}
	if withTail {
		start := (c.tailNext - c.tailLen + MaxTail) % MaxTail
		for i := 0; i < c.tailLen; i++ {
			hash := c.tail[(start+i)%MaxTail]
			digest.Tail = append(digest.Tail, hex.EncodeToString(hash[:]))
		}
	}
	return digest
}

func extendChain(chain, segmentHash [sha256.Size]byte) [sha256.Size]byte {
	var input [2 * sha256.Size]byte
	copy(input[:sha256.Size], chain[:])
	copy(input[sha256.Size:], segmentHash[:])
	return sha256.Sum256(input[:])
}

// isEventStream reports whether a Content-Type value names an SSE stream.
func isEventStream(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.TrimSpace(strings.Split(contentType, ";")[0])
	}
	return strings.EqualFold(mediaType, "text/event-stream")
}

// SplitSSESegments splits data with the segment rule of receipts. It returns
// the complete segments and the bytes after the last one.
func SplitSSESegments(data []byte) (segments [][]byte, rest []byte) {
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' && i > start && data[i-1] == '\n' {
			segments = append(segments, data[start:i+1])
			start = i + 1
		}
	}
	return segments, data[start:]
}

// SSEChain returns the chain value over segments.
func SSEChain(segments [][]byte) [sha256.Size]byte {
	chain := sha256.Sum256([]byte(sseChainLabel))
	for _, segment := range segments {
		chain = extendChain(chain, sha256.Sum256(segment))
	}
	return chain
}

// CheckSSEPrefix checks that the complete segments of received are the start
// of the reply that digest describes. It returns the number of segments that
// it checked. The check needs every segment that the client did not receive
// to be in the tail.
func CheckSSEPrefix(received []byte, digest *SSEDigest) (int64, error) {
	if digest == nil {
		return 0, errors.New("receipt has no SSE digest")
	}
	segments, _ := SplitSSESegments(received)
	have := int64(len(segments))
	if have > digest.Segments {
		return 0, fmt.Errorf("received %d segments, but the receipt covers %d", have, digest.Segments)
	}
	missing := digest.Segments - have
	if missing > int64(len(digest.Tail)) {
		return 0, fmt.Errorf("%d segments are missing, but the receipt tail holds %d", missing, len(digest.Tail))
	}
	tail := make([][sha256.Size]byte, len(digest.Tail))
	for i, value := range digest.Tail {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return 0, errors.New("receipt tail holds a malformed hash")
		}
		copy(tail[i][:], decoded)
	}
	// Tail entries for segments that the client has must match them.
	firstTail := digest.Segments - int64(len(tail))
	for i := range tail {
		index := firstTail + int64(i)
		if index < have && sha256.Sum256(segments[index]) != tail[i] {
			return 0, fmt.Errorf("received segment %d does not match the receipt tail", index+1)
		}
	}
	chain := SSEChain(segments)
	for _, segmentHash := range tail[int64(len(tail))-missing:] {
		chain = extendChain(chain, segmentHash)
	}
	if hex.EncodeToString(chain[:]) != digest.Chain {
		return 0, errors.New("received segments are not a prefix of the signed reply")
	}
	return have, nil
}
