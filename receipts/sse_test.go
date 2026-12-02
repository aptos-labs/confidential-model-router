package receipts

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"testing"
)

func TestSegmentRule(t *testing.T) {
	cases := []struct {
		data     string
		segments []string
		rest     string
	}{
		{"", nil, ""},
		{"data: a\n\n", []string{"data: a\n\n"}, ""},
		{"\n\n\n\n", []string{"\n\n", "\n\n"}, ""},
		{"\n\n\n", []string{"\n\n"}, "\n"},
		{"a\n\n\nb\n\n", []string{"a\n\n", "\nb\n\n"}, ""},
		{": ping\n\ndata: x\n", []string{": ping\n\n"}, "data: x\n"},
		{"data: x\r\n\r\n", nil, "data: x\r\n\r\n"},
	}
	for _, c := range cases {
		segments, rest := SplitSSESegments([]byte(c.data))
		if len(segments) != len(c.segments) || string(rest) != c.rest {
			t.Fatalf("%q: segments %q rest %q", c.data, segments, rest)
		}
		for i := range segments {
			if string(segments[i]) != c.segments[i] {
				t.Fatalf("%q: segment %d = %q", c.data, i, segments[i])
			}
		}
	}
}

// The streaming chain must match the reference splitter for every way the
// bytes arrive.
func TestStreamingChainMatchesSplitter(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	alphabet := []byte("ab:\n\n\n ")
	for round := 0; round < 400; round++ {
		data := make([]byte, random.IntN(300))
		for i := range data {
			data[i] = alphabet[random.IntN(len(alphabet))]
		}
		chain := newSSEChain()
		for rest := data; len(rest) > 0; {
			n := 1 + random.IntN(min(len(rest), 17))
			chain.Write(rest[:n])
			rest = rest[n:]
		}
		digest := chain.finish(true)

		segments, rest := SplitSSESegments(data)
		if len(rest) > 0 {
			segments = append(segments, rest)
		}
		want := SSEChain(segments)
		if digest.Segments != int64(len(segments)) || digest.Chain != hex.EncodeToString(want[:]) {
			t.Fatalf("round %d, data %q: digest %+v, want %d segments", round, data, digest, len(segments))
		}
		if wantTail := min(len(segments), MaxTail); len(digest.Tail) != wantTail {
			t.Fatalf("round %d: tail %d, want %d", round, len(digest.Tail), wantTail)
		}
	}
}

func TestPrefixCheckLimits(t *testing.T) {
	var stream bytes.Buffer
	for i := 0; i < 100; i++ {
		stream.WriteString("data: event\n\n")
	}
	chain := newSSEChain()
	chain.Write(stream.Bytes())
	digest := chain.finish(true)
	if len(digest.Tail) != MaxTail {
		t.Fatalf("tail %d", len(digest.Tail))
	}
	segment := len("data: event\n\n")
	// Losing up to MaxTail segments can be checked.
	if n, err := CheckSSEPrefix(stream.Bytes()[:segment*(100-MaxTail)], digest); err != nil || n != 100-MaxTail {
		t.Fatalf("prefix of %d segments: %d, %v", 100-MaxTail, n, err)
	}
	// Losing more cannot.
	if _, err := CheckSSEPrefix(stream.Bytes()[:segment*(99-MaxTail)], digest); err == nil {
		t.Fatal("a prefix that lost more than the tail passed")
	}
	if _, err := CheckSSEPrefix(stream.Bytes(), nil); err == nil {
		t.Fatal("a reply with no SSE digest passed")
	}
	if n, err := CheckSSEPrefix(stream.Bytes(), digest); err != nil || n != 100 {
		t.Fatalf("whole stream: %d, %v", n, err)
	}
}

func TestEventStreamContentTypes(t *testing.T) {
	for value, want := range map[string]bool{
		"text/event-stream":                true,
		"Text/Event-Stream; charset=utf-8": true,
		"text/event-stream;charset=UTF-8":  true,
		"application/json":                 false,
		"":                                 false,
		"text/event-streamx":               false,
	} {
		if got := isEventStream(value); got != want {
			t.Fatalf("isEventStream(%q) = %v", value, got)
		}
	}
}
