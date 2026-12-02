// Copyright 2026 Aptos Labs. Added to tinfoilsh/confidential-model-router on 2026-12-01.
// Licensed under the GNU Affero General Public License v3, like the rest of this program.

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"unicode/utf8"

	"golang.org/x/sync/semaphore"

	"github.com/tinfoilsh/confidential-model-router/manager"
)

// The request bodies that the router reads into memory share one budget.
// A request charges the budget while it reads, decodes and re-encodes its
// body, and the handler releases the charge when it returns. A charge that
// does not fit is refused at once: the request gets 503 with Retry-After
// and never waits.
const (
	// bodyReadCostPerByte is charged for each body byte as it is read: the
	// read buffer, its growth, and one copy of a multipart part.
	bodyReadCostPerByte = 4
	// bodyDecodeCostPerByte is charged for each body byte before JSON
	// decoding: the bytes, the decoder buffer, the decoded copy and the
	// re-encoded copy.
	bodyDecodeCostPerByte = 8
	// bodyDecodeCostPerValue is charged for each JSON value before decoding.
	bodyDecodeCostPerValue = 128
	// bodyDecodeCostPerObject is charged in addition for each JSON object:
	// a decoded map costs more than other values.
	bodyDecodeCostPerObject = 512
	// bodyEncodeGrowthCost is charged for each byte that re-encoding adds
	// to a string, once for each copy that holds the longer encoding.
	bodyEncodeGrowthCost = 3
	// bodyReadStep is the largest number of bytes read between two charges.
	bodyReadStep = 1 << 20
	// maxJSONValues is the largest number of JSON values in one request body.
	maxJSONValues = 1_000_000
	// bodyBudgetRetryAfterSeconds is sent when the budget is full.
	bodyBudgetRetryAfterSeconds = 1
)

// requestBodyBudget is the shared budget, in bytes. Tests replace it.
var requestBodyBudget = semaphore.NewWeighted(4 << 30)

// errBodyBudgetExhausted is returned by a budgeted body when the budget
// cannot cover the bytes that it read.
var errBodyBudgetExhausted = errors.New("request body budget exhausted")

// bodyBudgetError is the 503 for a full budget. It names no model, because
// the budget is shared by all models.
func bodyBudgetError() *manager.APIError {
	manager.RequestBodyRejectionsTotal.WithLabelValues("budget").Inc()
	apiErr := manager.ErrServerOverloaded.WithMessage(
		"The router is busy. Retry after %d seconds.", bodyBudgetRetryAfterSeconds)
	apiErr.RetryAfter = strconv.Itoa(bodyBudgetRetryAfterSeconds)
	return apiErr
}

// tooManyJSONValuesError is the 413 for a body over maxJSONValues.
func tooManyJSONValuesError() *manager.APIError {
	manager.RequestBodyRejectionsTotal.WithLabelValues("json_values").Inc()
	return manager.ErrBodyTooLarge.WithMessage(
		"Request body has too many JSON values (limit %d).", maxJSONValues)
}

// bodyReservation is the part of requestBodyBudget that one request holds.
// A nil reservation charges nothing. Its methods are safe for concurrent
// use.
type bodyReservation struct {
	mu       sync.Mutex
	budget   *semaphore.Weighted
	held     int64
	released bool
}

func newBodyReservation() *bodyReservation {
	return &bodyReservation{budget: requestBodyBudget}
}

// resize sets the reservation to n bytes. It returns false, and keeps the
// current amount, when the budget cannot cover the increase. After release,
// it charges nothing and returns true.
func (b *bodyReservation) resize(n int64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return true
	}
	switch {
	case n > b.held:
		if !b.budget.TryAcquire(n - b.held) {
			return false
		}
	case n < b.held:
		b.budget.Release(b.held - n)
	}
	b.held = n
	return true
}

// shrink lowers the reservation to n bytes. It never takes more.
func (b *bodyReservation) shrink(n int64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released || n >= b.held {
		return
	}
	if n < 0 {
		n = 0
	}
	b.budget.Release(b.held - n)
	b.held = n
}

// grow adds n bytes to the reservation. It returns false, and keeps the
// current amount, when the budget cannot cover them.
func (b *bodyReservation) grow(n int64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return true
	}
	if !b.budget.TryAcquire(n) {
		return false
	}
	b.held += n
	return true
}

// fits reports whether the budget has n bytes free now. It holds nothing.
func (b *bodyReservation) fits(n int64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return true
	}
	if !b.budget.TryAcquire(n) {
		return false
	}
	b.budget.Release(n)
	return true
}

// release returns the whole reservation to the budget. Later charges are
// free, so a body that the router streams without buffering can release
// before it is read.
func (b *bodyReservation) release() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return
	}
	b.budget.Release(b.held)
	b.held = 0
	b.released = true
}

// size reports the bytes that the reservation holds now.
func (b *bodyReservation) size() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held
}

// chargeJSON enforces maxJSONValues on a JSON body and sets the
// reservation to the cost of decoding and re-encoding it. It returns the
// scan of the body, or the error to answer with.
func (b *bodyReservation) chargeJSON(data []byte) (jsonScan, *manager.APIError) {
	scan, ok := scanJSONBody(data, maxJSONValues)
	if !ok {
		return scan, tooManyJSONValuesError()
	}
	cost := bodyDecodeCostPerByte*int64(len(data)) + scan.decodedCost() +
		bodyEncodeGrowthCost*scan.growth
	if !b.resize(cost) {
		return scan, bodyBudgetError()
	}
	return scan, nil
}

type bodyReservationKey struct{}

// reserveRequestBody charges the budget for r's body as the body is read.
// The caller must release the returned reservation when it is done with
// the body. A body with a known length is refused before its first byte is
// read when the budget cannot cover reading all of it.
func reserveRequestBody(r *http.Request) (*http.Request, *bodyReservation) {
	res := newBodyReservation()
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &budgetedBody{ReadCloser: r.Body, res: res, length: r.ContentLength}
	}
	return r.WithContext(context.WithValue(r.Context(), bodyReservationKey{}, res)), res
}

// requestBodyReservation returns the reservation of r, or nil.
func requestBodyReservation(r *http.Request) *bodyReservation {
	res, _ := r.Context().Value(bodyReservationKey{}).(*bodyReservation)
	return res
}

// budgetedBody charges a reservation for each byte read from a body.
type budgetedBody struct {
	io.ReadCloser
	res     *bodyReservation
	length  int64 // declared Content-Length, or -1 when unknown
	started bool
}

func (b *budgetedBody) Read(p []byte) (int, error) {
	if !b.started {
		b.started = true
		if b.length > 0 && !b.res.fits(bodyReadCostPerByte*b.length) {
			return 0, errBodyBudgetExhausted
		}
	}
	if len(p) > bodyReadStep {
		p = p[:bodyReadStep]
	}
	n, err := b.ReadCloser.Read(p)
	if n > 0 && !b.res.grow(bodyReadCostPerByte*int64(n)) {
		return 0, errBodyBudgetExhausted
	}
	return n, err
}

// jsonScan describes a JSON text for the body budget.
type jsonScan struct {
	// values counts every JSON value, with a conservative extra count for
	// each object-member comma. It includes nested array values.
	values int64
	// objects counts the objects.
	objects int64
	// growth is how many bytes re-encoding can add to the strings: an HTML
	// escape for '<', '>' and '&', a replacement for invalid UTF-8, and an
	// escape for U+2028 and U+2029.
	growth int64
}

// decodedCost is the charge for the decoded values, beyond their bytes.
func (s jsonScan) decodedCost() int64 {
	return bodyDecodeCostPerValue*s.values + bodyDecodeCostPerObject*s.objects
}

// scanJSONBody scans a JSON text in one pass, without allocating. For valid
// JSON, the root, each colon, each comma and the first item of each nonempty
// array cover every value. Object-member commas add a conservative count.
// ok is false when the count exceeds maxValues. The scan does not validate JSON.
func scanJSONBody(data []byte, maxValues int64) (scan jsonScan, ok bool) {
	scan.values = 1
	inString, escaped := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			case c == '<' || c == '>' || c == '&':
				scan.growth += 5
			case c >= utf8.RuneSelf:
				r, n := utf8.DecodeRune(data[i:])
				switch {
				case r == utf8.RuneError && n == 1:
					scan.growth += 5
				case r == '\u2028' || r == '\u2029':
					scan.growth += 3
				}
				i += n - 1
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			scan.objects++
		case '[':
			// A nonempty array's first item has no preceding separator.
			// Count it before decoding so nested arrays are charged too.
			j := i + 1
			for j < len(data) {
				switch data[j] {
				case ' ', '\t', '\n', '\r':
					j++
					continue
				}
				break
			}
			if j < len(data) && data[j] != ']' {
				scan.values++
				if scan.values > maxValues {
					return scan, false
				}
			}
		case ',', ':':
			scan.values++
			if scan.values > maxValues {
				return scan, false
			}
		}
	}
	return scan, true
}
