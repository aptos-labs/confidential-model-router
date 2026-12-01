package manager

import (
	"context"
	"net/http"

	"github.com/tinfoilsh/confidential-model-router/billing"
	"github.com/tinfoilsh/confidential-model-router/receipts"
)

// maxBackendRequestID bounds a request ID that a receipt repeats.
const maxBackendRequestID = 128

// receiptBackend describes a verified backend for the receipt of a request:
// its model, the release that the router verified, and the TLS key that the
// connection was pinned to.
func receiptBackend(modelName, tlsKeyFP string, attestation *attestationState, header http.Header) receipts.Backend {
	backend := receipts.Backend{
		Model:            modelName,
		TLSKeyFP:         tlsKeyFP,
		BackendRequestID: backendRequestID(header),
	}
	if snapshot := attestation.load(); snapshot != nil {
		backend.Repo = snapshot.repo
		backend.ReleaseTag = snapshot.codeTag
		backend.ReleaseDigest = snapshot.codeDigest
	}
	return backend
}

// backendRequestID returns the X-Request-Id of a backend reply when it is
// short printable ASCII. A client can choose this value, so it is a
// correlation aid only.
func backendRequestID(header http.Header) string {
	return receiptRequestID(header.Get("X-Request-Id"))
}

// receiptRequestID returns id when it is short printable ASCII, else "".
func receiptRequestID(id string) string {
	if id == "" || len(id) > maxBackendRequestID {
		return ""
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return ""
		}
	}
	return id
}

// addBillingEvent reports event to collector and lists it on the receipt of
// the request of ctx. Without a collector the router bills nothing, so the
// receipt lists nothing either.
func addBillingEvent(ctx context.Context, collector *billing.Collector, event billing.Event) {
	if collector == nil {
		return
	}
	collector.AddEvent(event)
	receipts.RecordBilling(ctx, receiptBilling(event))
}

// receiptBilling describes a billing event for a receipt, with the meters
// that the collector reports.
func receiptBilling(event billing.Event) receipts.Billing {
	input, cachedInput, output := event.Meters()
	return receipts.Billing{
		Model:             event.Model,
		RequestID:         receiptRequestID(event.RequestID),
		InputTokens:       input,
		CachedInputTokens: cachedInput,
		OutputTokens:      output,
		CustomerRequests:  event.CustomerRequests,
	}
}
