package manager

import (
	"net/http"

	"github.com/tinfoilsh/confidential-model-router/receipts"
)

// maxBackendRequestID bounds the backend request ID that a receipt repeats.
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
	id := header.Get("X-Request-Id")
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
