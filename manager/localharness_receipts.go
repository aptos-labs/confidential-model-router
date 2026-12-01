//go:build localharness

package manager

import (
	"fmt"
	"time"
)

// SetFakeEnclaveReleaseForTest gives every enclave of modelName a verified
// release, as a real attestation would, so that receipts name it. The proxy
// is rebuilt on the new state, like refreshEnclave does. Compiled only under
// the localharness build tag.
func SetFakeEnclaveReleaseForTest(em *EnclaveManager, modelName, repo, tag, digest string) error {
	model, ok := em.GetModel(modelName)
	if !ok {
		return fmt.Errorf("model %s not configured", modelName)
	}
	model.mu.Lock()
	defer model.mu.Unlock()
	for host, e := range model.Enclaves {
		state := newReleaseAttestationState(time.Now().Add(24*time.Hour), time.Now(), repo, tag, digest)
		e.attestation = state
		e.proxy = newProxy(host, e.tlsKeyFP, modelName, em.billingCollector, e.cb, state)
	}
	return nil
}
