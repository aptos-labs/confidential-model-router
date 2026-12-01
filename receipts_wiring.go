// Modified by Aptos Labs: signed receipts for each reply (2026-11-30). See
// docs/receipts.md and "Aptos Labs modifications" in README.md. Licensed under
// the GNU AGPL v3.

package main

import (
	"fmt"
	"net/http"

	log "github.com/sirupsen/logrus"

	"github.com/tinfoilsh/confidential-model-router/receipts"
)

// newReceiptIssuer reads the receipt settings from the environment, which
// tinfoil-config.yml sets, and makes or loads the signing key.
func newReceiptIssuer() (*receipts.Issuer, error) {
	cfg, err := receipts.ConfigFromEnv(version)
	if err != nil {
		return nil, fmt.Errorf("receipt settings: %w", err)
	}
	issuer, err := receipts.NewIssuer(cfg)
	if err != nil {
		return nil, fmt.Errorf("receipt signing key: %w", err)
	}
	log.WithFields(log.Fields{
		"key_id": issuer.Signer().KeyID(),
		"source": issuer.Signer().Source(),
	}).Info("receipt signing key ready")
	return issuer, nil
}

// routerHTTPHandler is the handler of the router port: the receipt
// middleware around the router, with the source offer on every reply.
func routerHTTPHandler(issuer *receipts.Issuer, router http.Handler) http.Handler {
	return withSourceOffer(issuer.Middleware(router))
}

// withSourceOffer sets the AGPL-3.0 source-offer headers before next runs, so
// that the replies of the receipt paths carry them too.
func withSourceOffer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSourceOfferHeaders(w.Header())
		next.ServeHTTP(w, r)
	})
}
