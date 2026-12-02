//go:build routertest

// Copyright 2026 Aptos Labs. Added to tinfoilsh/confidential-model-router on 2026-12-01.
// Licensed under the GNU Affero General Public License v3, like the rest of this program.

package main

import (
	"net/http/httptest"
	"strconv"
	"testing"
)

// A video form that the budget cannot cover gets 503, not 400.
func TestVideoRouterBodyBudget(t *testing.T) {
	body, contentType := videoTestForm(t, videoTestModel)
	for _, chunked := range []bool{false, true} {
		t.Run("chunked="+strconv.FormatBool(chunked), func(t *testing.T) {
			budget := withRequestBodyBudget(t, 16)
			r := videoTestRequest(body, contentType)
			if chunked {
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
			}
			rec := httptest.NewRecorder()
			newRouterHandler(nil, nil).ServeHTTP(rec, r)
			assertBodyBudgetResponse(t, rec)
			if !budgetFree(budget, 16) {
				t.Fatal("budget not returned")
			}
		})
	}
}
