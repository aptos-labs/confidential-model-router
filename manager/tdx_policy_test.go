package manager

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/google/go-tdx-guest/proto/tdx"
)

var tdxPolicyNow = time.Date(2026, 11, 13, 16, 0, 0, 0, time.UTC)

func TestCapturedTdxPolicyAcceptsHostQuote(t *testing.T) {
	v2, v3 := tdxFixtures(t)
	if err := verifyCapturedTdxPolicy(v2, v3, tdxPolicyNow); err != nil {
		t.Fatal(err)
	}
}

func TestCapturedTdxPolicyRejects(t *testing.T) {
	v2, v3 := tdxFixtures(t)
	expired := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	if err := verifyCapturedTdxPolicy(v2, v3, expired); err == nil {
		t.Fatal("expired Intel collateral was accepted")
	}

	var tampered v3Attestation
	if err := json.Unmarshal(v3, &tampered); err != nil {
		t.Fatal(err)
	}
	response := &tampered.Collateral[0].Data.Responses[0]
	raw, err := base64.StdEncoding.DecodeString(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff
	response.Body = base64.StdEncoding.EncodeToString(raw)
	tamperedJSON, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCapturedTdxPolicy(v2, tamperedJSON, tdxPolicyNow); err == nil || !strings.Contains(err.Error(), "collateral") {
		t.Fatalf("tampered collateral: %v", err)
	}

	var document v3Attestation
	if err := json.Unmarshal(v3, &document); err != nil {
		t.Fatal(err)
	}
	var kept []capturedResponse
	for _, response := range document.Collateral[0].Data.Responses {
		if !strings.Contains(response.URL, "/tcb?") {
			kept = append(kept, response)
		}
	}
	document.Collateral[0].Data.Responses = kept
	withoutTCB, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCapturedTdxPolicy(v2, withoutTCB, tdxPolicyNow); err == nil || !strings.Contains(err.Error(), "no response") {
		t.Fatalf("missing TCB info: %v", err)
	}
}

func TestTdxModulePolicyRejectsMutations(t *testing.T) {
	_, v3 := tdxFixtures(t)
	quote, _, err := quoteFromV3Document(v3)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*pb.QuoteV4)
	}{
		{"debug attributes", func(q *pb.QuoteV4) { q.TdQuoteBody.TdAttributes[0] = 0x01 }},
		{"xfam", func(q *pb.QuoteV4) { q.TdQuoteBody.Xfam[0] ^= 0xff }},
		{"owner", func(q *pb.QuoteV4) { q.TdQuoteBody.MrOwner[0] = 1 }},
		{"module measurement", func(q *pb.QuoteV4) { q.TdQuoteBody.MrSeam[0] ^= 0xff }},
		{"seam attributes", func(q *pb.QuoteV4) { q.TdQuoteBody.SeamAttributes[0] = 1 }},
		{"tcb svn", func(q *pb.QuoteV4) { q.TdQuoteBody.TeeTcbSvn[0] = 0x01 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := proto.Clone(quote).(*pb.QuoteV4)
			tc.mutate(mutated)
			if err := applyTdxModulePolicy(mutated); err == nil {
				t.Fatal("mutated quote was accepted")
			}
		})
	}
}

func TestTdxModulePolicyAcceptsModule2020(t *testing.T) {
	_, v3 := tdxFixtures(t)
	quote, _, err := quoteFromV3Document(v3)
	if err != nil {
		t.Fatal(err)
	}
	// SHA-384 of intel_tdx_module.so in Intel's TDX_MODULE_2.0.20 release. The
	// B300 host's quotes report this MRSEAM.
	mrSeam, err := hex.DecodeString("eddfa0c1750b39ba6c9b039c579a5039baea307f8290fc5e3636d70e6001749dc95a368b9d8a9c50c84d1c22b5642d3c")
	if err != nil {
		t.Fatal(err)
	}
	module := proto.Clone(quote).(*pb.QuoteV4)
	module.TdQuoteBody.MrSeam = mrSeam
	// The B300 host reports TEE_TCB_SVN 09 03 08: module minor 9, major 3.
	// The fixture quote carries a 1.5-line value, so set the real one too.
	module.TdQuoteBody.TeeTcbSvn = append([]byte{0x09, 0x03, 0x08}, make([]byte, 13)...)
	if err := applyTdxModulePolicy(module); err != nil {
		t.Fatal(err)
	}
}

func TestTdxPlatformComparisonRejectsDifferentRegisters(t *testing.T) {
	_, v3 := tdxFixtures(t)
	quote, _, err := quoteFromV3Document(v3)
	if err != nil {
		t.Fatal(err)
	}
	other := proto.Clone(quote).(*pb.QuoteV4)
	other.TdQuoteBody.Rtmrs[2][0] ^= 0xff
	if err := sameTdxPlatform(quote, other); err == nil || !strings.Contains(err.Error(), "RTMR2") {
		t.Fatalf("err = %v", err)
	}
}

func TestCollateralMatchIgnoresExtraParameters(t *testing.T) {
	_, v3 := tdxFixtures(t)
	_, responses, err := quoteFromV3Document(v3)
	if err != nil {
		t.Fatal(err)
	}
	getter := capturedCollateral{responses: responses}
	body, _, err := getter.Get("https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=90c06f000000")
	if err != nil || len(body) == 0 {
		t.Fatalf("lowercase fmspc without update=standard: %v len=%d", err, len(body))
	}
	if _, _, err := getter.Get("https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=001122334455"); err == nil {
		t.Fatal("an uncaptured FMSPC was answered")
	}
}

func TestSignedCollateralBodyShape(t *testing.T) {
	const tcbPath = "/tdx/certification/v4/tcb"
	const qePath = "/tdx/certification/v4/qe/identity"
	cases := []struct {
		name, path, body, want string
	}{
		{"tcb info", tcbPath, `{"tcbInfo":{"version":3,"tcbEvaluationDataNumber":20},"signature":"ab"}`, ""},
		{"qe identity", qePath, `{"enclaveIdentity":{"version":2,"tcbEvaluationDataNumber":20},"signature":"ab"}`, ""},
		{"members in the other order", tcbPath, `{"signature":"ab","tcbInfo":{"tcbEvaluationDataNumber":20}}`, ""},
		{"newer edition", tcbPath, `{"tcbInfo":{"tcbEvaluationDataNumber":21},"signature":"ab"}`, ""},
		{"older edition of the tcb info", tcbPath, `{"tcbInfo":{"tcbEvaluationDataNumber":19},"signature":"ab"}`, "below the minimum"},
		{"older edition of the qe identity", qePath, `{"enclaveIdentity":{"tcbEvaluationDataNumber":17},"signature":"ab"}`, "below the minimum"},
		{"no edition", tcbPath, `{"tcbInfo":{"version":3},"signature":"ab"}`, "no tcbEvaluationDataNumber"},
		{"edition is text", tcbPath, `{"tcbInfo":{"tcbEvaluationDataNumber":"20"},"signature":"ab"}`, "parsing"},
		{"signed member is not an object", tcbPath, `{"tcbInfo":[20],"signature":"ab"}`, "parsing"},
		{"crl is not checked", "/sgx/certification/v4/pckcrl", "\x30\x82", ""},
		{"case variant of the signed member", tcbPath, `{"tcbInfo":{},"signature":"ab","TCBINFO":{"version":3}}`, "unexpected member"},
		{"case variant before the signed member", tcbPath, `{"TcbInfo":{},"tcbInfo":{},"signature":"ab"}`, "unexpected member"},
		{"case variant of the qe member", qePath, `{"enclaveIdentity":{},"signature":"ab","EnclaveIdentity":{}}`, "unexpected member"},
		{"case variant of the signature", tcbPath, `{"tcbInfo":{},"signature":"ab","Signature":"cd"}`, "unexpected member"},
		{"repeated signed member", tcbPath, `{"tcbInfo":{},"signature":"ab","tcbInfo":{"version":3}}`, "repeats"},
		{"escaped repeat of the signed member", tcbPath, `{"tcbInfo":{},"signature":"ab","` + "\\u0074" + `cbInfo":{}}`, "repeats"},
		{"escaped case variant", tcbPath, `{"tcbInfo":{},"signature":"ab","` + "\\u0054" + `cbInfo":{}}`, "unexpected member"},
		{"very long member name", tcbPath, `{"tcbInfo":{},"signature":"ab","` + strings.Repeat("A", 1<<20) + `":1}`, "unexpected member"},
		{"repeated signature", tcbPath, `{"tcbInfo":{},"signature":"ab","signature":"cd"}`, "repeats"},
		{"unrelated member", tcbPath, `{"tcbInfo":{},"signature":"ab","extra":1}`, "unexpected member"},
		{"qe member in a tcb response", tcbPath, `{"enclaveIdentity":{},"signature":"ab"}`, "unexpected member"},
		{"no signature", tcbPath, `{"tcbInfo":{}}`, "must contain"},
		{"no signed member", tcbPath, `{"signature":"ab"}`, "must contain"},
		{"array", tcbPath, `[{"tcbInfo":{},"signature":"ab"}]`, "not a JSON object"},
		{"second object", tcbPath, `{"tcbInfo":{},"signature":"ab"}{"TCBINFO":{}}`, "after the JSON object"},
		{"not json", tcbPath, `tcbInfo`, "parsing"},
		{"empty", tcbPath, ``, "parsing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSignedCollateralBody(tc.path, []byte(tc.body))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %.200v, want containing %q", err, tc.want)
			}
			if len(err.Error()) > 512 {
				t.Fatalf("the error carries %d bytes of backend text", len(err.Error()))
			}
		})
	}
}

// The backend chooses which captured Intel response answers the library. A
// response of an older edition must be refused, whatever its URL says.
func TestCapturedCollateralRefusesOlderEdition(t *testing.T) {
	response := func(url string, number int) capturedResponse {
		body := fmt.Sprintf(`{"tcbInfo":{"version":3,"tcbEvaluationDataNumber":%d},"signature":"ab"}`, number)
		return capturedResponse{URL: url, Body: base64.StdEncoding.EncodeToString([]byte(body))}
	}
	const requested = "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=90c06f000000"
	older := capturedCollateral{responses: []capturedResponse{
		response(requested+"&update=early&tcbEvaluationDataNumber=17", minTcbEvaluationDataNumber-3),
	}}
	if _, _, err := older.Get(requested); err == nil || !strings.Contains(err.Error(), "below the minimum") {
		t.Fatalf("an older edition answered the request: %v", err)
	}
	current := capturedCollateral{responses: []capturedResponse{response(requested+"&update=standard", minTcbEvaluationDataNumber)}}
	if _, body, err := current.Get(requested); err != nil || len(body) == 0 {
		t.Fatalf("the current edition was refused: %v", err)
	}
}

// A small gzip stream can expand to gigabytes. The quote must be refused
// above the limit, and the read must stop there.
func compressedZeros(t *testing.T, size int) string {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buffer.Bytes())
}

func TestQuoteBodyExpansionIsBounded(t *testing.T) {
	if raw, err := decompressQuote(compressedZeros(t, maxQuoteBytes)); err != nil || len(raw) != maxQuoteBytes {
		t.Fatalf("a quote at the limit: len = %d, err = %v", len(raw), err)
	}
	for _, size := range []int{maxQuoteBytes + 1, 64 << 20} {
		body := compressedZeros(t, size)
		if _, err := decompressQuote(body); err == nil || !strings.Contains(err.Error(), "expands to more than") {
			t.Fatalf("%d bytes expanded from %d: err = %v", size, len(body), err)
		}
		if _, err := quoteFromV2Body(body); err == nil {
			t.Fatalf("%d bytes: the quote parser accepted a cut quote", size)
		}
	}
	v2, _ := tdxFixtures(t)
	if _, err := decompressQuote(v2); err != nil {
		t.Fatalf("the captured production quote must fit: %v", err)
	}
}

// The genuine captured collateral plus one unsigned member must fail: the
// library would verify Intel's signature on the genuine member and then
// evaluate the unsigned one.
func TestCapturedTdxPolicyRejectsUnsignedCollateralMember(t *testing.T) {
	v2, v3 := tdxFixtures(t)
	cases := []struct {
		name, urlPart, signed, variant string
	}{
		{"tcb info", "/tcb?", "tcbInfo", "TCBINFO"},
		{"qe identity", "/qe/identity", "enclaveIdentity", "ENCLAVEIDENTITY"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var document v3Attestation
			if err := json.Unmarshal(v3, &document); err != nil {
				t.Fatal(err)
			}
			changed := 0
			for i := range document.Collateral[0].Data.Responses {
				response := &document.Collateral[0].Data.Responses[i]
				if !strings.Contains(response.URL, tc.urlPart) {
					continue
				}
				genuine, err := base64.StdEncoding.DecodeString(response.Body)
				if err != nil {
					t.Fatal(err)
				}
				var members map[string]json.RawMessage
				if err := json.Unmarshal(genuine, &members); err != nil {
					t.Fatal(err)
				}
				if err := checkSignedCollateralBody(strings.SplitN(strings.TrimPrefix(response.URL, "https://api.trustedservices.intel.com"), "?", 2)[0], genuine); err != nil {
					t.Fatalf("the genuine response must pass: %v", err)
				}
				// The unsigned member has other content than the signed one: an
				// attacker would put a better TCB status or another enclave identity here.
				unsigned := strings.Replace(string(members[tc.signed]), `"version":`, `"forged":true,"version":`, 1)
				if unsigned == string(members[tc.signed]) {
					t.Fatalf("the %s member has no version field to change", tc.signed)
				}
				trimmed := strings.TrimRight(string(genuine), " \r\n\t")
				forged := trimmed[:len(trimmed)-1] + `,"` + tc.variant + `":` + unsigned + `}`
				response.Body = base64.StdEncoding.EncodeToString([]byte(forged))
				changed++
			}
			if changed == 0 {
				t.Fatalf("the fixture has no %s response", tc.name)
			}
			forgedDocument, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyCapturedTdxPolicy(v2, forgedDocument, tdxPolicyNow)
			if err == nil || !strings.Contains(err.Error(), "unexpected member") {
				t.Fatalf("collateral with an unsigned %s member: err = %v", tc.variant, err)
			}
		})
	}
}

// go-tdx-guest panics on some quotes whose length fields disagree with the
// quote size. The router must get an error.
func TestMalformedQuoteIsAnErrorNotAPanic(t *testing.T) {
	_, v3 := tdxFixtures(t)
	var document v3Attestation
	if err := json.Unmarshal(v3, &document); err != nil {
		t.Fatal(err)
	}
	genuine, err := base64.StdEncoding.DecodeString(document.CPUEvidence.ReportBase64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := quoteV4(genuine); err != nil {
		t.Fatalf("the genuine quote must parse: %v", err)
	}
	// Offset 632 holds the length of the signed data, after the 48-byte header
	// and the 584-byte TD body. The other offsets are length fields inside it.
	panicked := 0
	for offset := 620; offset+4 <= len(genuine) && offset < 1400; offset++ {
		for _, value := range [][]byte{{0, 0, 0, 0}, {1, 0, 0, 0}, {0xff, 0xff, 0xff, 0x7f}, {0xff, 0xff, 0xff, 0xff}} {
			mutated := append([]byte(nil), genuine...)
			copy(mutated[offset:], value)
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("offset %d value %x: panic reached the caller: %v", offset, value, recovered)
					}
				}()
				if _, err := quoteV4(mutated); err != nil && strings.Contains(err.Error(), "panicked") {
					panicked++
				}
			}()
		}
	}
	if panicked == 0 {
		t.Fatal("no mutation made the library panic, so this test no longer covers the recovery")
	}
}

func tdxFixtures(t *testing.T) (string, []byte) {
	t.Helper()
	v2Raw, err := os.ReadFile("testdata/tdx-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v2 struct {
		Body string `json:"body"`
	}
	if err := json.Unmarshal(v2Raw, &v2); err != nil {
		t.Fatal(err)
	}
	v3, err := os.ReadFile("testdata/tdx-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base64.StdEncoding.DecodeString(v2.Body); err != nil {
		t.Fatal(err)
	}
	return v2.Body, v3
}
