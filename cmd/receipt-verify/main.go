// Command receipt-verify checks a signed receipt of the router against the
// router's key and the bytes that the client sent and received.
//
//	receipt-verify key -router https://<router> -tls-fp <hex> [-out key.json]
//	receipt-verify check -key key.json [-receipt receipt.json] [-request request.body]
//	    [-response response.body] [-forwarded forwarded.body] [-receipt-id <hex>]
//	    [-model <name>] [-release-digest <hex>]
//
// "key" fetches the key document of a router over a TLS connection pinned to
// the TLS key fingerprint that the client's attestation check returned (for
// example from the Tinfoil SDK or Atlas). It does not check the attestation
// itself. "check" runs offline and prints the backend calls and the billing
// records of the receipt. See docs/receipts.md.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-go/enclave"

	"github.com/tinfoilsh/confidential-model-router/receipts"
)

const maxDocumentBytes = 1 << 20

func main() {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		fmt.Fprintln(os.Stderr, "receipt-verify: the default HTTP transport is not an *http.Transport")
		os.Exit(2)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, base))
}

func run(args []string, stdout, stderr io.Writer, base *http.Transport) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "key":
		return runKey(args[1:], stdout, stderr, base)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	default:
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  receipt-verify key -router https://<router> -tls-fp <hex> [-out key.json]")
	fmt.Fprintln(w, "  receipt-verify check -key key.json [-receipt receipt.json] [-request FILE] [-response FILE]")
	fmt.Fprintln(w, "      [-forwarded FILE] [-receipt-id <hex>] [-model <name>] [-release-digest <hex>]")
}

func fail(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "FAIL: "+format+"\n", args...)
	return 1
}

// keyRecord is what "key" saves: the key document and the TLS key that the
// connection was pinned to when it arrived.
type keyRecord struct {
	Key       json.RawMessage `json:"key"`
	TLSKeyFP  string          `json:"tls_key_fp"`
	FetchedAt string          `json:"fetched_at"`
}

func runKey(args []string, stdout, stderr io.Writer, base *http.Transport) int {
	flags := flag.NewFlagSet("key", flag.ContinueOnError)
	flags.SetOutput(stderr)
	router := flags.String("router", "", "router base URL, https only")
	tlsFP := flags.String("tls-fp", "", "attested TLS key fingerprint of the router (SHA-256 of the SPKI, hex)")
	out := flags.String("out", "", "file for the key record (default: standard output)")
	timeout := flags.Duration("timeout", 30*time.Second, "request timeout")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if !isLowerHex(*tlsFP, 32) {
		return fail(stderr, "-tls-fp must be 64 lowercase hex characters")
	}
	document, err := fetchKeyDocument(*router, *tlsFP, *timeout, base)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	doc, _, err := receipts.ParseKeyDocument(document)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	record, err := json.MarshalIndent(keyRecord{Key: document, TLSKeyFP: *tlsFP, FetchedAt: time.Now().UTC().Format(time.RFC3339)}, "", "  ")
	if err != nil {
		return fail(stderr, "encoding the key record: %v", err)
	}
	record = append(record, '\n')
	if *out == "" {
		_, _ = stdout.Write(record)
	} else if err := os.WriteFile(*out, record, 0o644); err != nil {
		return fail(stderr, "writing %s: %v", *out, err)
	}
	fmt.Fprintf(stderr, "key %s (%s), fetched over TLS key %s\n", doc.KeyID, doc.Source, *tlsFP)
	return 0
}

// fetchKeyDocument POSTs to the key path, so that an EHBP-sealed setup could
// seal the reply, on a connection whose certificate key must be tlsFP. Normal
// certificate verification runs too.
func fetchKeyDocument(router, tlsFP string, timeout time.Duration, base *http.Transport) ([]byte, error) {
	target, err := url.Parse(router)
	if err != nil || target.Scheme != "https" || target.Host == "" {
		return nil, errors.New("-router must be an https URL")
	}
	target = target.JoinPath(receipts.PathReceiptKey)
	transport := base.Clone()
	tlsConfig := &tls.Config{}
	if transport.TLSClientConfig != nil {
		tlsConfig = transport.TLSClientConfig.Clone()
	}
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		fp, err := enclave.ConnectionCertFP(state)
		if err != nil {
			return err
		}
		if fp != tlsFP {
			return fmt.Errorf("router TLS key %s is not the attested key %s", fp, tlsFP)
		}
		return nil
	}
	transport.TLSClientConfig = tlsConfig
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetching the key document: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading the key document: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("key path answered %d", response.StatusCode)
	}
	if len(body) > maxDocumentBytes {
		return nil, errors.New("key document is too large")
	}
	return body, nil
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	keyFile := flags.String("key", "", "key record from \"key\", or a key document from an attested source")
	receiptFile := flags.String("receipt", "", "receipt envelope, or the reply of POST /v1/receipts")
	requestFile := flags.String("request", "", "request body bytes that the client sent")
	responseFile := flags.String("response", "", "reply body bytes that the client received; an inline receipt frame at the end is split off")
	forwardedFile := flags.String("forwarded", "", "request body bytes that a backend received; the check names the backend calls they match")
	wantID := flags.String("receipt-id", "", "receipt ID from the Aptos-Receipt-Id header")
	wantModel := flags.String("model", "", "expected model")
	wantDigest := flags.String("release-digest", "", "release digest that a listed backend must have")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *keyFile == "" {
		return fail(stderr, "-key is required: the key must come from the attestation or the attested channel, never from the receipt")
	}
	keyData, err := readFile(*keyFile)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	doc, public, err := loadKey(keyData)
	if err != nil {
		return fail(stderr, "%v", err)
	}

	var response []byte
	var inline *receipts.Envelope
	if *responseFile != "" {
		if response, err = readFile(*responseFile); err != nil {
			return fail(stderr, "%v", err)
		}
		reply, envelope, found, err := receipts.SplitInlineReceipt(response)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		if found {
			response, inline = reply, &envelope
		}
	}
	var envelope receipts.Envelope
	switch {
	case *receiptFile != "":
		data, err := readFile(*receiptFile)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		if envelope, err = loadEnvelope(data, doc.KeyID); err != nil {
			return fail(stderr, "%v", err)
		}
	case inline != nil:
		envelope = *inline
	default:
		return fail(stderr, "no receipt: give -receipt, or a -response that ends with an inline receipt")
	}

	receipt, err := receipts.OpenReceipt(envelope, public, doc.KeyID)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "signature: ok (key %s, source %s)\n", doc.KeyID, doc.Source)
	fmt.Fprintf(stdout, "receipt_id: %s\n", receipt.ReceiptID)
	if *wantID != "" && *wantID != receipt.ReceiptID {
		return fail(stderr, "receipt_id %s is not the expected %s", receipt.ReceiptID, *wantID)
	}
	fmt.Fprintf(stdout, "times: received %s, finished %s (router clock)\n", receipt.ReceivedAt, receipt.FinishedAt)
	fmt.Fprintf(stdout, "end: %s, status %d\n", receipt.End, receipt.Response.Status)

	if *requestFile != "" {
		request, err := readFile(*requestFile)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		if err := receipts.CheckRequest(receipt, request); err != nil {
			return fail(stderr, "%v", err)
		}
		fmt.Fprintf(stdout, "request: ok (%d bytes, complete %v)\n", receipt.Request.Bytes, receipt.Request.Complete)
	} else {
		fmt.Fprintln(stdout, "request: not checked")
	}
	if *responseFile != "" {
		check, segments, err := receipts.CheckResponse(receipt, response)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		if check == receipts.ResponseCheckPrefix {
			fmt.Fprintf(stdout, "response: ok, the %d complete SSE segments received are the start of the signed reply (%d segments)\n",
				segments, receipt.Response.SSE.Segments)
		} else {
			fmt.Fprintf(stdout, "response: ok (%d bytes)\n", receipt.Response.Bytes)
		}
	} else {
		fmt.Fprintln(stdout, "response: not checked")
	}

	fmt.Fprintf(stdout, "model: %s\n", receipt.Model)
	if *wantModel != "" && *wantModel != receipt.Model {
		return fail(stderr, "model %q is not the expected %q", receipt.Model, *wantModel)
	}
	digestSeen := false
	for i, backend := range receipt.Backends {
		fmt.Fprintf(stdout, "backend call %d: %s %s %s@%s (TLS key %s)\n", i+1, backend.Model, backend.Repo, backend.ReleaseTag, backend.ReleaseDigest, backend.TLSKeyFP)
		if forwarded := backend.Forwarded; forwarded != nil {
			fmt.Fprintf(stdout, "  forwarded: %s %s, %d bytes, complete %v, sha256 %s\n", forwarded.Method, forwarded.Path, forwarded.Bytes, forwarded.Complete, forwarded.SHA256)
		}
		digestSeen = digestSeen || backend.ReleaseDigest == *wantDigest
	}
	if receipt.BackendsTruncated {
		fmt.Fprintln(stdout, "backends: list truncated")
	}
	if *wantDigest != "" && !digestSeen {
		return fail(stderr, "no listed backend runs release digest %s", *wantDigest)
	}
	if *forwardedFile != "" {
		forwarded, err := readFile(*forwardedFile)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		matches, err := receipts.CheckForwarded(receipt, forwarded)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		calls := make([]string, len(matches))
		for i, match := range matches {
			calls[i] = strconv.Itoa(match + 1)
		}
		fmt.Fprintf(stdout, "forwarded: ok, matches backend call %s\n", strings.Join(calls, ", "))
	}

	for _, record := range receipt.Billing {
		requestID := record.RequestID
		if requestID == "" {
			requestID = "(none)"
		}
		fmt.Fprintf(stdout, "billing: %s, request %s, input %d tokens (%d cached), output %d tokens, %d customer requests\n",
			record.Model, requestID, record.InputTokens, record.CachedInputTokens, record.OutputTokens, record.CustomerRequests)
	}
	if receipt.BillingComplete {
		fmt.Fprintf(stdout, "billing: complete, %d records\n", len(receipt.Billing))
	} else {
		fmt.Fprintln(stdout, "billing: may be incomplete: a stream could still bill when the router signed, or the list was full")
	}
	return 0
}

func readFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

// loadKey accepts a key record of "key" or a bare key document.
func loadKey(data []byte) (receipts.KeyDocument, ed25519.PublicKey, error) {
	var record keyRecord
	if json.Unmarshal(data, &record) == nil && len(record.Key) > 0 {
		data = record.Key
	}
	doc, public, err := receipts.ParseKeyDocument(data)
	return doc, public, err
}

// loadEnvelope accepts an envelope or the reply of POST /v1/receipts. A key
// document inside a fetch reply must name the same key as -key.
func loadEnvelope(data []byte, keyID string) (receipts.Envelope, error) {
	var reply struct {
		Receipt *receipts.Envelope `json:"receipt"`
		Key     json.RawMessage    `json:"key"`
	}
	if err := json.Unmarshal(data, &reply); err == nil && reply.Receipt != nil {
		if len(reply.Key) > 0 {
			doc, _, err := receipts.ParseKeyDocument(reply.Key)
			if err != nil {
				return receipts.Envelope{}, fmt.Errorf("key document in the fetch reply: %w", err)
			}
			if doc.KeyID != keyID {
				return receipts.Envelope{}, errors.New("the fetch reply names another key than -key")
			}
		}
		return *reply.Receipt, nil
	}
	var envelope receipts.Envelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return receipts.Envelope{}, fmt.Errorf("decoding the receipt: %w", err)
	}
	return envelope, nil
}

func isLowerHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	decoded, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(decoded) == s
}
