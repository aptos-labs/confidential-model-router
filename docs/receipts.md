# Signed receipts

## Goal

The router signs one receipt for each reply. A receipt states what the router
received, what it sent, and which verified backend served the request. A receipt
holds hashes and metadata only. It never holds prompt or reply text.

A reply gets a receipt when its request is a `POST` to a `/v1/` path, except the
receipt paths and WebSocket upgrades. Replies that the router makes alone, such
as a 400 or a 429, get one too: their `backends` list is empty.

On-chain anchoring is out of scope. Section 7 leaves a hook for it.

## Decisions

| Point | Decision |
|---|---|
| Key | Ed25519. First release: the router makes the key in memory when it starts (`ephemeral`). Later: the CVM makes the key at boot and the v3 attestation endorses it (`attested`). |
| Link to the attestation | `ephemeral`: the client gets the key over the attested channel (TLS key from the attestation, or an EHBP-sealed reply). `attested`: the key is an item of the v3 `crypto_material`, and REPORT_DATA binds that section. |
| Signed content | SHA-256 of the request bytes and of the reply bytes, byte counts, status, end reason, model, receipt ID, two times, key ID. For each backend call: the verified release digest and the SHA-256 of the bytes that the router forwarded. The billing records of the request, with the token meters that the router reported. |
| Streams | A hash of all reply bytes, plus a hash chain over SSE frames. A cut stream is marked, and its receipt carries the hashes of its last 64 frames. A client can then check the prefix that it received. |
| Delivery | A header carries the receipt ID only. Streams can carry the receipt in a final SSE comment frame inside the body (opt-in). Other replies: fetch. No hash ever goes into a header or a trailer. |
| Retrieval | `POST /v1/receipts` with the same bearer token. In-memory store with a byte limit and an age limit. |
| Anchoring | A hook that the router calls for each signed receipt. It does nothing now. |

## 1. Signing key

### Algorithm

Ed25519. Go has it in the standard library. Tinfoil attested keys support it.
Aptos accounts use Ed25519, so a Move contract can check a receipt signature
later (`aptos_std::ed25519`).

### Key source

The router reads `RECEIPT_KEY_SOURCE` from its environment. `tinfoil-config.yml`
sets it, so the value is part of the measured config. The runtime config from
the control plane cannot change it, and it cannot turn receipts off.

- `ephemeral` (first release). When the router process starts, it makes a key
  pair with `crypto/rand`. The private key stays in process memory. The router
  never logs it, writes it to disk, or sends it. A container restart makes a new
  key. This works on CVM image 0.11.0, which the router guest runs today.
- `attested` (after the router guest moves to a CVM image with attested keys,
  upstream v0.14.10 or later). `tinfoil-config.yml` declares
  `attested-keys: [{id: receipt-signing, key: ed25519}]` and grants the key to the
  router container. The CVM makes the key at boot and mounts
  `/run/tinfoil/keys/receipt-signing/private_key.pem` read-only. The router loads
  it. The router does not start if the file is missing or is not Ed25519.

### Link between the key and the router attestation

Today's attestation (CVM 0.11.0) binds two keys: the TLS key and the HPKE key.
The v2 report data is full: TLS key fingerprint (32 bytes) and HPKE key (32 bytes).
A new report-data layout would break the Tinfoil SDK verifier and the Atlas
client. So report data does not change.

`ephemeral`: binding through the attested channel and the measured code.

1. The client verifies the router attestation as today. This gives the router
   release digest, the TLS key fingerprint and the HPKE key. The measured config
   pins the router image. That code makes the key and keeps it in memory.
2. The client fetches `/v1/receipts/key` on a connection pinned to the attested
   TLS key, or as an EHBP-sealed `POST` to the attested HPKE key. Only the
   attested enclave can answer on either channel.
3. The client stores the key document next to the TLS key fingerprint that it
   came from.

Limit: this proves the link to the client that fetched the key. A third party
must trust that client's record of the fetch.

`attested`: binding by the hardware. The v3 attestation document
(`/.well-known/tinfoil-attestation?nonce=<hex>`) lists the key in
`crypto_material`:

```json
{"id": "receipt-signing", "format": "https://tinfoil.sh/key/spki/v1", "data": "<SPKI DER, hex>"}
```

REPORT_DATA binds the hash of that section. A saved v3 document proves the link
to anyone. tinfoil-go v0.17 reads the item with
`CryptoMaterialData("receipt-signing", document.KeySPKIV1Format)`, and its parser
accepts items that it does not use. The other SDKs (Python, TypeScript) and the
Atlas client were not checked for an extra item. Check them before the
`attested` source ships. The legacy v2 document (no nonce) does not list
workload keys.

### Key document

The router serves the same document for both sources:

```json
{
  "type": "aptos-receipt-key/v1",
  "algorithm": "ed25519",
  "key_id": "<SHA-256 of the SPKI DER, hex>",
  "public_key_spki": "<SPKI DER, hex>",
  "source": "ephemeral",
  "attested_key_id": "",
  "created_at": "2026-12-01T05:00:00.000Z",
  "router_version": "v0.0.175-aptos.N"
}
```

`public_key_spki` uses the encoding of the attested-key item, so a client can
compare the two strings directly.

## 2. Receipt content

The payload is JSON. The router signs it in a DSSE envelope (section 2.2).

```json
{
  "type": "aptos-receipt/v1",
  "receipt_id": "5b0e9c1f3a7d4e2b8c6a1f0e9d8c7b6a",
  "key_id": "<64 hex>",
  "router_version": "v0.0.175-aptos.N",
  "received_at": "2026-12-01T05:00:01.123Z",
  "finished_at": "2026-12-01T05:00:04.456Z",
  "request": {
    "method": "POST",
    "path": "/v1/chat/completions",
    "bytes": 1832,
    "complete": true,
    "sha256": "<64 hex>"
  },
  "response": {
    "status": 200,
    "content_type": "text/event-stream",
    "bytes": 48211,
    "sha256": "<64 hex>",
    "sse": {"segments": 312, "chain": "<64 hex>", "tail": []}
  },
  "end": "complete",
  "model": "glm-5-3",
  "backends": [
    {
      "model": "glm-5-3",
      "repo": "aptos-labs/<model release repo>",
      "release_tag": "v0.0.19",
      "release_digest": "<64 hex>",
      "tls_key_fp": "<64 hex>",
      "backend_request_id": "<X-Request-Id of the backend>",
      "forwarded": {
        "method": "POST",
        "path": "/v1/chat/completions",
        "bytes": 1907,
        "complete": true,
        "sha256": "<64 hex>"
      }
    }
  ],
  "billing": [
    {
      "model": "glm-5-3",
      "request_id": "<request ID of the billing record>",
      "input_tokens": 1210,
      "cached_input_tokens": 1024,
      "output_tokens": 388,
      "customer_requests": 1
    }
  ],
  "billing_complete": true
}
```

### 2.1 Fields

- `receipt_id`: 128 random bits, hex. The router makes it when the request
  arrives and returns it in the `Aptos-Receipt-Id` response header. This is the
  request ID of the receipt. It is random, so it does not show request volume.
  For the same reason, receipts carry no sequence number.
- `request.sha256`: SHA-256 of the body bytes that the router read. The shim
  removes EHBP before the router, so these are the plaintext bytes that the
  client sent. `bytes` is their count. `complete` is `false` when the router did
  not read the body to its end. The hash then covers the first `bytes` bytes.
- `response.sha256`: SHA-256 of all body bytes that the router wrote, before the
  shim seals them. The receipt frame of section 4 is not part of it. The router
  does not change the content encoding.
- `response.status` and `response.content_type`: as the router sent them.
- `response.sse`: only for `text/event-stream` replies. See section 3.
- `end`: `complete`, `client_disconnected` or `upstream_aborted`.
- `model`: the model of the last backend call. That call made the final reply.
- `backends`: one entry for each call that the router made to a verified
  backend and that the backend answered, in order, at most 32. A replica that
  answered 502 before a retry on another replica is listed too: it received the
  request. Each turn of a tool loop and each other call of the router itself,
  such as a file conversion, is an entry of its own. `release_digest` is the
  pinned release digest (`tinfoil.hash`) that the router verified for that
  backend. `tls_key_fp` names the backend instance. `backend_request_id` is the
  `X-Request-Id` of the backend reply when it is short printable ASCII. A client
  can choose that value, so it only helps to find log and billing rows. An empty
  list means that the router answered alone. `backends_truncated` is `true` when
  more than 32 calls answered.
- `backends[].forwarded`: the body that the router sent in that call, after its
  own changes to the client's request. The router adds stream usage options,
  resolves `auto`, and rewrites tool-loop turns, so these bytes differ from the
  client's bytes. The fields mean the same as in `request`. A transport that
  sends the body again on a new connection starts the digest over, so it
  describes the last sending. A client cannot check this hash alone. It lets an
  auditor, or a later backend receipt, show what the backend received.
- `billing`: each billing record that the router made for the request, at most
  16. `input_tokens`, `cached_input_tokens` and `output_tokens` are the meters
  that the router sent to its usage reporter, with the same rules
  (`billing.Event.Meters`): input falls back to the total when a backend gives
  no split, and cached input is at most the input. `customer_requests` is the
  request count that the record bills (0 for a later turn of the chat harness).
  `request_id` is the ID under which the router reported the record, when it is
  short printable ASCII. A reply without usage, such as a file conversion,
  has a record with zero tokens. A tool loop bills its turns once, as one
  record. Without a usage reporter the router bills nothing and the list is
  empty.
- `billing_complete`: `false` when the receipt may lack a record: a stream
  reader that can still bill was open when the router signed (section 3), or
  the request had more than 16 records.
- `received_at` and `finished_at`: RFC 3339, UTC, milliseconds, from the router
  clock. The host can influence this clock.

No backend host name and no caller identity go into a receipt.

### 2.2 Envelope

```json
{
  "payloadType": "application/vnd.aptos.receipt.v1+json",
  "payload": "<base64 of the payload bytes>",
  "signatures": [{"keyid": "<key_id>", "sig": "<base64 Ed25519 signature>"}]
}
```

This is DSSE, the envelope of in-toto and Sigstore. The signature covers
`PAE(payloadType, payload)`. The signed bytes travel as they are, so no JSON
canonicalization is necessary. PAE keeps receipt signatures apart from other
data that the key could sign.

## 3. Streams

- `response.sha256` covers every byte that the router wrote. This includes
  `data: [DONE]` and `: ping` heartbeat frames.
- Hash chain over SSE segments. A segment is the bytes up to and including each
  `\n\n`. The last segment can be incomplete.
  - `seg_i = SHA-256(segment_i)`
  - `c_0 = SHA-256("aptos-receipt/v1 sse")`
  - `c_i = SHA-256(c_(i-1) || seg_i)`
  - The receipt holds `segments = n` and `chain = c_n`.
- Only bytes that the HTTP writer accepted go into a hash. A byte that the
  router did not write is never in a receipt.
- A cancelled or cut stream gets `end` = `client_disconnected` or
  `upstream_aborted`. Its `tail` holds `seg_i` of the last `min(n, 64)` segments.
- Prefix check by the client. Take the `m` complete segments that you received.
  Compute `c_m`. Extend it with the last `n - m` hashes of `tail`. Compare the
  result with `chain`. A match shows that the signed reply starts with exactly
  the bytes that you received.

This removes the flaw in Phala's receipts, where the receipt for a cancelled
stream matched no prefix that the client received. Our receipt never covers a
byte that the router did not write. The tail lets a client check its prefix
when bytes were lost in flight.

Limits: a client that lost more than 64 segments in flight cannot check its
prefix. Replies that are not SSE have no chain, so a cut non-stream reply cannot
be checked.

Billing of a cancelled stream. For a streaming JSON request the router asks the
backend for running usage (`continuous_usage_stats`). So it bills what a client
got even when the client leaves, as far as the backend reported it. The stream
reader makes that billing record after the reply ends, when it sees the backend
stream close. The receipt waits until that reader closes the backend
body, at most 2 seconds. A reader ends within milliseconds once the client is
gone, so the receipt normally lists the record. When the wait runs out, the
receipt has `billing_complete` = `false`, and the router logs any later record
with the receipt ID.

## 4. Delivery

| Reply | In the reply | Fetch |
|---|---|---|
| Every reply | `Aptos-Receipt-Id: <receipt_id>` header (random ID only) | yes |
| SSE stream, request sent `Aptos-Receipt: inline` | Final SSE comment frame after the last event: `: aptos-receipt <envelope JSON>` and a blank line. Only when the stream ends normally and its last event ends with a blank line, so that the frame is a segment of its own. | yes |
| Reply that is not a stream | nothing more | yes |
| Cancelled or cut stream | nothing (the connection is gone) | yes |

Reasons:

- No header and no trailer for the receipt. EHBP seals bodies only. The router
  cannot tell a sealed request from a plain one, because the shim removes the
  EHBP header. A receipt holds hashes of plaintext. A party that reads headers
  could confirm a guessed short prompt or reply. Also, most clients cannot read
  trailers (browser fetch, OpenAI SDKs).
- The final SSE frame is body, so EHBP seals it. SSE parsers ignore comment
  lines, and the router already sends `: ping` comments on tool streams. The
  frame comes after the last event, so `response.sha256` covers the whole event
  stream. It is opt-in, so current clients see no change. The opt-in header is
  not sealed. A party in the path can only add or remove a frame inside the
  sealed body, and it learns nothing from it.
- A client must use the last `: aptos-receipt` frame and verify its signature.
  A backend can put a false frame into its own output, but it cannot sign one.
- A reply that is not a stream gets no receipt in its body. A new JSON field
  would change the bytes that SDKs parse and that the hash covers.
- The router sets `Aptos-Receipt-Id` itself and replaces any value that a backend
  sends. It removes the `Aptos-Receipt` request header before it forwards a
  request.
- Sealed clients must fetch with `POST`. The EHBP middleware passes a request
  with no body through unsealed, so the reply to a `GET` is not sealed.

## 5. Retrieval

- `POST /v1/receipts` with body `{"receipt_id": "<hex>"}` and the bearer token of
  the original request. Reply 200: `{"receipt": <envelope>, "key": <key document>}`.
  Reply 404 when the ID is unknown, the receipt expired, or the token is
  different. All three get the same answer.
- `GET` or `POST /v1/receipts/key`: the key document. No token is necessary. A
  sealed client sends a `POST` with a body such as `{}`: EHBP passes a request
  with an empty body through unsealed.
- The store is in memory, one per router process. For each receipt it keeps the
  envelope (hashes and metadata) and an HMAC of the bearer token under a random
  per-process key. It never keeps the token.
- Limits: total size (default 64 MiB) and age (default 1 hour). The oldest
  receipt goes first. A restart empties the store.
- Each router replica has its own store. Fetch from the replica that served the
  request.
- The two paths go into `shim.paths` of `tinfoil-config.yml`, but not into
  `authenticated-endpoints`. The router checks the token itself, so a fetch
  needs no control-plane call.
- A receipt of a request with no bearer token is not stored.
- A refreshed OAuth access token cannot fetch the receipts of the old token.

## 6. How a client verifies a receipt

1. Verify the router attestation as today. Keep the TLS key fingerprint, the
   HPKE key and the router release digest.
2. Get the key. `ephemeral`: fetch `/v1/receipts/key` on the verified
   connection (TLS pinned, or sealed `POST`). `attested`: read the
   `receipt-signing` item of the verified v3 attestation.
3. Get the receipt: the final SSE frame (opt-in), or `POST /v1/receipts` with the
   ID from the `Aptos-Receipt-Id` header.
4. Check the DSSE signature with the key. Check that `key_id` is the SHA-256 of
   the key's SPKI DER.
5. Check `receipt_id` against the header. Check `request.sha256` against the
   bytes that you sent. Check `response.sha256` against all reply bytes before
   the receipt frame, or do the prefix check of section 3 for a cut stream.
6. Check `model` and each `release_digest` against the releases that you expect.
7. Compare the `billing` records with the per-request usage that you were
   billed. When `billing_complete` is `false`, the bill can hold a record that
   the receipt lacks.
8. Keep the receipt, the key document and the attestation for a later dispute.

The verifier in `cmd/receipt-verify` does steps 2 to 6 and prints the billing
records for step 7. It does not do step 1: it takes the TLS key fingerprint from
the client's own attestation check (for example the Tinfoil SDK or Atlas).

- `receipt-verify key -router https://<router> -tls-fp <hex> -out key.json`
  fetches the key document with a `POST`, on a connection whose certificate key
  must have that fingerprint. Normal certificate checks run too. It saves a key
  record: the key document, the TLS key fingerprint and the fetch time.
- `receipt-verify check -key key.json -receipt receipt.json -request request.body -response response.body`
  runs offline. `-key` takes a key record or a key document. `-receipt` takes an
  envelope or the whole reply of `POST /v1/receipts`. Without `-receipt`, it
  reads the inline frame at the end of `-response`. It checks the signature, the
  key ID, the request hash, and the reply hash or the prefix of a cut stream.
  `-receipt-id`, `-model` and `-release-digest` add checks against expected
  values. `-forwarded FILE` checks bytes that a backend received and names the
  backend calls that they match. It prints each backend call with its forwarded
  digest, and each billing record. Exit code 0 means that every requested check
  passed.

The verifier never takes the key from the receipt or the fetch reply. A fetch
reply that names another key fails.

## 7. Anchoring hook

`Issuer.SetOnSigned(hook)` installs a function that the issuer calls once for
each signed receipt, on the request goroutine. No hook is installed. A later
step can collect receipt digests into a Merkle root and record the root on
chain, for example next to the release registry. This work adds no on-chain
code.

## 8. Configuration

All values are environment variables in `tinfoil-config.yml`, so they are part of
the measured config:

| Variable | Default | Meaning |
|---|---|---|
| `RECEIPT_KEY_SOURCE` | `ephemeral` | `ephemeral` or `attested` |
| `RECEIPT_ATTESTED_KEY_ID` | `receipt-signing` | ID of the attested key (`attested` only) |
| `RECEIPT_ATTESTED_KEY_DIR` | `/run/tinfoil/keys` | Mount point of attested keys (`attested` only) |
| `RECEIPT_STORE_MAX_BYTES` | `67108864` | Store size limit, including an estimate of 160 bytes for each entry |
| `RECEIPT_STORE_TTL` | `1h` | Store age limit |

`tinfoil-config.yml` sets `RECEIPT_KEY_SOURCE: "ephemeral"` explicitly. The other
values keep their defaults. The router does not start when a value is invalid,
or when the `attested` key is missing or is not Ed25519.

`shim.paths` gets `/v1/receipts` and `/v1/receipts/key`.

## 9. Code

- `receipts/`: key sources, payload, DSSE envelope, the request recorder (body
  hash, reply hash, SSE chain, backend calls, billing records, the billing
  wait), the forwarded-body digest (`forward.go`), the store, the HTTP handlers
  and the client checks (`OpenReceipt`, `CheckRequest`, `CheckResponse`,
  `CheckForwarded`, `CheckSSEPrefix`, `SplitInlineReceipt`).
- `cmd/receipt-verify/`: the verifier.
- `receipts_wiring.go` and `main.go`: make the key at start, wrap the router
  handler, and put the source-offer headers on the receipt paths too.
- `manager/proxy.go` and `manager/http_client.go`: hash the forwarded body of
  each backend call (`receipts.TrackForward`, in the proxy Director and before
  `postToEnclave` sends), record each call that answered (plain proxy path with
  failover, tool loop, file conversion, token-count routes), and hold the
  receipt for a stream reader that can still bill. `manager/receipts.go` builds
  the entries and lists each billing event (`addBillingEvent`).
- `billing/events.go`: `Event.Meters`, which the usage reporter and the receipt
  share. `manager/manager.go` (`AddBillingEvent` takes the request context) and
  `toolruntime/runtime.go` (passes it): tool-loop billing reaches the receipt.
- `manager/verification_legacy.go` (one line), `manager/verification.go` and
  `manager/manager.go`: carry the verified release digest and repository to the
  enclave.
- `tinfoil-config.yml`: setting and shim paths. `go.mod`: the EHBP module, for
  the sealed-mode test only. `README.md`: a short section and one row in the
  modification table.

Tests (no network beyond loopback test servers):

- `receipts/`: normal reply, stream with and without the inline frame,
  cancelled stream (write error and client context), cut stream (backend
  abort), sealed mode with the EHBP middleware of the shim in front of the
  router, wrong key, changed reply and changed payload, fetch rules, store
  limits, attested-key loading, the segment rule against the streaming chain,
  and that the signer never prints its private key. Forwarded digests (full,
  partial, empty, sent again), backend calls in order with the cap, billing
  records with the cap, the billing wait and its bound, and the checks of the
  new fields.
- `billing/`: the meters that the reporter and the receipt share.
- `manager/`: the verified digest and the forwarded digest reach the receipt
  through the plain proxy and through `postToEnclave`. The billing meters. A
  real client that leaves a stream, and a client that leaves while the backend
  stream ends 300 ms after the proxy gave up: in both, the receipt lists the
  billing record that the stream reader made after the reply ended.
- `receipts_harness_test.go` (`-tags localharness`): the full router handler
  with a fake verified backend, streaming and not, with the forwarded digest
  and the billing record; a 502 failover that lists both replicas and bills
  once; a tool loop of three turns, chat and Responses, with three forwarded
  digests and one billing record.
- `cmd/receipt-verify/`: the checks, the forwarded check and the billing output,
  a cut-stream prefix, a forged prefix, a wrong key, and the pinned key fetch
  with a right and a wrong fingerprint.

### Overlap with open PRs

Files that this work and PR #17 both change:

| File | PR #17 | This work |
|---|---|---|
| `main.go` | two calls inside the request handler | the modification notice at the top, and the handler registration in `main()` |
| `manager/manager.go` | `Model` fields, `addModel`, `sync` | one call in `refreshEnclave`, and `AddBillingEvent` |
| `manager/verification_legacy.go` | most of `verifyWithin` | one field in the returned `Verification` |

The changed lines do not overlap. `manager/receipts_test.go` uses the
verification test fixture of `manager/verification_legacy_test.go`, which #17
also changes.

PR #18 also changes `manager/verification.go`, `manager/manager.go`, `main.go`,
`tinfoil-config.yml` and `go.mod`, in other lines.

## 10. Release

The receipts need a router release: new image, new settings, new shim paths.
Announce the release to callers that pin the router release before traffic
moves. The `attested` source needs a later router release on a newer CVM image.
That release does not change the receipt format. Newer CVM images still serve
the v2 document to a request without a nonce, so current clients keep working.

## 11. Open risks

- `ephemeral` binds the key only for the client that fetched it. Third-party
  proof needs `attested`, which needs a CVM image upgrade of the router guest.
  That upgrade is a separate project.
- Times come from the router clock, which the host can influence.
- The store is per process and per replica. A restart or a router switch loses
  the stored receipts. A caller with many requests can push older receipts out.
- A receipt lets its holder confirm a guessed short prompt or reply. Callers
  must keep receipts as private as the conversation.
- The receipt shows what the router received and sent, and which verified
  release served it. It does not prove what the backend computed. Backends sign
  nothing yet.
- A client that lost more than 64 SSE segments in flight cannot check its prefix.
- Web-search and other tool servers are not listed in `backends`.
- Opted-in streams carry one more comment frame at the end.
- Billing records repeat what the router billed. The token counts come from the
  backend's usage report, so a receipt does not prove that the backend counted
  right.
- A billing record that comes later than the 2-second wait is not in the
  receipt. The receipt then says `billing_complete` = `false`.
- The wait can delay the end of a handler by up to 2 seconds when a backend
  keeps a stream open after the client left.
