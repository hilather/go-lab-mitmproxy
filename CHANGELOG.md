# Changelog

All notable user-visible and operator-visible changes are recorded here. This file is curated; it is not a raw commit log.

## Unreleased

### Added

- None.

### Changed

- None.

### Fixed

- None.

### Removed or deprecated

- None.

## 1.7.5 - 2026-12-07

Patch after v1.7.4 from [PR #106](https://github.com/hilather/go-lab-mitmproxy/pull/106): Go toolchain go1.26.11. No behavior, API, MCP or configuration change. Notes: [docs/releases/v1.7.5.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.5/docs/releases/v1.7.5.md).

### Added

- None.

### Changed

- Go toolchain 1.26.10 → 1.26.11 (`go.mod` `toolchain`, CI `GO_VERSION` in `ci.yml` and `release.yml`, Dockerfile `golang:1.26.11-alpine`, D14 in `docs/01-architecture.md`, `docs/12-testing-strategy.md`, `docs/13-deployment.md`); go1.26.11 includes security fixes to cgo, the go command, the compiler, the linker and net/http.

### Fixed

- None.

### Removed or deprecated

- None.

## 1.7.4 - 2026-10-26

Patch after v1.7.3 from [PR #104](https://github.com/hilather/go-lab-mitmproxy/pull/104): Go toolchain go1.26.10 (GO-2026-6809). No behavior, API, MCP or configuration change. Notes: [docs/releases/v1.7.4.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.4/docs/releases/v1.7.4.md).

### Added

- None.

### Changed

- Go toolchain 1.26.9 → 1.26.10 (`go.mod` `toolchain`, CI `GO_VERSION` in `ci.yml` and `release.yml`, Dockerfile `golang:1.26.10-alpine`, D14 in `docs/01-architecture.md`, `docs/12-testing-strategy.md`, `docs/13-deployment.md`). 1.26.9 lacks the crypto/x509 fix for GO-2026-6809.

### Fixed

- None.

### Removed or deprecated

- None.

## 1.7.3 - 2026-10-19

Patch after v1.7.2 from [PR #95](https://github.com/hilather/go-lab-mitmproxy/pull/95), [#96](https://github.com/hilather/go-lab-mitmproxy/pull/96), [#97](https://github.com/hilather/go-lab-mitmproxy/pull/97), [#100](https://github.com/hilather/go-lab-mitmproxy/pull/100) and [#101](https://github.com/hilather/go-lab-mitmproxy/pull/101): Go toolchain go1.26.9 and `golang.org/x/net` v0.60.0, a 407 to CONNECT that closes the TCP connection when HTTP proxy auth is enabled, lockfile-only web development dependency bumps, and a `.dockerignore` for the image build context. The embedded SPA (`internal/web/dist`) is byte-identical. Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. Configuration stays `labmitm.dev/v1alpha1`. There are no new capability IDs, apply verbs, REST fields, MCP tools or ADRs. **D7 stands.** Notes: [docs/releases/v1.7.3.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.3/docs/releases/v1.7.3.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.3/docs/known-limitations.md).

### Added

- None.

### Changed

- Go toolchain pinned to go1.26.9 (go.mod `toolchain`, CI `GO_VERSION`, Dockerfile); 1.26.0–1.26.8 lack current stdlib security fixes (GO-2026-6603–6605, GO-2026-6607–6613 and GO-2026-6617). `golang.org/x/net` moves v0.58.0 to v0.60.0 (GO-2026-6603, GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6617); it pulls x/sync v0.23.0, x/sys v0.48.0 and x/text v0.42.0, and `go mod tidy` rewrites the go directive `go 1.26` to `go 1.26.0` (same language version).
- With opt-in HTTP proxy auth (D76), a 407 to `CONNECT` now carries `Connection: close` and the proxy closes that TCP connection; clients retry CONNECT with credentials on a new connection. This comes from Go 1.26.9 `net/http`, which no longer reuses a connection after a CONNECT it did not hijack. Absolute-form 407 is unchanged (keep-alive retry on the same connection).
- Web development dependency `source-map-js` updates from 1.2.1 to 1.2.2 (GHSA-68fv-2mgg-jv7q, high: event-loop denial of service through indexed source-map section offsets). Lockfile only; the built web assets are byte-identical.
- Web development dependency `undici` updates from 8.10.0 to 8.10.2 (via jsdom; GHSA-rfgv-xxqx-mfg5, GHSA-w293-vg96-wgc3 and GHSA-vp8m-p9jh-q5pm high, plus eight moderate or low undici advisories) and `vitest` / `@vitest/*` (including `@vitest/mocker`) from 4.1.10 to 4.1.11 (GHSA-82fw-gwwq-j7x9, moderate). Lockfile only; the built web assets are byte-identical.
- The production image build context excludes `.git`, `.github`, `docs`, and every `testdata` directory. `**/testdata` covers the root `testdata/` tree and nested corpora such as `internal/config/testdata`. `make test-container` still bind-mounts its fixtures from the host checkout.
- The image-context test evaluates `.dockerignore` with Docker's pattern matcher (`github.com/moby/patternmatcher` v0.6.1, Apache-2.0). The module is test-only and is not linked into the `labmitm` binary. Build-context patterns are unchanged.

### Fixed

- None.

### Removed or deprecated

- None.

## 1.7.2 - 2026-10-07

Patch of one Unreleased operator-UI fix and one toolchain change after v1.7.1 from [PR #91](https://github.com/hilather/go-lab-mitmproxy/pull/91) and [#92](https://github.com/hilather/go-lab-mitmproxy/pull/92): Status plan review and confirm focus restore, and the operator-console Node floor 22.22.2+ (CI 22.23.3). The UI fix is focus behaviour only, and request bodies are byte-identical; the Node change touches the build toolchain and CI, not the binary or image. Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. Configuration stays `labmitm.dev/v1alpha1`. There are no new capability IDs, apply verbs, REST fields, MCP tools or ADRs; ADR 0021 / D80 item 1 gains one sentence recording the extended `#app-main` fallback. **D7 stands.** Not in this release: focus after a failed `GET /v1/state` or plan request (stays on the page body), click-time opener capture for Configuration confirms (they still capture at `confirm()` time and reach `#app-main` through the fallback), and an optional `nativelyDisabled` / `:disabled` cleanup. Notes: [docs/releases/v1.7.2.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.2/docs/releases/v1.7.2.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.2/docs/known-limitations.md).

### Added

- None.

### Changed

- Operator-console toolchain: Node **22.22.2+** (`web/package.json` engines `>=22.22.2 <23`); CI `web` job pins Node 22.23.3. jsdom 30.0.1 requires `^22.22.2 || ^24.15.0 || >=26.0.0` and undici 8.10.0 requires `>=22.19.0`, so Node 22.14.0 produced `EBADENGINE` warnings on `npm ci` ([PR #92](https://github.com/hilather/go-lab-mitmproxy/pull/92)).

### Fixed

- Status plan review returns focus correctly: the opener is captured when you click (before the change is planned), so Escape, **Discard plan** or **Apply reviewed changes** after toggling a feature (e.g. `rules.enabled`) or submitting a Status form lands on the main content (`#app-main`) while the control is still busy instead of on the page body; confirms and the plan drawer share one fallback to `#app-main` when the opener is disabled, `aria-disabled`, gone, or the page body or root element. A backdrop click on the plan drawer or a confirm no longer drops focus to the page body. Headless Chromium checks cover Escape, Discard, Apply, form submit, drawer backdrop and confirm backdrop ([PR #91](https://github.com/hilather/go-lab-mitmproxy/pull/91)).

### Removed or deprecated

- None.

## 1.7.1 - 2026-10-05

Patch of two Unreleased operator-UI fixes after v1.7.0 from [PR #87](https://github.com/hilather/go-lab-mitmproxy/pull/87) and [#89](https://github.com/hilather/go-lab-mitmproxy/pull/89): contrast, focus and narrow/mid-width viewport polish after the #85 redesign. UI chrome and accessibility only, and request bodies are byte-identical. Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. Configuration stays `labmitm.dev/v1alpha1`. There are no new capability IDs, apply verbs, REST fields, MCP tools or ADRs. ADR 0021 / D80 is unchanged. **D7 stands.** Notes: [docs/releases/v1.7.1.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.1/docs/releases/v1.7.1.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.1/docs/known-limitations.md).

### Added

- None.

### Changed

- None.

### Fixed

- Operator UI polish after post-merge QA: white-on-danger buttons use a darker fill (#b04c4c, 5.27:1); the Clear confirm states what it deletes with and without server filters; the Reset count is labelled as a snapshot with **Refresh count**; the Filters popover takes focus when it opens; the `observability.metrics.publicPath` key no longer breaks mid-word; narrow viewports (≤720px) stack the rail and the flows list above the inspector instead of clipping; the Delete/Clear generation inputs use explicit label associations; and the page declares an inline icon so browsers stop requesting `/favicon.ico` ([PR #87](https://github.com/hilather/go-lab-mitmproxy/pull/87)).
- Operator UI mid-width follow-up: inspector title no longer collapses beside actions (`break-word` + flex basis); stack/config-grid/table/popover-grid rules move to ≤900px so ~768 viewports stop crushing; Diagnostics paths wrap in tiles; Diagnostics/Reset `<time>` tooltips carry the ISO value; disabled danger controls keep ≥4.5:1 without opacity dimming; Filters outside-click on non-focusable chrome returns focus to the trigger on the completing click; long flow-list paths ellipsize; confirm/plan-review fall back to `#app-main` when the opener is disabled or `aria-disabled` ([PR #89](https://github.com/hilather/go-lab-mitmproxy/pull/89)).

### Removed or deprecated

- None.

## 1.7.0 - 2026-10-04

Minor release after v1.6.3 (the v1.6.3 catch-up tag, `6c5729888bc1`, covers #78 and is tagged first): frontend control-plane parity and the oct03 operator UI, plus proxy, Reset and control-plane fixes from [PR #81](https://github.com/hilather/go-lab-mitmproxy/pull/81), [#84](https://github.com/hilather/go-lab-mitmproxy/pull/84), [#82](https://github.com/hilather/go-lab-mitmproxy/pull/82), [#83](https://github.com/hilather/go-lab-mitmproxy/pull/83) and [#85](https://github.com/hilather/go-lab-mitmproxy/pull/85). Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. Configuration stays `labmitm.dev/v1alpha1`. No new capability IDs or apply verbs. No fuzzer. Management stays bearer. **D7 stands.** REST request envelopes now reject unknown fields, and configured management TLS is enforced. New ADRs: [0019](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.0/docs/adr/0019-bounded-http2-response-streaming.md) (**D78**, bounded HTTP/2 response streaming), [0020](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.0/docs/adr/0020-frontend-control-plane-parity.md) (**D79**, frontend parity) and [0021](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.0/docs/adr/0021-in-page-confirms-and-plan-review.md) (**D80**, in-page confirms and plan review). Notes: [docs/releases/v1.7.0.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.0/docs/releases/v1.7.0.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.7.0/docs/known-limitations.md).

### Added

- Frontend flow resume/header-body edit/drop/replay/wait, full server filters and cursor traversal, optional store-generation preconditions, complete escaped flow detail, and selected-flow live updates.
- Configuration page for all eight live verbs, full TLS/target/store edits, candidate and operation validation, immutable plan review/apply, idempotency-aware retries, and canonical YAML/JSON export with revision/drift details.
- Diagnostics for version, capabilities, schema, health and metrics; audit limit queries and full event lookup.
- Mandatory frontend parity gate covering registry entries, apply verbs, contract review, reachable routes and passing behavioral evidence.

### Changed

- Operator UI redesigned to the approved oct03 mocks: in-page confirms and a plan-review panel/drawer replace `window.confirm` ([ADR 0021](https://github.com/hilather/go-lab-mitmproxy/blob/main/docs/adr/0021-in-page-confirms-and-plan-review.md), D80; D77 unchanged); Flows status chips (All / Paused / 2xx / 4xx / 5xx · error) and a paused-request breakpoint card with Resume as the primary action and a danger Drop, filter popover with chips, Raw JSON tab; Configuration tabs, eight operation templates and an Edit → Validate → Review plan → Apply stepper with the plan-review panel; Diagnostics tiles (liveness, readiness, version, protocols, metrics) and a filterable capabilities table; Audit split list/inspector with capability and result chips; Reset danger-filled button with an impact line (flow count and store generation from `GET /v1/status`); local times. Chrome only: no REST paths, request fields, MCP tools or capability IDs change.
- Policy: ADR 0020 (D79) makes frontend parity with operator-facing REST/MCP capabilities a project requirement. UI-PARITY-001 implements it with the browser workflows and frontend parity gate listed under **Added**. No REST paths, MCP tools, or capability IDs change.
- HTTP/2 and h2c responses forward incrementally with bounded capture. An oversized response paused on the shared HTTP/1.1 origin connection retains that connection until its unread body is consumed or closed; small paused responses still allow other streams to proceed. See [ADR 0019](https://github.com/hilather/go-lab-mitmproxy/blob/main/docs/adr/0019-bounded-http2-response-streaming.md). No new configuration, persistence, REST capabilities, or MCP tools.
- REST request envelopes reject unknown fields, including nested apply operations. Clients must remove misspelled or extra fields. Candidate-state byte-size values are coerced once by the strict configuration decoder.

### Fixed

- Operator UI: the masthead is a fixed 56px with Sign out outside the clipped chip row, long values on Status no longer break mid-word (targeted wrapping only), and danger text uses one colour.
- CI fuzz smoke uses 500,000 executions for each existing target instead of a five-second deadline, avoiding a Go coordinator deadline-propagation race that can report `context deadline exceeded` at normal completion. Coverage-guided fuzzing and existing package/job timeouts remain intact, without retries; failure artifacts include saved corpus inputs alongside logs.
- Concurrent origin HTTP/2 requests allocate stream IDs in opening-HEADERS wire order. This prevents intermittent origin `PROTOCOL_ERROR` disconnects and proxy 502 responses while retaining multiplexed request/response bodies. Already-closed origin connections still refuse new requests immediately. The unread-response RST regression synchronizes header delivery and verifies window credit before closing the body, eliminating a fixture race and preventing a false pass through body cleanup.
- Browser API errors retain field violations, remediation, retryability and current revision. Paused-flow controls refresh after live events; replay results survive list refresh; canceled waits and stale audit responses cannot overwrite newer selections. Status, Audit, Diagnostics, flow filters/wait, the flow list and Clear, flow detail, the shared live-state load, the Configuration load and Reset show those field violations and remediation instead of only the detail line. Configuration labels a `409` by its error code: only `revision_conflict` reports a runtime revision change; `idempotency_conflict` and other conflicts say what conflicted.
- Reset reports an occupied listener address as non-retryable `validation_failed` on REST and MCP, with recovery guidance. Same-port changes that overlap an active bind require a restart or an intermediate free port; failed Reset preserves listeners, state, and flows.
- REST unknown-field errors name the rejected field instead of reporting valid JSON as malformed.
- HTTP/2 responses omit empty trailer HEADERS while preserving actual trailers, including values populated after streaming the body.
- Login and Reset UI regressions await session loading and completed login, with input setup that avoids unnecessary per-character timers without relaxing test deadlines or confirmation checks.
- Management listeners honor configured TLS, require TLS 1.2 or newer, and reject plaintext when enabled. Startup validates certificate/key files before opening listeners. Operators with TLS configured must use HTTPS, including management health probes.
- Reset preflights proxy, original-destination, management, and metrics listener changes, then applies them with the new snapshot. Failed binds or invalid management TLS leave the old listeners, state, and flows intact. Existing CLI address overrides remain authoritative; accepted sessions and the Reset response can finish.
- Bearer rotation invalidates browser sessions atomically through credential generations, including a session-create request authenticated just before rotation. Failed credential reloads preserve existing sessions.
- Cached interception certificates are renewed when outside their validity interval instead of serving expired leaves; the lab CA is retained.
- HTTP/2 receive windows are enforced for connection and stream DATA, including padding, with credit restored when consumed or discarded. Invalid stream headers no longer tear down unrelated streams, and completed origin-stream bookkeeping is released after both directions finish. Stream cancellation unblocks stalled origin responses and upload readers. A normal origin reset after a complete response ends its unused upload without discarding the response. Slow-response pacing preserves bounded buffering and origin ownership.
- Resume of spilled bodies stages replacement before committing, preserving old files, flows, counters, and eviction candidates on failure. Explicit empty header/body edits remain distinct from omitted edits. Resuming an untouched truncated response preserves its unread tail.
- Status live-apply works when `crypto.randomUUID` is unavailable on a remote HTTP origin, using secure random bytes for idempotency keys. Key-generation errors restore the form controls.
- CI test pipelines propagate failures through `tee` and retain stderr in artifacts. Regression harnesses synchronize MCP recordings, HTTP/2 pool reads, SOCKS rejection completion, and UI effects; silent-reset tests accept the reset on either socket write or read while still requiring a real reset.
- Container smoke origins run on an isolated Docker network, avoiding dependence on host firewall exceptions. They signal readiness after bind/TLS setup, with bounded startup and failure diagnostics before cleanup.

### Removed or deprecated

- None.

## 1.6.3 - 2026-09-21

Patch of one Unreleased fix after v1.6.2: HTTP/2 unread buffered DATA connection-window credit on stream abort from [PR #78](https://github.com/hilather/go-lab-mitmproxy/pull/78). Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. No new capability IDs or apply verbs. No fuzzer. Management stays bearer. **D7 stands.** Notes: [docs/releases/v1.6.3.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.3/docs/releases/v1.6.3.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.3/docs/known-limitations.md).

### Added

- None.

### Changed

- None.

### Fixed

- HTTP/2 `ServeConn` / `OriginConn` now `WINDOW_UPDATE` the connection receive window for DATA that was already buffered when a stream is aborted (silent/hang RST, handler error, origin `RST_STREAM`). Those bytes were counted against the hop-by-hop window and were never `onRead`-credited; without the restore, a later POST on the same intercepted CONNECT could stall until `sessionTimeout`.

### Removed or deprecated

- None.

## 1.6.2 - 2026-09-14

Patch of two Unreleased fixes after v1.6.1: HTTP/2 CONTINUATION `END_STREAM` from [PR #75](https://github.com/hilather/go-lab-mitmproxy/pull/75); HTTP/2 post-RST receive-window credit from [PR #76](https://github.com/hilather/go-lab-mitmproxy/pull/76). Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. No new capability IDs or apply verbs. No fuzzer. Management stays bearer. **D7 stands.** Notes: [docs/releases/v1.6.2.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.2/docs/releases/v1.6.2.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.2/docs/known-limitations.md).

### Added

- None.

### Changed

- None.

### Fixed

- HTTP/2 `writeHeaderBlock` now sets `END_STREAM` on the opening `HEADERS` when the HPACK block spans `CONTINUATION` frames. CONTINUATION cannot carry `END_STREAM`, so a GET (or empty-body / trailer) block larger than 16KiB used to leave the stream open and stall the peer until `sessionTimeout`.
- HTTP/2 `ServeConn` now `WINDOW_UPDATE`s the connection receive window for DATA that arrives after RST / forget. Those bytes still count against the hop-by-hop window (RFC 9113 §6.9); without the credit, a later POST on the same intercepted CONNECT could stall until `sessionTimeout`.

### Removed or deprecated

- None.

## 1.6.1 - 2026-09-07

Patch of three Unreleased fixes after v1.6.0: Status `replaceTLS` OCC from [PR #73](https://github.com/hilather/go-lab-mitmproxy/pull/73); origin-h2 early-response upload from [PR #72](https://github.com/hilather/go-lab-mitmproxy/pull/72); HTTP/2 RST window from [PR #74](https://github.com/hilather/go-lab-mitmproxy/pull/74). Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. No new capability IDs or apply verbs. No fuzzer. Management stays bearer. **D7 stands.** Notes: [docs/releases/v1.6.1.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.1/docs/releases/v1.6.1.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.1/docs/known-limitations.md).

### Added

- None.

### Changed

- None.

### Fixed

- Status `replaceTLS` now copies hidden `hosts` / `ca` / `upstream` from the same `GET /v1/state` snapshot as `expectedRevision`. The form used to stamp a fresh revision onto a stale full subtree, so a concurrent REST/MCP TLS edit was silently reverted (and generate-mode CA could rotate again) when the operator only changed intercept or ports.
- Origin-h2 intercept no longer truncates a POST/gRPC upload when the origin responds before the client sends `END_STREAM`. `http2x.ServeConn` used to close the inner request body (and drop later DATA) as soon as the stream handler returned, so `OriginConn.writeRequestBody` saw a premature EOF.
- HTTP/2 `outFlow.take` no longer re-opens a forgotten stream after RST. That used to spend the hop-by-hop connection send window on DATA the peer would not credit, so a later stream on the same intercepted CONNECT (or origin-h2 TCP) could stall until `sessionTimeout`.

### Removed or deprecated

- None.

## 1.6.0 - 2026-08-30

Operator SPA live-apply from [PR #70](https://github.com/hilather/go-lab-mitmproxy/pull/70): Status panels for `replaceTLS`, `replaceHTTPAuth`, `replaceRules`, `replaceAdmission`, and nested `replaceCompat`; compact `status.features` `httpAuth` badge plus Reset-required 1.2 flags; ADR [0018](https://github.com/hilather/go-lab-mitmproxy/blob/main/docs/adr/0018-status-ui-enabled-apply.md) D77 gated `ui.enabled` off-confirm; live intercept chip from `GET /v1/state` `canonical.spec.tls.ports`; Frames tab `drop`/`block` badges. Origin-h2 `OriginConn` DATA + trailer completeness from [PR #69](https://github.com/hilather/go-lab-mitmproxy/pull/69). Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. No new capability IDs or apply verbs. No fuzzer. Management stays bearer. **D7 stands.** Notes: [docs/releases/v1.6.0.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.0/docs/releases/v1.6.0.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.6.0/docs/known-limitations.md).

### Added

- Operator Status live-apply panels for `replaceTLS`, `replaceHTTPAuth` (407 file-ref users), `replaceRules`, `replaceAdmission`, and nested `replaceCompat` `{ compat: { flowREST } }`.
- Status compact `status.features` panel: `httpAuth` badge plus Reset-required 1.2 flags as muted text (one catalog `Reset required` link).
- Status gated `ui.enabled` off-confirm (D77 / ADR 0018). Recovery is REST/MCP.
- Header intercept-ports chip from live `GET /v1/state` `canonical.spec.tls.ports` (not hardcoded `:443 intercept only`).
- Inspector Frames tab badges `drop` / `block` from GET-by-id `frames[].action`.

### Changed

- None.

### Fixed

- Origin h2 (`protocols.http2.origin`) now forwards inner POST/PUT/PATCH/gRPC request DATA. `http2x.OriginConn` treated `ContentLength == 0` as no body, so reconstructed inner streams (h2 often omits content-length) sent HEADERS with END_STREAM and dropped the payload.
- Origin-h2 `http2x.OriginConn` now surfaces trailing HEADERS on `Response.Trailer` (and skips 1xx informational HEADERS). Live intercept with `protocols.http2.origin` forwards gRPC `grpc-status` / other response trailers to the inner client and stores them on the flow instead of dropping the second HEADERS block.

### Removed or deprecated

- None.

## 1.5.0 - 2026-08-29

Operator SPA chrome from [PR #67](https://github.com/hilather/go-lab-mitmproxy/pull/67): split-pane Flows inspector plus leftover Login / Status / Audit / Reset page bodies. Same data-plane as v1.4.0. Catalog stays 31 `/v1` rows. `features.get` stays 11. MCP stays 2026-07-28. No new ADR, apply verb, or metric. No fuzzer. Management stays bearer. **D7 stands.** Notes: [docs/releases/v1.5.0.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.5.0/docs/releases/v1.5.0.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.5.0/docs/known-limitations.md).

### Added

- None.

### Changed

- Operator Flows inspector is a split pane: the live list stays mounted while selection on `/` and `/flows/:id` drives Request / Response / TLS. Completed raw CONNECT is a tunnel-not-decrypt summary (`why not decrypted: port not in tls.ports:[443]`), not empty HTTP panes. Handshake-failure CONNECT stays an error. Dark chrome (IBM Plex OFL-1.1, `#0b0c0e` / `#6ea8d1` / `#c4a35a`) with header chips **live** and **:443 intercept only** (overlay/default copy). Shell restyle: primary nav is a sidenav (Sign out is not new). Status / Audit / Reset / Login page bodies share that chrome; tunnel-not-decrypt stays a flow chip. SSE also refreshes on already-emitted `flow.deleted`. Selection clears to `/` when the selected id is gone. SPA only; no fuzzer/repeater; captured HTML stays escaped text.

### Fixed

- None.

### Removed or deprecated

- None.

## 1.4.0 - 2026-08-28

QA knobs from issue #52: block modes (ADR [0014](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0014-qa-block-modes.md) D69), WebSocket frame rules (ADR [0015](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0015-websocket-frame-rules.md) D72–D74), throttle (ADR [0016](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0016-rules-throttle-action.md) D75), and opt-in HTTP 407 (ADR [0017](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0017-http-proxy-407.md) D76). Catalog stays 31 `/v1` rows. Data-plane 407 is default-off. `inspectFrames` stays Reset-only. Management stays bearer. **D7 stands.** Notes: [docs/releases/v1.4.0.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/releases/v1.4.0.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/known-limitations.md).

### Added

- QA block modes as additive `spec.rules` actions ([ADR 0014](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0014-qa-block-modes.md) D69): `silent` (TCP RST/FIN or HTTP/2 RST_STREAM `CANCEL`), `hang` (required `hang.timeout` 1s–30s, then silent close), and `redirect` (301/302/303/307/308 + required `Location`). Issue #52 `http_status` is the existing `status` type (no alias). Catalog does not grow. Live apply stays `replaceRules`.
- WebSocket frame rules (`phase: websocket`, actions `drop` / `block`) after inspect `101` / inner D63 `:status=200` ([ADR 0015](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0015-websocket-frame-rules.md) D72–D74). Live path is existing `replaceRules` (and `setFeature rules.enabled` for the master switch). `inspectFrames` stays Reset-only. Catalog stays 31 `/v1` rows. GET-by-id `frames[].action` (`drop` / `block`; omitted when forwarded). `labmitm_rule_hits_total{action="block"}` is a new token; websocket `drop` reuses `{action="drop"}`. `labmitm_ws_frames_total` still counts forwarded frames only.
- `action.type: throttle` with `action.bytesPerSecond` (256 B/s–64 MiB/s, IEC YAML) paces the winning request or response **body** after headers go out. Live via existing `replaceRules`. Catalog stays 31 `/v1` rows. ADR [0016](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0016-rules-throttle-action.md) (D75).
- Opt-in HTTP proxy 407 on `listeners.proxy` ([ADR 0017](https://github.com/hilather/go-lab-mitmproxy/blob/v1.4.0/docs/adr/0017-http-proxy-407.md) D76). Schema `spec.proxy.httpAuth` (default `enabled: false`). Live apply verb `replaceHTTPAuth` (8th `KnownOp`) via `changes.plan` / `changes.apply`. No new capability ID; catalog stays 31; `features.get` stays 11. Compact `status.features.httpAuth` (K10 reopen). Basic `Proxy-Authenticate` / `Proxy-Authorization` on HTTP/1.1 CONNECT and absolute-form, plus client-facing h2c GET and RFC 9113 CONNECT. 407 via `ResponseWriter` before Hijack with `Content-Length`. Orig-dest, inner intercept, Replay, SOCKS, and h2c Extended CONNECT are out. Overlay stays flags-off. Management stays bearer (D6).

### Changed

- Canonical JSON of any non-empty `rules.items` list grows three empty match keys (`opcode`, `direction`, `payloadContains`). Empty `spec: {}` revision stays stable.
- Response-phase hits on HTTP/1.1 `101` and inner D63 `:status=200` remain `late_skip`. That is no longer the only post-101 rule story: `phase: websocket` may match inspected frames when `inspectFrames` is on.

### Fixed

- D75 HTTP/1.1 response throttle now Flushes after `WriteHeader` so the status line and headers leave net/http bufio immediately. Time-to-first-header is ≪ body time on the default hop (issue [#63](https://github.com/hilather/go-lab-mitmproxy/issues/63)). A 4 KiB body at 1 KiB/s no longer looks like a 4s `delay`.
- Request-phase `silent` / `hang` on an intercept hop now stamp the capture like `innerFlow` (`intercepted: true`, absolute https URL, TLS filled). Wire RST / CANCEL was already correct (issue [#64](https://github.com/hilather/go-lab-mitmproxy/issues/64)).

### Removed or deprecated

- None.

## 1.3.0 - 2026-08-28

Live hop/protocol feature gates (ADR [0013](https://github.com/hilather/go-lab-mitmproxy/blob/v1.3.0/docs/adr/0013-live-protocol-feature-gates.md) D51' + D22 carve). Empty `spec: {}` hop behavior stays 1.0. Native catalog is 31 `/v1` rows. **D7 stands.** Notes: [docs/releases/v1.3.0.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.3.0/docs/releases/v1.3.0.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.3.0/docs/known-limitations.md).

### Added

- Live `setFeature` / `replaceCompat` plan/apply verbs for hop/accept flags: `protocols.http2`, `protocols.websocket`, `protocols.connect`, `protocols.absoluteForm`, `listeners.proxy.acceptSOCKS5`/`acceptSOCKS4`, `compat.flowREST` (enabled via `setFeature`; enabled **and** `pathPrefix` via `replaceCompat`), `rules.enabled` (items unchanged), `ui.enabled`. Apply swaps the snapshot without Reset and without wiping the flow inbox. Plan warns `live_next_connection`. `listeners.originalDestination` is `validation_failed` (edit bootstrap YAML and Reset). `tls.intercept` is `validation_failed` (use `replaceTLS`).
- `features.get` capability (`GET /v1/features`, MCP `mitm_features_list`, resource `labmitm://features`, `mitm.read`). Inserted after `status.get` (`TableRowCount` 31). Returns the 11-row derived hop/protocol catalog. Compact `status.features` five 1.1 booleans stay on `status.get`; the catalog is not nested there. Mutation stays `changes.plan` / `changes.apply`.
- Status page lists the derived feature catalog. Administrators toggle live `setFeature` hop/accept rows via `POST /v1/changes:apply`. `ui.enabled` is read-only on Status (REST/MCP or bootstrap YAML). Reset-only rows link to `/reset`. Viewers see on/off badges only.
- QA bootstrap [examples/qa-websocket-off.yaml](https://github.com/hilather/go-lab-mitmproxy/blob/v1.3.0/examples/qa-websocket-off.yaml) with `protocols.websocket.enabled: false` (fail-closed 403; `labmitm validate`).
- Additive nested hop gates `spec.protocols.websocket.enabled`, `spec.protocols.connect.enabled`, and `spec.protocols.absoluteForm.enabled` (objects, not bare bools; [ADR 0013](https://github.com/hilather/go-lab-mitmproxy/blob/v1.3.0/docs/adr/0013-live-protocol-feature-gates.md) D22 carve). Omitted maps materialize **true** at decode so empty `spec: {}` hop behavior stays 1.0. Canonicalize of empty spec grows those three `enabled: true` objects (plus existing `websocket.inspectFrames: false`). Unknown nested keys (`protocols.http3`, extra gate fields) fail closed. `WebSocketSpec.Enabled` is additive beside `inspectFrames`. Disabled gates 403 `forbidden` before rules/Dial (websocket on both absolute-form and orig-dest HTTP; CONNECT after orig-dest D57 before Hijack; absolute-form only on `serveAbsolute`). Inner HTTP/1.1 websocket 403 keeps the CONNECT. Metric reasons `websocket`, `connect`, `absolute_form`.

### Changed

- Operator residual records the D51' live hop/accept vs Reset bind split. Overlay comments no longer claim catalog stays 30 or that 1.1 hop/accept flags are Reset-only. Compat flow REST enable is live `setFeature` / `replaceCompat`.

### Fixed

- Replay of a captured flow Dials the origin port from the stored URL when `Host` is hostname-only (intercept stores `host=127.0.0.1` and `url=https://127.0.0.1:18443/ok`). Non-default-port HTTP and HTTPS lab origins no longer fail with `upstream request failed` after defaulting to `:80` / `:443`.
- HTTPS `proxy.Replay` now closes the one-shot origin TLS connection after the response body is drained (HTTP/1.1 Transport and 1.2 `NewOriginTransport` h2). Repeated inspector/REST/MCP HTTPS replays no longer leak idle FDs or persistConns per call.
- AGENTS.md and the numbered pack no longer concatenate 1.1/1.2 keep-both leftovers (D48 remainder, live `protocols.http2.origin` replay, SOCKS BIND/UDP/user-pass). `make test-docs` rejects stale “later PR” / duplicate table-row invariants.

### Removed or deprecated

- None.

## 1.2.0 - 2026-08-24

1.2 protocol expansion (ADR [0012](https://github.com/hilather/go-lab-mitmproxy/blob/v1.2.0/docs/adr/0012-protocol-expansion-12.md) D58–D68). Additive `labmitm.dev/v1alpha1` flags, default **off**, bootstrap + **Reset-only** (D51). Empty `spec: {}` remains a 1.0 process. Overlay [examples/labmitm.yaml](https://github.com/hilather/go-lab-mitmproxy/blob/v1.2.0/examples/labmitm.yaml) stays flags-off. Catalog stays 30 `/v1` rows. No new capability IDs. **D7 stands.** Notes: [docs/releases/v1.2.0.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.2.0/docs/releases/v1.2.0.md). Operator residual: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.2.0/docs/known-limitations.md).

### Added

- SOCKS5/4 BIND behind `listeners.proxy.acceptBind` (D58). Listen on the SOCKS control `LocalAddr()` IP only, never `:0` / `0.0.0.0` / `::`. Unspecified DST (`0.0.0.0:0` / `[::]:0`) is rejected (no Listen). Two-reply raw tunnel (`SOCKS.Command="bind"`, `intercepted=false`). 1.1 `acceptSOCKS5` stays CONNECT-only; flag-off BIND stays `05 07` / SOCKS4 `91`. Hairpin includes live BIND listen ports.
- SOCKS5 UDP ASSOCIATE behind `listeners.proxy.acceptUDPAssociate` (D59). Relay binds the control IP. Unspecified ASSOCIATE DST is legal. First client datagram pins the client UDP source; domain dests LookupIP once then pin; FRAG ≠ 0 dropped; inbound origin floods capped. `acceptSOCKS5` on + UDP off still `05 07`. No orig-dest UDP, no QUIC.
- SOCKS5 username/password behind `listeners.proxy.acceptUserPass` + `userPass.users[]` file refs (D60). Fail-closed RFC 1929 (no NO AUTH fallback). GSSAPI (`0x01`) is never selected. Digests are a snapshot side table, not Canonical, not export. HTTP hop stays unauthenticated (no `Proxy-Authorization`). Management stays bearer (D6).
- Client-facing h2c on PRI leftover when `protocols.http2.clientCleartext` (D61). Flag-off PRI still hard-closes before `gate.acquire`. Flag-on Hijack (no Write) → `http2x.ServeConn` PrefaceTail (do not re-read the 24-byte preface). Regular h2c GET/POST allowed. `:scheme=https` 400. `http.Server` stays HTTP/1.1-only.
- RFC 9113 §8.5 CONNECT on client-facing h2c (D62). Each CONNECT stream is one origin TCP. No HTTP/1.1 200. Handshake failure RSTs (D20); no DATA tunnel. Orig-dest tagged CONNECT stays 400 (D57). Nested inner CONNECT without `:protocol` still RST, **no flow**.
- RFC 8441 Extended CONNECT websocket (`protocols.http2.extendedConnect`, D63). Inner and client-facing `:protocol=websocket` reuse `internal/wsx`. Success is inner `:status=200`. Other `:protocol` values RST, no flow. Illegal h2 `Upgrade: websocket` still RST, no flow.
- Origin HTTP/2 multiplex when `protocols.http2.origin` **and** the inner leaf negotiated `h2` (D64). One CONNECT = one origin TCP. Flag-off keeps D32/D44 h2→h1 transcode. Replay follows the **live** origin flag (off → HTTP/1.1 origin-form with leading-`:` stripped).
- Origin `PUSH_PROMISE` capture-only (`protocols.http2.capturePush`, D65). Inner `EnablePush` stays 0. Promised streams are stored as flows and are **not** forwarded or replayable. Flag-off RSTs the promised id toward origin. Inspector shows parent/promised ids. `labmitm_h2_push_captured_total{result}`.
- Best-effort gRPC protobuf decode (`protocols.http2.grpcDecode`, D66). In-tree length-prefix + protobuf wire tree; no `google.golang.org/protobuf`. Fail-open. grpc-web stays **opaque** (content-type recorded, payload not parsed). REST/MCP `grpc` on GET-by-id; list omits `messages`. Inspector gRPC tab. `labmitm_grpc_decode_total{result}`.
- WebSocket frame inspect (`protocols.websocket.inspectFrames`, D67). Flag-off stays 101 + copy. Flag-on captures RFC 6455 frames under existing store caps (`maxBodyBytes`, 4096 frames, `{ULID}-ws.body` spill). REST/MCP `websocket` on GET-by-id; list omits `frames`. Inspector Frames tab. `labmitm_ws_frames_total{opcode}`.
- ADR [0012](https://github.com/hilather/go-lab-mitmproxy/blob/v1.2.0/docs/adr/0012-protocol-expansion-12.md) records D58–D68.

### Changed

- README and START-HERE: family-style product page with header art, YAML bootstrap walkthrough, and REST/MCP state-loading quick start. Architecture pack, ADRs, and the program board stay linked from the documentation map. GitHub About/topics describe the appliance.

### Fixed

- None.

### Removed or deprecated

- None.

## 1.1.1 - 2026-08-23

Closeout of the tagged 1.1 appliance (overlay lab-readiness, onboarding docs, GA board, D18 wording). Notes: [docs/releases/v1.1.1.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.1/docs/releases/v1.1.1.md).

### Added

- None.

### Changed

- Overlay `allowHosts` uses compose DNS names `control` and `taclab` instead of MCP catalog names `labldap` and `labtacacs`.
- README, START-HERE, and docs/14 hygiene for the v1.1.0 tree: collapsed duplicate Status, repaired Build-and-test fence, vendor+local-build compose fragment, and lab rollout resequenced so smoke is after MCP.
- Program board and v1.1.0 notes now record verified tag CI and close GA-001 + SWAP-001; GHCR digest remains unpublished.
- LabMITM is composed in mcp-integration-lab: drop follow-on wording. Lab pin is vendor tag **v1.1.0** + `labmitm:local` (not a GHCR digest). A later appliance tag will align vendored `examples/` with the lab-owned copy; do not bump the lab pin off **v1.1.0** for comments. Catalog id remains **`labmitm`** (D18).

### Fixed

- None.

### Removed or deprecated

- None.

## 1.1.0 - 2026-08-19

First Git tag. Untagged 1.0 appliance: `0ee238b`. Notes: [docs/releases/v1.1.0.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/docs/releases/v1.1.0.md).

### Added

- Flow-inspector shows 1.1 capture metadata: protocol badge, HTTP/2 stream id, request/response trailers tab, SOCKS dest, and original dest. No attack UX.
- HTTP/2 inner intercept when `protocols.http2.enabled` and the leaf ALPN is `h2`: `innerHTTP` runs `http2x.ServeClient`; `roundTripInnerH2` returns resp/trailers to the codec (D53). One flow per stream with `HTTP2.StreamID`. Rules match `:path`/`:method`/`:authority`. Inner CONNECT / Extended CONNECT / websocket Upgrade is RST `PROTOCOL_ERROR` with no flow (D48). A per-stream 502 does not GOAWAY or close CONNECT. Request-phase `WaitPaused` is outside the origin mutex (D37). Origin ALPN is still `http/1.1` (leading-`:` names stripped). Flag-off / inner `http/1.1` `PRI` stays `http2_inner`. **D7 stands.** Concurrent streams serialize on one HTTP/1.1 origin TCP (`MaxConnsPerHost: 1`; mutex covers `RoundTrip` and full body drain). Replay strips leading-`:` names. h2→h1 request trailers dropped (`labmitm_h2_trailer_dropped_total`).
- Opt-in SOCKS5 CONNECT (optional SOCKS4/4a) multiplexed on `listeners.proxy` when `acceptSOCKS5`/`acceptSOCKS4` are true (D29). NO AUTH only; peeked `0x05`/`0x04` replayed; `gate.acquire` after a valid CONNECT request and before Dial; hairpin and IMDS deny do not Dial; success BND is `0.0.0.0:0` or `::` port 0; intercept uses `serveInterceptConn` (no HTTP 200). Flags off keep 1.0 SOCKS-close. Metric `labmitm_socks_sessions_total`. **D7 stands.**
- Linux original-destination listener (`spec.listeners.originalDestination`, default off): REDIRECT + `SO_ORIGINAL_DST` on a separate bind (empty address → `127.0.0.1:8890`). Dest-IP Dial only (D57); tagged `CONNECT` is 400; origin-form on `:8888` stays 400. Ready bit `OrigDestOff` keeps 1.0 processes ready. Default image USER/caps unchanged; iptables is sidecar/host only. Publishing `8890` is not transparent (D50). Overlay: [examples/compose.originaldest.yaml](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/examples/compose.originaldest.yaml). **D7 stands.**
- LabMITM compat flow REST (mitmproxy-inspired subset): opt-in `GET/DELETE /compat/flows`, `GET/DELETE /compat/flows/{id}`, `POST /compat/flows/{id}/replay`, raw `content/request|response`. After-auth mappers over `internal/app`; native catalog stays 30 `/v1` rows; no new MCP tools. List is a JSON array of the newest 200 with `X-LabMITM-Truncated: true` when more exist. Disabled prefix is `404` `not_found` (SPA cannot swallow it). Same bearer; `Authorization: Basic` is 401 Bearer; cookie mutations require CSRF. Contract: [examples/compat/flow-rest-contract.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/examples/compat/flow-rest-contract.md). **Not** mitmproxy 11 compatible.
- HTTP/2 codec (`internal/http2x`) over `golang.org/x/net/http2` (ADR [0009](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/docs/adr/0009-http2-via-http2x.md) / D28). Stream API + `ServeClient`; origin pool never Dials (`DialTLS` nil, second open `refuses redial`). Handshake `NextProtos` come from the session snapshot (D46). **D7 stands.**
- 1.1 operator residuals: [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/docs/known-limitations.md) records HTTP/3 still out, no Python VM, no TPROXY in the appliance, no reverse-proxy, Linux-only orig-dest, compat subset, Reset-only flags, and D50 topologies. **1.0 defaults remain the process defaults.** `make test-container` never requires `NET_ADMIN`; optional `make test-container-originaldest` skips live REDIRECT without it.
- 1.1 foundation (types only): ADRs [0008](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/docs/adr/0008-additive-v1alpha1-11.md)–[0011](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/docs/adr/0011-optional-compat-flow-rest.md). Additive `v1alpha1` fields `acceptSOCKS5`/`acceptSOCKS4`, `listeners.originalDestination`, `protocols.http2`, `compat.flowREST`, `maxConcurrentStreams`, `match.protocol` default **off**. Flow metadata (`via`, `http2.streamId`, `socks`, `originalDest`, trailers) and `GET /v1/status` `features` land so UI can stub later. `capabilities.CompatBindings()` is a side table; catalog stays 30 `/v1` rows. HTTP CONNECT uses extracted `serveInterceptConn`. Flags are Reset-only. **D7 stands.**

### Changed

- Proxy accept mux (D42): Accept never peeks. A per-connection goroutine peeks one byte under `headerTimeout` and SOCKS-closes `0x04`/`0x05` when `acceptSOCKS5`/`acceptSOCKS4` are off. Flags on serve SOCKS CONNECT on the same listener. `chanListener` hands HTTP (including `PRI`) to `http.Server`. Shutdown is stop accept → `chanListener.Close` → `http.Server.Shutdown` → hijack drain.

### Fixed

- SOCKS error replies (`admission`, IMDS/hairpin deny, dial fail) check the write result so golangci-lint `errcheck` stays clean.
- Orig-dest compose overlay skips UID 65532 on OUTPUT REDIRECT (dest-IP Dial must not hairpin to `:8890`) and mounts a bearer bootstrap (`testdata/container/originaldest.yaml`) so `--management-listen=:8088` can bind. Ready `OrigDestOff` is re-read from the live snapshot so Reset-to-enable-without-bind is unready.

### Removed or deprecated

- None.

## 1.0.0-rc.1 (untagged notes)

The HTTP/1.1 appliance that landed on `main` before 1.1. No Git tag was pushed for that tree. Notes: [docs/releases/v1.0.0-rc.1.md](https://github.com/hilather/go-lab-mitmproxy/blob/v1.1.0/docs/releases/v1.0.0-rc.1.md).

### Added

- Repository foundation: Apache-2.0 license, Go 1.26 module `github.com/hilather/go-lab-mitmproxy`, stub `labmitm` CLI (`version` / `help` only), Makefile, fail-closed CI (format, lint, unit, docs), and the LabMITM 1.0 design pack (`docs/01`–`14` + ADRs 0001–0007).
- Fail-closed `labmitm.dev/v1alpha1` loader (`internal/config`) with `KnownFields(true)`, reserved-name reject, loopback defaults (`127.0.0.1:8888` / `127.0.0.1:8088`), `labmitm validate` / `canonicalize`, published JSON Schema, and `make test-config-compat`.
- HTTP/1.1 forward proxy (`internal/proxy`): absolute-form GET/POST, CONNECT Hijack + raw tunnel, peekListener SOCKS reject, HTTP/2 preface close, resolve-then-guard (name→IMDS / name→link-local), hop-by-hop strip, WebSocket 101 copy, `HTTP_PROXY` ignored. `labmitm serve` binds the proxy; management REST requires a bearer verifier.
- In-process lab CA and HTTPS intercept (`internal/tlsmitm`): `ca.mode` generate (ECDSA P-256) or files, per-host leaf mint (SAN=SNI, LRU 256), ALPN `http/1.1` only, default intercept ports `{443}`. Handshake failure stores `Error=tls_handshake` / `upstream_tls` and does not fall back to a blind tunnel. Private keys are never logged. `GET /v1/ca` returns the PEM certificate only.
- Bounded ULID flow store (`internal/store`): stacked `maxFlows`/`maxBytes`/`maxBodyBytes`, `fullPolicy` reject or evict_oldest, Wait, Wipe/ResetTo epoch, optional spill, Pause/Resume/Drop/WaitPaused breakpoint primitives. Proxy inserts completed flows (with `TLSInfo` when intercept ran). Store-full still forwards. Process shutdown wipes spill.
- Deterministic first-match rules (`internal/rules`, default-off): `delay` / `drop` / `status` / `header` / `body` / `breakpoint`. Match AND of host (exact or `*.suffix`), pathPrefix, pathExact, method, header. Proxy request/response hooks; capture-only tee vs mutating buffer-to-`maxBodyBytes` (fail-closed `body_skipped`). Breakpoint uses `WaitPaused` with a session ctx timeout (continue unmodified on timeout). No compiler, no randomness.
- HTTP-less `app.Service` (`internal/app`): immutable snapshot (`internal/snapshot`), the only compiler (`internal/compiler` — rules engine + CA handle), plan/apply/reset/export, idempotency LRU (256), audit ring + redact (`internal/audit`; never log `BEGIN PRIVATE`). Reset rereads bootstrap YAML, wipes flows, and rotates generate-mode CA. Live apply: `replaceRules` / `replaceTLS` / `replaceAdmission` / `replaceTargets` / `replaceStoreCaps`. Proxy sessions load the snapshot once per request / CONNECT.
- Native REST `/v1` (`internal/control/rest`) over the capability registry (`internal/capabilities`): `application/problem+json`, HMAC list cursors, flow list/get/delete/wait/resume/drop/replay, `GET /v1/ca` cert-only, state plan/apply/reset. Management bind requires bearer with ≥1 usable token (or `--management-listen=off`). Generated `api/capabilities/v1.json` and `api/openapi/v1.json` (`make generate` / `verify-generated`). `proxy.Replay` Dials the origin, ignores `HTTP_PROXY`, and never hairpins the proxy listener.
- Streamable HTTP MCP (`internal/control/mcp`): official SDK v1.7.0, protocol `2026-07-28`, `POST /mcp` (`Stateless: true`), frozen `mitm_*` tools and `labmitm://` resources, URI-only `subscriptions/listen` on `labmitm://flows`, bearer-only (no Basic). `labmitm mcp-stdio --config … --token-file …` (token file required). `allowLegacyClients` default false; listen stays pinned. `make test-parity` and generated `api/mcp/v1.json`.
- Observability (`internal/observability`): hand-rolled OpenMetrics (no `github.com/prometheus/*`), slog JSON events, live/ready probes. Ready = proxy bound + store initialized + (management bound or `--management-listen=off`) + CA compiled if `tls.intercept`. Metrics listen default `127.0.0.1:9090` (empty disables); `publicPath: true` exposes authenticated `GET /v1/metrics`. `labmitm healthcheck --url=http://127.0.0.1:8088/v1/health/ready`. Generated `api/metrics/v1alpha1.json`.
- Lab static bearer (`internal/auth`): SHA-256 digest compare, file refs only, tokens ≥256 bits, no HTTP Basic. REST cookie `labmitm_session` (`HttpOnly`, `SameSite=Lax`, max 64) plus CSRF header `X-LabMITM-CSRF`. Origin allowlist (missing Origin allowed). Unauthenticated `GET /v1/flows` is 401 with `WWW-Authenticate: Bearer realm="labmitm"`. Token files reread on reset/apply; failed reread keeps the live verifier and sessions. Audit records `actorId`. Image fixture `testdata/container/` is `mode: bearer` (not `dev-loopback-unauth`).
- Hardened image (`Dockerfile`): `golang:1.26.6-alpine` → `scratch`, numeric `USER 65532:65532`, no shell, no Node stage, copies `/etc/ssl/certs/ca-certificates.crt` so `x509.SystemCertPool()` is non-empty. Exec-form `HEALTHCHECK` against `GET /v1/health/ready`. `EXPOSE 8888/tcp 8088/tcp`. Compose smoke [`examples/compose.smoke.yaml`](https://github.com/hilather/go-lab-mitmproxy/blob/main/examples/compose.smoke.yaml) is read-only, `cap_drop: ALL`, `no-new-privileges`, tmpfs `/tmp`, token mount. `make test-container` / CI `container-test` assert the contract (system CA bundle, HTTPS intercept fixture, authenticated `GET /v1/flows`). `serve` flags: `--proxy-listen`, `--management-listen ADDR|off`, `--shutdown-timeout` (default 5s), `--pid-file`. No `serve --token-file`.
- Embedded flow-inspector SPA (`web/` + `internal/web` `go:embed`): React/TS + Vite (Node **22.14.0**), login via bearer (`POST /v1/session`; no Basic), HttpOnly `labmitm_session` + in-memory `X-LabMITM-CSRF`, flow list, flow detail (headers / textual or hex body / TLS / download), status (`ca.spkiSha256` + cert-only CA download), scoped audit, gated reset. Live update is `EventSource` `GET /v1/events/stream` with a 3s `GET /v1/flows` poll fallback. Captured HTML is escaped text. `spec.ui.enabled: false` 404s `/` and keeps REST/MCP. No fuzzer, repeater, exploit, SSL-strip, or Relay. `make web-test` / `make web-build`.
- GA-001: committed fuzz corpora (config, HTTP request line/headers, buildinfo), `internal/perf` soak (accept N flows, Wait, Wipe; CI default N=8; local lab target 100 flows/s for 30s), [docs/known-limitations.md](https://github.com/hilather/go-lab-mitmproxy/blob/main/docs/known-limitations.md), [docs/releases/v1.0.0-rc.1.md](https://github.com/hilather/go-lab-mitmproxy/blob/main/docs/releases/v1.0.0-rc.1.md), `scripts/checkchangelog`, Release workflow `tag-gate`. Tag only on green required CI.
- Integration-lab overlay (SWAP-001): full file-level BOM in [docs/14-integration-lab.md](https://github.com/hilather/go-lab-mitmproxy/blob/main/docs/14-integration-lab.md); `examples/labmitm.yaml` (published binds `:8888`/`:8088`, `allowLegacyClients: true`, recommended `allowHosts`); `examples/mcpjungle/servers/labmitm.json` + `groups/integration.json` (`LABMITM_TOKEN`, append `labmitm`); `examples/labinfo/services-labmitm.yaml` (catalog id `labmitm`). Bind-mounted `labmitm-token` must be **0o644** (UID 65532). Compose-in is a follow-on lab PR (D18). Do not claim the lab already runs LabMITM.

### Changed

- None.

### Fixed

- Intercepted CONNECT treats inner `Upgrade: websocket` + `101` as a bidirectional copy (same 1.0 contract as cleartext). Inner `RoundTrip` failure writes `502` and closes both TLS sides instead of leaving the client waiting.
- Replay hairpin reject covers unspecified proxy binds (`:8888`, `0.0.0.0`, `::`) so a lab-overlay replay cannot Dial the unauthenticated data plane on the listen port.
- Flow body downloads (`GET /v1/flows/{id}/request|response`) no longer reflect captured `Content-Type`. They are `application/octet-stream` with `Content-Disposition: attachment` and `Content-Security-Policy: default-src 'none'`. The inspector fetches a blob instead of navigating the operator document to captured HTML.

### Removed or deprecated

- None.
