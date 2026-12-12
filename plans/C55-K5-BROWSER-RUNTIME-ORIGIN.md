# C55-K5: `browser_exec` executing-context runtime origin and stored writer privilege (kernel lane)

C55 oracle-coverage stream K5 (`C55-ORACLE-COVERAGE-CORE: a`, 9/9). Before this change the host relayed only the
first runtime-attested binding callback. The kernel never saw the clean twin's brokered document load or the stored
writer's declared privilege. So a payload running in an opaque-origin context (`CSP: sandbox`,
`<iframe sandbox="allow-scripts">`), or in a frame of another page beside one target-origin callback, could not be
excluded in the kernel. An admin's intentional HTML / SVG / template authoring, viewed by another principal, read as
stored XSS.

| ID                            | Fix                                                                                             |
| ----------------------------- | ----------------------------------------------------------------------------------------------- |
| C55-K5-BROWSER-RUNTIME-ORIGIN | Kernel judges every callback's runtime origin + frame page, the twin document, writer privilege |

## Kernel change (`src/server/kernel/oracles/browser-exec.ts`, pure, fail-closed)

These gates run after every existing check, so earlier reason codes are unchanged.

- `probe.executingContexts` = `{ tuples: [{ frameUrl, runtimeOrigin }], omitted }`: EVERY host-verified callback's
  Chromium-attested tuple.
  - Absent, empty, `omitted > 0`, or a `null` (unread) runtime origin -> `xss_executing_context_unattested`.
  - Any tuple whose runtime origin or frame-URL origin is not the target origin (opaque `"null"` included) ->
    `xss_executing_context_origin_mismatch`.
  - Any frame whose path template is not the probe page -> `xss_executing_frame_off_page`.
- `cleanTwin.documentLoad` = `{ finalUrl, status }` (WireTap top-level document).
  - Absent, unparsable or non-2xx -> `xss_clean_twin_document_unattested`.
  - Another origin / template than the probe frames -> `xss_clean_twin_document_mismatch`.
- Stored XSS: `write.writerPrivilege`.
  - `privileged` -> `xss_stored_privileged_writer`.
  - Anything other than `low` / `anon` (absent included) -> `xss_stored_writer_undeclared`.

## Host plumbing

- `prove-browser.ts` records every attestor callback tuple (`callbacks`) and the visit's `documentLoad` on the
  `BrowserAttestationRecord` (`prove-round-state.ts`). An absent field means never recorded, and the kernel rejects.
- `non-authz-custody-observations.ts` relays the tuples (`omitted = callbackCount - callbacks.length`) and the
  document load into the kernel input.
- `prove-host-settlement.ts` passes `storedWriterPrivilegeOf` over the configured personas plus the write exchange's
  fact-log `wireCredentialProvenance`. Without it, `settleBrowserExecRound` reads every writer as `undeclared`.
  - `anon` is admitted only when the broker attests the write carried zero credential material.
  - An unknown persona id is `undeclared`.
- Reject codes are registered in `src/server/verify/leads/reject-codes/browser.ts`.

## Parity

- `tests/parity/corpus/c55-k5-browser-sandboxed-iframe-fp.json`: sandboxed iframe, `CSP: sandbox` document, a second
  opaque callback, a same-origin iframe of another page, an omitted / unread tuple, and twin-document gaps.
- `tests/parity/corpus/c55-k5-browser-admin-authored-html-fp.json`: an admin-authored HTML render viewed by
  principal_b, plus undeclared / absent writer privilege. Its confirming twins are a low writer and a wire-attested
  anonymous writer.
- Both are pinned by `tests/browser-exec-runtime-origin-and-writer-privilege.test.ts`. The existing c13 / c56
  browser TP pins now carry the new host facts (`Verdict-flip:`).

## Follow-ups

- R3-05: independent fresh-session `claude-opus-5-5` review + rejecting bypass corpus case (`Reviewed-by:`).
- Known FN (client-side routers): a pushState-routed visit's WireTap document is the shell at the start URL, so its
  template differs from the routed frame the payload ran in and the twin gate fails closed
  (`xss_clean_twin_document_mismatch`, pinned in `tests/prove-browser-exec-raw-reflection-and-spa-redirect.test.ts`).
  Closing it needs a host-attested same-document route change from the scoped-browser producer, not a looser kernel.
