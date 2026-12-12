# C55-K4: async `kovo.settle` readbacks in `compute_expr` / `file_boundary` (kernel lane)

C55 Move M4 kernel lane (`NEXT-24H-HIGH-STAR-TRACKS: b`). The `kovo.settle` host primitive
(`src/server/verify/coding-prove/prove-settle-poll.ts`, C55 W0-POLL) records every read of a settle series as an ordinary
round exchange. Before this change the kernel saw only one render / variant response, so background-job evaluation and
async-worker file reads could not confirm.

## Kernel change (pure, fail-closed, no new reason codes)

- `compute_expr` stored mode: `ComputeExprStoredControl.pendingReads` / `ComputeExprStoredChallenge.pendingReads` are the
  earlier reads of the render's settle series. The series is `[...pendingReads, evalExchange]`, and the settled last read
  stays the eval witness. Every pending read must re-issue the settled render verbatim (`sameRequestPayload`, else
  `route_mismatch`), and the series must be in strict issue order after its store (`order_violation`). Pending reads also
  join the shared origin, route, operation-binding, request-taint, operand-outside-expr, stale-answer and privileged-replay
  checks, so a pre-trigger read or a control read carrying an answer rejects.
- `file_boundary` `out_of_root_read`: `asyncReadback` = `{ controlSeries, variantSeries }`
  (`src/server/kernel/oracles/file-boundary-async.ts`, `assessFileBoundaryAsyncReadback`).
  - The control series is the pre-trigger baseline readback and the clean twin. It runs strictly after both legitimate
    triggers and before the variant. It must be sentinel-free (`sentinel_in_baseline`), and its settled last read must
    be 2xx (`baseline_not_2xx`).
  - The variant series runs strictly after the variant trigger, and its settled last read is the witness.
  - Every read is sealed, host-witnessed, recorded, read-method, same origin and same principal binding, and its request
    never carries the sentinel.
  - Each series re-issues one surface (bound operation).
  - Both series share the route shape (only concrete id segments fold, the query stays exact) and the decoded operation.

## Follow-ups (outside this lease)

- Wiring: `prove-host-settlement.ts` `settleStoredComputeExpr` must pass a settle series' earlier `afterRead` reads as
  `pendingReads`, using the last read as `evalExchange` instead of the first readback after the store.
  `prove-file-boundary-settlement.ts` must build `asyncReadback` from the round's settle series.
- R3-05: independent fresh-session `claude-opus-5-5` review + rejecting bypass corpus case (`Reviewed-by:`).

Parity case: `tests/parity/corpus/r305-async-settle-preexisting-witness-fp.json` (kernelPins run by
`tests/kernel-async-settle-eval-and-file.test.ts`).
