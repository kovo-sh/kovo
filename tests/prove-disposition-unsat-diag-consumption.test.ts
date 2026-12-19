/**
 * The post-verdict prove disposition is the ONE disposition source (PROVE-DX W1-format; the C96 mechanical outcome tag
 * is deleted, the rejection carries only its script position `unsatDiagnostic.span`):
 *   (a) it forwards no second class beside `kind`;
 *   (b) the script position never re-classifies `kind`: the settlement (`classifyProveSettlement`) stays the authority;
 *   (c) the worker tail `last_reject` and the Root `worker_activity` carry no `diag=` fact.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  ProofScriptOutcome,
  ProveUnsatDiagnosticWire,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  proveDispositionOf,
  renderProveDisposition,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { ProveRejectTally } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { renderWorkerActivity } from '../src/server/engine/coding-swarm/root-worker-activity.ts'

const op = { oracle: 'intra_tenant_rbac', opId: 'PATCH /api/items/7' }
const unsat = (): ProveUnsatDiagnosticWire => ({ span: { line: 3, col: 7 } })
const verdict = (o: Partial<ProofScriptOutcome>): ProofScriptOutcome => ({
  confirmed: false,
  oracle: op.oracle,
  round: 2,
  // Prose deliberately names other classes: only the settlement's structured fields may be read.
  hint: 'SCRIPT_SETUP_GAP enforced pivot',
  ...o,
})

describe('(a) the disposition forwards no second class beside kind', () => {
  it('is exactly { kind, operationKey, reasonCode } with or without a script position', () => {
    const bare = proveDispositionOf(op, verdict({ reasonCode: 'no_isolated_id' }))
    const d = proveDispositionOf(
      op,
      verdict({ reasonCode: 'no_isolated_id', unsatDiagnostic: unsat() }),
    )
    assert.deepEqual(Object.keys(d).sort(), ['kind', 'operationKey', 'reasonCode'])
    assert.deepEqual(d, bare)
  })
})

describe('(b) the script position never re-classifies the settled kind', () => {
  it('keeps kind from the settlement', () => {
    const enforcedGap = proveDispositionOf(
      op,
      verdict({ errorClass: 'script_error', unsatDiagnostic: unsat() }),
    )
    assert.equal(enforcedGap.kind, 'setup_gap')
    const naWithGapTag = proveDispositionOf(
      op,
      verdict({ reasonCode: 'not_applicable', unsatDiagnostic: unsat() }),
    )
    assert.equal(naWithGapTag.kind, 'not_applicable')
    assert.equal(naWithGapTag.operationKey, 'PATCH /api/items/:id intra_tenant_rbac')
  })
})

describe('(c) last_reject carries no diag= fact', () => {
  it('renders kind, operation and reason only on the worker tail and Root worker_activity', () => {
    const tagged = proveDispositionOf(
      op,
      verdict({ errorClass: 'script_error', unsatDiagnostic: unsat() }),
    )
    assert.equal(
      renderProveDisposition(tagged),
      'setup_gap PATCH /api/items/:id intra_tenant_rbac (script_error)',
    )
    const bare = proveDispositionOf(op, verdict({ confirmed: false }))
    assert.match(renderProveDisposition(bare), /\(no_reason\)$/)

    const tally = new ProveRejectTally()
    tally.settle(verdict({ reasonCode: 'not_applicable', unsatDiagnostic: unsat() }), {
      input: op,
      workerId: 'w1',
    })
    assert.deepEqual(tally.facts().split, { notApplicable: 1, gap: 0, transient: 0 })
    assert.match(
      renderWorkerActivity(
        [
          {
            workerId: 'w1',
            turns: 1,
            sourceReads: 0,
            readsSinceLiveProbe: 0,
            httpExchanges: 1,
            browserExchanges: 0,
            proveCalls: 1,
          },
        ],
        tally.facts().lastByWorker,
      ),
      / last_reject=not_applicable PATCH \/api\/items\/:id intra_tenant_rbac \(not_applicable\)\]$/,
    )
  })
})
