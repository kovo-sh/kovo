/**
 * The post-verdict prove disposition is the ONE disposition source (PROVE-DX W1-format; the C96 mechanical outcome tag
 * is deleted, the rejection carries only its script position `unsatDiagnostic.span`):
 *   (a) it forwards no second class beside `kind`;
 *   (b) the script position never re-classifies `kind`: the settlement (`classifyProveSettlement`) stays the authority;
 *   (c) the Root's reject tally splits on `kind` alone.
 */
import { decisiveOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  ProofScriptOutcome,
  ProveUnsatDiagnosticWire,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  dispositionKeyOf,
  proveDispositionOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { ProveRejectTally } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'

const op = { oracle: 'intra_tenant_rbac' }
const unsat = (): ProveUnsatDiagnosticWire => ({ span: { line: 3, col: 7 } })
const verdict = (o: Partial<ProofScriptOutcome>): ProofScriptOutcome => ({
  confirmed: false,
  oracle: op.oracle,
  round: 2,
  ...decisiveOn('PATCH /api/items/7'),
  // Prose deliberately names other classes: only the settlement's structured fields may be read.
  hint: 'SCRIPT_SETUP_GAP enforced pivot',
  ...o,
})

describe('(a) the disposition forwards no second class beside kind', () => {
  it('is exactly { kind, operation, origin, targetPath, oracle, reasonCode, scope, tier1Reach } with or without a script position', () => {
    const bare = proveDispositionOf(op, verdict({ reasonCode: 'no_isolated_id' }))
    const d = proveDispositionOf(
      op,
      verdict({ reasonCode: 'no_isolated_id', unsatDiagnostic: unsat() }),
    )
    assert.deepEqual(Object.keys(d).sort(), [
      'kind',
      'operation',
      'oracle',
      'origin',
      'reasonCode',
      'scope',
      'targetPath',
      'tier1Reach',
    ])
    assert.deepEqual(d, bare)
  })
})

describe('(b) the script position never re-classifies the settled kind', () => {
  it('keeps kind from the settlement', () => {
    const enforcedGap = proveDispositionOf(
      op,
      verdict({ errorClass: 'script_error', unsatDiagnostic: unsat() }),
    )
    assert.equal(enforcedGap.kind, 'host_unarmed')
    const naWithGapTag = proveDispositionOf(
      op,
      verdict({ reasonCode: 'not_applicable', unsatDiagnostic: unsat() }),
    )
    assert.equal(naWithGapTag.kind, 'not_applicable')
    assert.equal(dispositionKeyOf(naWithGapTag), 'PATCH /api/items/:id intra_tenant_rbac')
  })
})

describe('(c) the reject tally splits on kind alone', () => {
  it('counts a not_applicable verdict with a script position as not_applicable', () => {
    const tally = new ProveRejectTally()
    tally.settle(op, verdict({ reasonCode: 'not_applicable', unsatDiagnostic: unsat() }))
    assert.deepEqual(tally.facts().split, {
      policySealed: 0,
      notApplicable: 1,
      noRound: 0,
      hostUnarmed: 0,
      kernelOpen: 0,
      transient: 0,
    })
  })
})
