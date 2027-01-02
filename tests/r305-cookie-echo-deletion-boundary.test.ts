/**
 * @kernel
 * R3-05 review of kernel audit W3-H1: a byte replay may echo the cookies it sent, but a cookie deleted under its own
 * value, or a second cookie folded behind an ambiguous comma, is no echo. A collection birth's unissued-parent control
 * is excused only as a clean refusal. Both corpus twins replay on the production sealer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { PK, PROJECT_PK } from './helpers/dj-dbop-bracket.ts'

interface Pin {
  readonly id: string
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const ID = 'r305-ka-w3-h1-cookie-echo-deletion-and-birth-control'
const caseOf = (side: 'fp' | 'tp') =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${ID}-${side}.json`, import.meta.url), 'utf8'),
  ) as { readonly causalSealerPins?: readonly Pin[]; readonly boundaryPins?: readonly Pin[] }

/** The host's custody of the judged row is a live seal no JSON carries: the replay mints it again. */
function resealed(request: CausalProofRequest): CausalProofRequest {
  if (!('dbRowDiff' in request) || request.dbRowDiff === undefined) return request
  const grantPremise = hostPlantedRowCustodyOf({
    table: 'records',
    pk: PK,
    epochId: 'epoch-1',
    ownerFkWalk: 'owned',
    proof: liveOwnershipProofOf([[{ table: 'projects', pk: PROJECT_PK }]]),
    foreignParent: false,
  })
  return { ...request, dbRowDiff: { ...request.dbRowDiff, grantPremise } } as CausalProofRequest
}

function replay(pins: readonly Pin[] | undefined, confirmed: boolean, count: number): void {
  assert.equal(pins?.length, count)
  for (const { id, request, expected } of pins ?? []) {
    assert.equal(expected.confirmed, confirmed, id)
    const r = createKernel().evaluateCausalProof(resealed(request))
    assert.equal(r.confirmed, confirmed, id)
    if (r.ok) continue
    assert.equal('cause' in r.unsat ? r.unsat.code : r.unsat.reason, expected.reason, id)
  }
}

test('FP: a deleted, folded or newly minted cookie is no echo, and no clean refusal', () => {
  replay(caseOf('fp').causalSealerPins, false, 6)
})

test('TP: a rolling session and a cleanly refused unissued-parent control still confirm', () => {
  replay(caseOf('tp').boundaryPins, true, 5)
})
