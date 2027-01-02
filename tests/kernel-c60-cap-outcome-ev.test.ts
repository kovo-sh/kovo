// @kernel
/**
 * C60-FINAL-CAPABILITY-AND-OUTCOME: the fact custody view lives in `evidence-view/custody-view.ts` (one adapter, re-exported
 * by `scoped-capability-lattice.ts`), and the K3 owner-demotion guard (`evaluateSuperiorTargetMutation`) orders facts only
 * through it: no raw `seq` comparison and no `host-window.ts` import.
 *
 * FP closed: a target read on the readback cell that the host saw OVERLAP the mutation (sent before the mutation
 * completed, landed after it) used to count as "after the mutation" because completion `seq` alone placed it there. A
 * target already denied while the mutation was in flight is no evidence that the mutation revoked the capability; it now
 * vetoes (`target_access_unstable_before`). Facts come from the real `buildEvidenceFactGraph` builder with prove-host
 * `sentOrder` / `doneOrder` stamps. Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import * as custodyView from '../src/server/kernel/evidence-view/custody-view.ts'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import * as scopedLattice from '../src/server/kernel/support/scoped-capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const OK_BODY = { settings: { id: 'org-a', name: 'Org A', billingEmailVisible: true } }
const READ = '/api/org/settings'
type Stamp = readonly [number, number] | null

function ex(
  id: string,
  seq: number,
  stamp: Stamp,
  actor: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestBody?: unknown,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    ...(stamp === null ? {} : { sentOrder: stamp[0], doneOrder: stamp[1] }),
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: 'tenant-a',
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}`, 'content-type': 'application/json' },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
  }
}

test('C60 move: scoped-capability-lattice re-exports the one custody-view adapter (same function object)', () => {
  assert.equal(scopedLattice.sealFactCustodyView, custodyView.sealFactCustodyView)
  const [f] = buildEvidenceFactGraph({
    exchanges: [ex('x', 1, null, 'q', 'GET', READ, 200, OK_BODY)],
  }).exchanges
  assert.ok(f && custodyView.sealFactCustodyView([f]), 'one sequenced exchange seals')
  assert.equal(custodyView.sealFactCustodyView([f, f]), null, 'a duplicate exchange id never seals')
})
