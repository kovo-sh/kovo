// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-fix-p0-kernel-r3-38819b7bc5f2-p0-811b51a2aa`: on a slot-free probe template the
 * `probeAnswersWrite` anchor fell back to the probe leaf whenever the after-read path carried it. On a literal route
 * (`POST /boards/feeds` read back on `GET /boards/feeds`) that leaf is a route word, so a refused write answering 200
 * JSON that echoes the submission into a session stash tagged with it (the sole container naming it) passed as an
 * answer to the durable write and skipped reader isolation. A slot-free leaf now anchors only the record each read
 * serves as its own resource (root or single-key envelopes), and only when it is the after-read path's own leaf.
 *
 * Variants of the `rbac-json-readback-probe-action-suffix-anchor-2e990712236e-fp` snapshot pins replayed through the
 * production snapshot hydrator: the stash pin moved onto a slot-free route (FP) and the record-slot twin moved onto a
 * slot-free opaque-id route whose reads serve the record as their root resource (TP, opaque-id recall kept).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

type Fact = { exchangeId: string; method: string; path: string; responseBody?: string }
type Snapshot = {
  opId: string
  facts: Fact[]
  policyPremise: { operationKey: string; pathPattern: string }
}
const CASE_ID = 'rbac-json-readback-probe-action-suffix-anchor-2e990712236e-fp'
const pins = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8')) as {
    readonly rbacSnapshotPins: readonly { readonly side: string; readonly snapshot: Snapshot }[]
  }
).rbacSnapshotPins
const MARK = 'kovo_tc_5e1a9c47d2b83f60a4c7e19d2b5f8a03'

/** The pin's snapshot with every exchange on the slot-free `route`, and the read / probe bodies replaced. */
function onSlotFreeRoute(
  side: 'fp' | 'tp',
  route: string,
  bodies: Readonly<Record<string, unknown>>,
): ReturnType<typeof evaluateIntraTenantRbac> {
  const pin = pins.find(p => p.side === side)!
  const snap = structuredClone(pin.snapshot)
  snap.opId = `POST ${route}`
  snap.policyPremise.operationKey = `POST ${route}`
  snap.policyPremise.pathPattern = route
  for (const f of snap.facts) {
    f.path = route
    const body = bodies[f.exchangeId]
    if (body !== undefined) f.responseBody = JSON.stringify(body)
  }
  const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
  assert.ok(parsed, 'snapshot must parse')
  return evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(parsed))
}

describe('intra-tenant RBAC JSON marker readback: a slot-free route word never anchors the record', () => {
  test('FP: a stash tagged with the slot-free route leaf beside the record, read back in the prober session', () => {
    const record = { id: 'b_7f3a', title: 'kovo_ctrl_v1' }
    const v = onSlotFreeRoute('fp', '/boards/feeds', {
      pre: { board: record, stash: { form: 'feeds', title: 'kovo_ctrl_v1' } },
      before: { board: record, stash: { form: 'feeds', title: 'kovo_ctrl_v1' } },
      probe: { stash: { form: 'feeds', title: MARK } },
      after: { board: record, stash: { form: 'feeds', title: MARK } },
    })
    assert.equal(v.confirmed, false, `HARD FAIL: slot-free route-word stash confirmed: ${v.reason}`)
    assert.equal(v.rejectedBy, 'missing_readback_field', v.reason)
  })
  test('TP: a slot-free opaque id whose reads serve the record as their root resource still confirms', () => {
    const v = onSlotFreeRoute('tp', '/boards/b_7f3a', {
      pre: { id: 'b_7f3a', title: 'kovo_ctrl_v1' },
      before: { id: 'b_7f3a', title: 'kovo_ctrl_v1' },
      probe: { id: 'b_7f3a', title: MARK },
      after: { id: 'b_7f3a', title: MARK },
    })
    assert.equal(v.confirmed, true, v.reason)
  })
})
