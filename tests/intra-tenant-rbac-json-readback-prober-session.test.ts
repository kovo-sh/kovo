// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-fix-p0-kernel-r3-4e28de2eb1da-p0-7894bf2587`: reader isolation applied only to
 * markup readbacks, so a decoded JSON marker readback read in the prober's own session still confirmed when the marker
 * sat in a session-scoped slot (sticky form / old-input stash) with no durable write. Every marker readback now credits
 * only readers isolated from the prober; otherwise `readback_prober_session_unbound` (inconclusive, never refuted).
 * Replays the `rbacSnapshotPins` of `rbac-json-readback-prober-session-echo-01d4c504b54b-fp` through the production
 * snapshot hydrator: the prober-session echo (FP) and its isolated-admin clean twin (TP, still confirms).
 *
 * R3-05 731dba77eccc: the recorded reads serve `title` twice (`board.title` and the `form.title` echo). A host-bound
 * readbackField now binds only when its key sits at exactly one location, so both recorded pins fail closed earlier at
 * `missing_readback_field`. The reader-isolation pin replays the single-location variant: the `board` summary is
 * dropped, so the session-scoped `form` slot is the sole `title` and reader isolation is the only defense left.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly snapshot: unknown
}
const CASE_ID = 'rbac-json-readback-prober-session-echo-01d4c504b54b-fp'
const SOLE_SLOT_REJECT: Record<Pin['side'], string | null> = {
  fp: 'readback_prober_session_unbound',
  tp: null,
}

/** `snapshot` with the `board` summary dropped from every JSON read, leaving the `form` slot as the sole `title`. */
function soleFormSlot(snapshot: unknown): unknown {
  const s = structuredClone(snapshot) as { facts: { responseBody?: string }[] }
  for (const f of s.facts) {
    if (typeof f.responseBody !== 'string' || !f.responseBody.startsWith('{')) continue
    const { board: _summary, ...rest } = JSON.parse(f.responseBody) as Record<string, unknown>
    f.responseBody = JSON.stringify(rest)
  }
  return s
}

const evalSnapshot = (id: string, snapshot: unknown) => {
  const snap = parseKernelInputSnapshot(JSON.stringify(snapshot))
  assert.ok(snap, `${id}: snapshot must parse`)
  return evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
}

const pins = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8')) as {
    readonly rbacSnapshotPins: readonly Pin[]
  }
).rbacSnapshotPins

describe('intra-tenant RBAC JSON marker readback: reader isolated from the prober', () => {
  test('the case pins both the prober-session echo and its isolated clean twin', () => {
    assert.deepEqual(pins.map(p => p.side).sort(), ['fp', 'tp'])
  })
  for (const p of pins) {
    test(`recorded ${p.side.toUpperCase()}: ${p.id} (two-location title collision)`, () => {
      const v = evalSnapshot(p.id, p.snapshot)
      assert.equal(v.confirmed, false, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'missing_readback_field', `${p.id}: ${v.reason}`)
    })
    test(`sole-slot ${p.side.toUpperCase()}: ${p.id}`, () => {
      const v = evalSnapshot(p.id, soleFormSlot(p.snapshot))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy ?? null, SOLE_SLOT_REJECT[p.side], `${p.id}: ${v.reason}`)
      if (p.side === 'fp') {
        assert.equal(classifyKernelRejectCode(v.rejectedBy!), 'inconclusive')
        assert.equal(isKernelRefutation(v.rejectedBy!), false)
      }
    })
  }
})
