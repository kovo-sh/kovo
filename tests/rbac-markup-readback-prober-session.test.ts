// @kernel
/**
 * R3-05 post-merge P0 `kernel-r305-wave2b-control-b-3a2e4be22858-p0-365c155cbe`: a `text/html` marker readback
 * read in the prober's own session never confirms: it can echo the refused submission (flash
 * message, sticky form value) with no durable write. Since `kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d` a
 * markup readback never confirms, so the former wave2b TP (admin-session readbacks) rejects
 * `markup_readback_unbound` (inconclusive, every session: pmr-59b3c9f2a1b5). Replays the `rbacSnapshotPins` of `rbac-markup-prober-session-echo-0dfe9676ac8e-fp`
 * (that former TP with both readbacks re-attributed to the prober session) through the production snapshot hydrator.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly snapshot: unknown
}
const pins = (id: string): readonly Pin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      readonly rbacSnapshotPins: readonly Pin[]
    }
  ).rbacSnapshotPins
const verdict = (p: Pin) => {
  const snap = parseKernelInputSnapshot(JSON.stringify(p.snapshot))
  assert.ok(snap, `${p.id}: snapshot must parse`)
  return evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
}

describe('intra-tenant RBAC markup readback: reader isolated from the prober', () => {
  const isolated = pins('wave2b-rbac-prg-redirect-control-html-readback-fp').find(
    p => p.id === 'ok-control-prg-probe-html-readback-not-observed',
  )!
  test('admin-session readbacks of the cited DOM leaf are not observed', () => {
    const v = verdict(isolated)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'markup_readback_unbound', v.reason)
  })
  for (const p of pins('rbac-markup-prober-session-echo-0dfe9676ac8e-fp')) {
    test(`FP: ${p.id}`, () => {
      assert.equal(p.side, 'fp')
      const v = verdict(p)
      assert.equal(v.confirmed, false, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})
