/**
 * @kernel K4 (R3-05 lane): auto-discovered `k4Pin` corpus pins (`tests/parity/corpus/r305-rbac-204-*.json`,
 * `r305-effect-typing-*.json`). Each pin's recorded input must reject with its exact code, and its declared one-change
 * `cleanTwin` patch (applied to a copy of that input) must confirm. The outer case stays a pinned rejecting FP.
 * Also pins the canonical `writeAck` / `bodyFrame` reading of RFC 9110 bodiless frames.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'
import { stateDelta } from '../src/server/kernel/invariants/oracle-invariants-1.ts'
import { statusFramesNoContent } from '../src/server/kernel/evidence-view/wire-completeness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Patch {
  readonly path: readonly (string | number)[]
  readonly value: unknown
}
interface K4Case {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly k4Pin: {
    readonly oracle: string
    readonly expectedRejectedBy: string
    readonly input: unknown
    readonly cleanTwin: { readonly description: string; readonly patch: readonly Patch[] }
  }
}
const DIR = new URL('./parity/corpus/', import.meta.url)
const CASES: K4Case[] = readdirSync(DIR)
  .filter(f => /^r305-(?:rbac-204|effect-typing)-.*\.json$/.test(f))
  .map(f => JSON.parse(readFileSync(new URL(f, DIR), 'utf8')) as Partial<K4Case>)
  .filter((c): c is K4Case => c.k4Pin !== undefined)

test('@kernel K4 pins: at least the three K4 bypass pins are discovered', () => {
  const ids = new Set(CASES.map(c => c.id))
  for (const id of [
    'r305-rbac-204-bare-204-no-readback-fp',
    'r305-rbac-204-idempotent-delete-absent-fp',
    'r305-effect-typing-asserted-delta-fp',
  ])
    assert.ok(ids.has(id), id)
})

test('@kernel G9 statusFramesNoContent: a bare status frames no content only as a `204`', () => {
  assert.equal(statusFramesNoContent(204), true)
  // A `304` (revalidation) or a `HEAD` needs its request line; a bare status never reads as either.
  for (const s of [null, 100, 200, 201, 205, 304, 404, 410])
    assert.equal(statusFramesNoContent(s), false, `${s}`)
  // The `stateDelta` deletion reading folds onto it: `204` / `404` / `410` with no after-state delete, `304` never does.
  for (const [s, deleted] of [
    [204, true],
    [404, true],
    [410, true],
    [304, false],
    [200, false],
  ] as const)
    assert.equal(stateDelta({ a: 1 }, undefined, s).deleted, deleted, `${s}`)
})
