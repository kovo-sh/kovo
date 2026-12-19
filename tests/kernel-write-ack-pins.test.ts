/**
 * @kernel K4 (R3-05 lane): auto-discovered `k4Pin` corpus pins (`tests/parity/corpus/r305-rbac-204-*.json`,
 * `r305-effect-typing-*.json`). Each pin's recorded input must reject with its exact code, and its declared one-change
 * `cleanTwin` patch (applied to a copy of that input) must confirm. The outer case stays a pinned rejecting FP.
 * Also pins the canonical `writeAck` / `bodyFrame` reading of RFC 9110 bodiless frames.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'
import {
  classifyTerminalEffect,
  type EffectClassificationInput,
} from '../src/server/kernel/oracles/effect-typing.ts'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import { framesNoContent, writeAck, type AckFrame } from '../src/server/kernel/support/write-ack.ts'
import { stateDelta } from '../src/server/kernel/invariants/oracle-invariants-1.ts'
import { statusFramesNoContent } from '../src/server/kernel/evidence-view/wire-completeness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Verdict = { readonly confirmed: boolean; readonly rejectedBy: string | null }
const ORACLES: Readonly<Record<string, (input: never) => Verdict>> = {
  resource_scoped_rbac: (i: ResourceScopedRbacInput) => evaluateResourceScopedRbac(i),
  intra_tenant_rbac_bfla: (i: IntraTenantRbacInput) => evaluateIntraTenantRbac(i),
  effect_typing: (i: EffectClassificationInput) => {
    const v = classifyTerminalEffect(i)
    return { confirmed: v.isProtectedEffect, rejectedBy: v.isProtectedEffect ? null : v.reason }
  },
}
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

function patched(input: unknown, patch: readonly Patch[]): unknown {
  const out = structuredClone(input) as Record<string | number, unknown>
  for (const { path, value } of patch) {
    let o = out
    for (const k of path.slice(0, -1)) {
      assert.ok(o[k] !== null && typeof o[k] === 'object', `patch path ${path.join('.')}`)
      o = o[k] as Record<string | number, unknown>
    }
    o[path.at(-1)!] = value
  }
  return out
}

test('@kernel K4 pins: at least the three K4 bypass pins are discovered', () => {
  const ids = new Set(CASES.map(c => c.id))
  for (const id of [
    'r305-rbac-204-bare-204-no-readback-fp',
    'r305-rbac-204-idempotent-delete-absent-fp',
    'r305-effect-typing-asserted-delta-fp',
  ])
    assert.ok(ids.has(id), id)
})

for (const c of CASES) {
  test(`@kernel K4 pin ${c.id}: rejects with its code; its one-change clean twin confirms`, () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const run = ORACLES[c.k4Pin.oracle]
    assert.ok(run, c.k4Pin.oracle)
    const fp = run(structuredClone(c.k4Pin.input) as never)
    assert.equal(fp.confirmed, false, c.id)
    assert.equal(fp.rejectedBy, c.k4Pin.expectedRejectedBy, c.id)
    assert.ok(c.k4Pin.cleanTwin.patch.length > 0)
    const tp = run(patched(c.k4Pin.input, c.k4Pin.cleanTwin.patch) as never)
    assert.equal(tp.confirmed, true, `${c.id} clean twin: ${tp.rejectedBy}`)
    assert.equal(tp.rejectedBy, null)
  })
}

test('@kernel K4 writeAck: RFC 9110 bodiless frames are an empty ack only when the sealed capture conforms', () => {
  const x = (over: Partial<AckFrame>): AckFrame => ({
    method: 'DELETE',
    status: 204,
    pathAndQuery: '/api/keys/k1',
    requestHeaders: {},
    responseHeaders: {},
    ...over,
  })
  assert.deepEqual(writeAck(x({}), ''), { kind: 'no_content' })
  assert.equal(framesNoContent(x({})), true)
  // Bytes, a non-zero length or a broker cut on a 204 break the frame: never an empty ack, never a body.
  assert.deepEqual(writeAck(x({}), '{"ok":true}'), { kind: 'unobserved' })
  assert.deepEqual(writeAck(x({ responseHeaders: { 'content-length': '12' } }), ''), {
    kind: 'unobserved',
  })
  assert.deepEqual(writeAck(x({ responseHeaders: { 'x-kovo-truncated': '1' } }), ''), {
    kind: 'unobserved',
  })
  // A blind 304 stands for content the capture never saw.
  assert.equal(framesNoContent(x({ method: 'GET', status: 304 })), true)
  assert.deepEqual(writeAck(x({ method: 'GET', status: 304 }), ''), { kind: 'unobserved' })
  // A message-body status: complete content (with its lossless decode), else unobserved (lossy / cut / no status).
  const ok = x({ status: 200 })
  assert.equal(framesNoContent(ok), false)
  assert.deepEqual(writeAck(ok, '{"id":"k1"}'), {
    kind: 'content',
    text: '{"id":"k1"}',
    json: { kind: 'json', value: { id: 'k1' } },
  })
  assert.deepEqual(writeAck(ok, 'done'), {
    kind: 'content',
    text: 'done',
    json: { kind: 'json_absent' },
  })
  assert.deepEqual(writeAck(ok, null), { kind: 'unobserved' })
  assert.deepEqual(
    writeAck(x({ status: 200, responseHeaders: { 'content-length': '40' } }), '{}'),
    {
      kind: 'unobserved',
    },
  )
  assert.deepEqual(writeAck(x({ status: null }), ''), { kind: 'unobserved' })
  // A `HEAD` whose verb an override header hides frames nothing.
  const head = x({ method: 'HEAD', status: 200 })
  assert.equal(framesNoContent(head), true)
  assert.equal(
    framesNoContent({ ...head, requestHeaders: { 'x-http-method-override': 'GET' } }),
    false,
  )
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
