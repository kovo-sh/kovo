/**
 * Lossy duplicate-key body identity (QA `lossy-duplicate-key`, proof branch `bh-proof-bc0a9429d-2`): a json-first
 * `boundedCanonicalJson(b.json ?? b.text)` body key folded `{"role":"member","role":"admin"}` last-wins onto
 * `{"role":"admin"}`, so `same_tenant_refused_then_done` called a wire-distinct alternate-route body a verbatim re-send
 * and confirmed. The shared `wireBodyIdentity` keys on the raw wire text: a repeated key, a number lexeme the decode
 * folds, a pre-parsed or unobserved body never binds, and an unbound side never equals anything. One R3-05 corpus pin per
 * migrated oracle (`same_tenant_refused_then_done`, `app_stated_limits`, `resource_scoped_rbac`) replays its clean twin
 * (confirms) and every duplicate-key / folded-number bypass twin (rejects). On the json-first compare the duplicate-key
 * alternate and every folded-number twin confirmed; the other duplicate-key twins already failed operation binding.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { SealedRequestBody } from '../src/server/kernel/evidence-view/custody-view.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import {
  evaluateAppStatedLimits,
  type AppStatedLimitsInput,
} from '../src/server/kernel/oracles/app-stated-limits.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import { sameWireBody, wireBodyIdentity } from '../src/server/kernel/support/wire-body-identity.ts'

/** One R3-05 corpus case per migrated oracle: its inline pin list and the oracle entry point it replays through. */
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly input: never
}
type Verdict = {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly reason: string
}
const PIN_CASES: readonly { id: string; pins: string; evaluate: (input: never) => Verdict }[] = [
  {
    id: 'r305-refused-then-done-alt-duplicate-key-body-fp',
    pins: 'refusedThenDonePins',
    evaluate: (i: RefusedThenDoneInput) => evaluateSameTenantRefusedThenDone(i),
  },
  {
    id: 'r305-app-stated-limits-folded-number-body-fp',
    pins: 'appStatedLimitsPins',
    evaluate: (i: AppStatedLimitsInput) => evaluateAppStatedLimits(i),
  },
  {
    id: 'r305-c59-resource-rbac-folded-number-body-fp',
    pins: 'c59Pins',
    evaluate: (i: ResourceScopedRbacInput) => evaluateResourceScopedRbac(i),
  },
]
const loadCase = (id: string): Record<string, unknown> =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as Record<string, unknown>

/** A sealed wire body as `FactCustodyView.requestPayload` mints it (`json` decoded from `text`, else undefined). */
const wire = (text: string): SealedRequestBody => {
  let json: unknown
  try {
    json = JSON.parse(text) as unknown
  } catch {
    json = undefined
  }
  return { kind: 'wire', text, json }
}
const same = (a: SealedRequestBody, b: SealedRequestBody): boolean =>
  sameWireBody(wireBodyIdentity(a), wireBodyIdentity(b))

describe('wireBodyIdentity: wire-first body identity', () => {
  test('a repeated JSON key is unbound and never equals its last-wins fold (nor itself)', () => {
    const dup = wire('{"role":"member","role":"admin"}')
    assert.deepEqual(wireBodyIdentity(dup), { kind: 'unbound', reason: 'duplicate_json_key' })
    assert.equal(same(dup, wire('{"role":"admin"}')), false)
    assert.equal(same(dup, dup), false)
    const escaped = wire('{"a":{"role":"x","r\\u006fle":"y"}}')
    assert.equal(wireBodyIdentity(escaped).kind, 'unbound')
  })
  test('a number lexeme the decode folds is unbound', () => {
    for (const lexeme of ['9007199254740993', '1e400', '-0', '1.0', '1E2', '0.10']) {
      const id = wireBodyIdentity(wire(`{"n":${lexeme}}`))
      assert.deepEqual(id, { kind: 'unbound', reason: 'lossy_json_number' }, lexeme)
    }
    assert.equal(same(wire('[1e400]'), wire('[null]')), false)
    assert.equal(
      same(wire('{"s":"1.0","n":-1.5e-7,"i":42}'), wire('{"i":42,"n":-1.5e-7,"s":"1.0"}')),
      true,
    )
  })
  test('one JSON value under another key order or spacing binds; a different value does not', () => {
    assert.equal(same(wire('{"a":1,"b":[true,null]}'), wire('{ "b": [true, null], "a": 1 }')), true)
    assert.equal(same(wire('{"a":1}'), wire('{"a":2}')), false)
  })
  test('a non-JSON wire text never equals a JSON string of the same characters', () => {
    assert.equal(same(wire('null'), wire('"null"')), false)
    assert.equal(same(wire('abc'), wire('"abc"')), false)
    assert.equal(same(wire('url=a&title=b'), wire('url=a&title=b')), true)
    assert.equal(same(wire('url=a&title=b'), wire('title=b&url=a')), false)
  })
  test('no body binds only no body; pre-parsed and unobserved bodies never bind', () => {
    const none: SealedRequestBody = { kind: 'none' }
    assert.equal(same(none, none), true)
    assert.equal(same(none, wire('')), false)
    assert.equal(same(none, wire('null')), false)
    for (const kind of ['lossy', 'unobserved'] as const) {
      assert.equal(wireBodyIdentity({ kind }).kind, 'unbound')
      assert.equal(same({ kind }, { kind }), false)
    }
  })
})

describe('R3-05 rejecting FP pins: lossy body identity across the migrated oracles', () => {
  for (const { id, pins, evaluate } of PIN_CASES)
    test(`${id}: the clean twin confirms and every duplicate-key / folded-number twin rejects`, () => {
      const c = loadCase(id)
      assert.equal(c.side, 'fp')
      assert.deepEqual(c.expected, { confirmed: false })
      const list = c[pins] as readonly Pin[]
      assert.ok(
        list.some(p => p.side === 'tp'),
        'keeps its confirming clean twin',
      )
      assert.ok(list.filter(p => p.side === 'fp').length >= 2)
      for (const p of list) {
        const v = evaluate(p.input)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })
})
