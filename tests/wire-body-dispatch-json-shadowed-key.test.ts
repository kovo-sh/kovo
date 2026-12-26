// @kernel
/**
 * QA P1 c60-24685bae2a (R3-05): `decodeJson` `JSON.parse`s a whole JSON body with a last-wins fold, but unlike its
 * NDJSON / SSE / Flight siblings in the same codec it never marked a repeated-key document `truncated`, so the shadowed
 * first value was silently absent from the leaf set (a first-wins server may read it). Every consumer that falls back to
 * the whole text on a truncated set (the cross-tenant self-grant guard, the CORS anonymous control) missed it. The
 * rejecting corpus case `r305-c60-24685bae2a-wire-body-dispatch-dup-json-fp` carries the FP variants and confirming clean
 * twins; this file is its `c23Pins` runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  MAX_WIRE_LEAVES,
  decodeWireBody,
  newSink,
} from '../src/server/kernel/wire-body-dispatch.ts'
import {
  extractWireLeafSet,
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import {
  detectCrossTenantSelfGrant,
  selfGrantGuardIndexFor,
} from '../src/server/verify/cross-tenant-self-grant-guard.ts'

function decode(body: string, contentType = 'application/json') {
  const sink = newSink(MAX_WIRE_LEAVES)
  const read = decodeWireBody(body, contentType, sink)
  const format = read.kind === 'decoded' ? read.format : read.kind
  return { format, truncated: sink.truncated, values: sink.leaves.map(l => l.value) }
}

describe('JSON document that repeats a key is lossy (fail closed)', () => {
  test('FP: a shadowed repeated-key value marks the set truncated (declared and sniffed)', () => {
    for (const ct of ['application/json', '']) {
      const r = decode('{"view":"compact","org_id":"10","org_id":"20"}', ct)
      assert.equal(r.format, 'json')
      assert.ok(!r.values.includes('10'), 'JSON.parse drops the shadowed value')
      assert.equal(r.truncated, true)
    }
  })

  test('FP: a nested, escaped, or in-array repeat also marks the set truncated', () => {
    assert.equal(decode('{"q":{"org":"10","org":"20"}}').truncated, true)
    assert.equal(decode('[{"a":1},{"\\u006frg":"10","org":"20"}]').truncated, true)
  })

  test('clean twin: the same key in sibling objects or nesting levels is not a repeat', () => {
    const r = decode('{"org":"10","q":[{"org":"20"},{"org":"30"}],"n":{"org":"40"}}')
    assert.equal(r.format, 'json')
    assert.equal(r.truncated, false)
    for (const v of ['10', '20', '30', '40']) assert.ok(r.values.includes(v))
  })

  test('request leaf extraction surfaces the truncation', () => {
    const lossy = extractWireLeafSet({ body: '{"org_id":10,"org_id":20}' })
    assert.equal(lossy.bodyFormat, 'json')
    assert.equal(lossy.truncated, true)
    const clean = extractWireLeafSet({ body: '{"org_id":20}' })
    assert.equal(clean.bodyFormat, 'json')
    assert.equal(clean.truncated, false)
  })
})

describe('cross-tenant self-grant guard reads a shadowed repeated JSON key', () => {
  const persona = (handle: string, tenant: string, email: string) =>
    [
      handle,
      {
        id: `p_${handle}`,
        handle,
        roleLabel: handle,
        tenantRef: tenant,
        privilege: null,
        originAllowlist: ['http://x.test'],
        authKind: 'header',
        headerName: 'X-Api-Key',
        loginConfig: { adapter: 'json', email },
        secret: `tok-${handle}`,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ] as const
  const index = selfGrantGuardIndexFor(
    new Map([
      persona('org_a_owner', 'kovo-org-a', 'ann@org-a.test'),
      persona('org_b_owner', 'kovo-org-b', 'ben@org-b.test'),
    ]),
  )
  const post = (bodyText: string) =>
    detectCrossTenantSelfGrant(index, {
      personaHandle: 'org_a_owner',
      method: 'POST',
      url: '/api/org/users',
      bodyText,
    })

  test('FP: a foreign identity hidden as the shadowed first value of a repeated key is detected', () => {
    assert.deepEqual(post('{"email":"ben@org-b.test","email":"ann@org-a.test","role":"Admin"}'), {
      grantorHandle: 'org_a_owner',
      grantorTenant: 'kovo-org-a',
      granteeHandle: 'org_b_owner',
      granteeTenant: 'kovo-org-b',
    })
  })

  test('clean twin: a single-key own-identity body stays clean', () => {
    assert.equal(post('{"email":"ann@org-a.test","role":"Admin"}'), null)
  })
})

const CASE_ID = 'r305-c60-24685bae2a-wire-body-dispatch-dup-json-fp'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as { id: string; side: string; expected: { confirmed: boolean }; c23Pins: readonly C23Pin[] }

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

describe(`${CASE_ID} c23Pins: JSON anonymous CORS control with a shadowed private leaf (@kernel)`, () => {
  test('the corpus case is a rejecting FP case with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 3)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    test(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})
