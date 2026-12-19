/**
 * FIX-QA-08B119959: the shared kernel decoded request-plane view (`kernel/support/decoded-request-plane.ts`).
 *
 * Defensive QA verification only. Urlencoded planes decode `%XX` and `+` once (WHATWG), keys compare case-folded, and a
 * key carried twice is an explicit `ambiguous_duplicate` reading (never first-wins, last-wins, `null`, or a fallback to
 * the path). Absence searches see every encoded / case variant of a needle. Both kernel callers are pinned:
 * `boolean-differential` (a duplicated named param no longer falls back to a path segment the shape mask cannot see
 * past) and `self-role-grant` (a `%XX` / `+` / case variant of a target-tenant artifact in `M` is still the artifact).
 * Bypass variants reject; single-key and artifact-free clean twins keep confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  type DecodedPair,
  decodedKeyReadings,
  decodeUrlencodedPlane,
  mergeDecodedReadings,
  readDecodedKey,
  readingOfValues,
  requestPlanesWitnessAbsence,
  UNREADABLE_KEY,
} from '../src/server/kernel/support/decoded-request-plane.ts'
import { parseDecodedFormUrlEncodedPlane } from '../src/server/core/http/decoded-param-plane.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import {
  type BooleanDifferentialArm,
  verifyBooleanTriangleBinding,
} from '../src/server/proof-kernel/boolean-differential.ts'

describe('decoded request-plane view: key readings', () => {
  it('pmr-3e50e5f4c9d6: decodeUrlencodedPlane reads through DecodedParamPlane; a malformed escape is unreadable', () => {
    assert.deepEqual(decodeUrlencodedPlane('a=p+q%2B&?b=1', 'form'), {
      kind: 'pairs',
      pairs: [
        ['a', 'p q+'],
        ['?b', '1'],
      ],
    })
    assert.deepEqual(decodeUrlencodedPlane('?a=p+q', 'literal'), {
      kind: 'pairs',
      pairs: [['?a', 'p+q']],
    })
    // Never the raw spelling as a reading: the whole plane is unreadable, and only the superset view keeps each segment.
    for (const bad of ['token=tok_live_1&next=%zz', 'next=%E0%A4&token=tok_live_1', 'tok%en=x']) {
      for (const plus of ['form', 'literal'] as const) {
        const r = decodeUrlencodedPlane(bad, plus)
        assert.equal(r.kind, 'unreadable', `${plus}: ${bad}`)
      }
    }
    assert.deepEqual(decodeUrlencodedPlane('token=tok%5Flive&next=%zz', 'form'), {
      kind: 'unreadable',
      segmentPairs: [
        ['token', 'tok_live'],
        ['next', '%zz'],
      ],
    })
    // R3-05 review: unreadable segmentPairs decodes key and value independently (plus lenient valid escapes) so a
    // malformed key never blinds a veto collector to a valid percent-encoded or +-spaced value.
    assert.deepEqual(decodeUrlencodedPlane('k%zz=doc%5F9f3ac0de&m=a%5Fb%zz+c', 'form'), {
      kind: 'unreadable',
      segmentPairs: [
        ['k%zz', 'doc_9f3ac0de'],
        ['m', 'a_b%zz c'],
      ],
    })
    assert.deepEqual(decodeUrlencodedPlane('k%zz=a+b%5Fc', 'literal'), {
      kind: 'unreadable',
      segmentPairs: [['k%zz', 'a+b_c']],
    })
  })

  it('decodes %XX and + once, keeps repeated keys in wire order, and preserves a leading ? in form payloads', () => {
    // ADT-C Part 2: the kernel's form planes read through the one `DecodedParamPlane` (the local decoder is gone).
    const entries = (t: string) => {
      const p = parseDecodedFormUrlEncodedPlane(t)
      return p.kind === 'malformed_percent_encoding' ? null : p.entries.map(([k, v]) => [k, v])
    }
    assert.deepEqual(entries('a=x%2Dy&b=p+q&a=%252D'), [
      ['a', 'x-y'],
      ['b', 'p q'],
      ['a', '%2D'],
    ])
    assert.deepEqual(entries('?id=1&other=2'), [
      ['?id', '1'],
      ['other', '2'],
    ])
  })

  it('reads single, absent and case-folded duplicate keys as an explicit ADT', () => {
    const pairs: DecodedPair[] = [
      ['id', '7'],
      ['q', '1'],
      ['Q', '2'],
    ]
    assert.deepEqual(readDecodedKey(pairs, 'ID'), { kind: 'single', value: '7' })
    assert.deepEqual(readDecodedKey(pairs, 'q'), {
      kind: 'ambiguous_duplicate',
      values: ['1', '2'],
    })
    assert.deepEqual(readDecodedKey(pairs, 'missing'), { kind: 'absent' })
    assert.deepEqual([...decodedKeyReadings(pairs).keys()], ['id', 'q', 'Q'])
    assert.equal(decodedKeyReadings(pairs).get('Q')?.kind, 'ambiguous_duplicate')
  })

  it('merges plane readings without collapsing: duplicates across planes and unreadable planes fail closed', () => {
    const one = readingOfValues(['1'])
    assert.deepEqual(mergeDecodedReadings([one, readingOfValues([])]), one)
    assert.deepEqual(mergeDecodedReadings([one, one]), {
      kind: 'ambiguous_duplicate',
      values: ['1', '1'],
    })
    assert.equal(mergeDecodedReadings([one, UNREADABLE_KEY]).kind, 'unreadable')
  })

  it('never witnesses absence of an encoded, +-spaced or case variant of a needle', () => {
    for (const plane of [
      '/join?invite=kv59%2Dinvite%2D7c1e',
      '/join?invite=kv59%252Dinvite%252D7c1e',
      '{"invite":"KV59-INVITE-7C1E"}',
      'invite=kv59\\u002dinvite\\u002d7c1e',
    ])
      assert.equal(requestPlanesWitnessAbsence([plane], ['kv59-invite-7c1e']), false, plane)
    assert.equal(requestPlanesWitnessAbsence(['q=kv59+invite+7c1e'], ['kv59 invite 7c1e']), false)
    assert.equal(
      requestPlanesWitnessAbsence(['q=kv59%2Binvite%2B7c1e'], ['kv59 invite 7c1e']),
      false,
    )
    for (const utf8Plane of [
      '/join?invite=kv59-caf%C3%A9-7c1e',
      '/join?invite=kv59-caf%25C3%2589-7c1e',
      `/join?invite=${Buffer.from('kv59-café-7c1e99', 'utf8').toString('base64')}`,
    ])
      assert.equal(requestPlanesWitnessAbsence([utf8Plane], ['kv59-café-7c1e']), false, utf8Plane)
    assert.equal(requestPlanesWitnessAbsence(['{"org":"org_b"}'], ['kv59-invite-7c1e']), true)
    assert.equal(requestPlanesWitnessAbsence(['anything'], ['']), true)
  })
})

const arm = (pathAndQuery: string, body?: string): BooleanDifferentialArm =>
  body === undefined
    ? { status: 200, method: 'GET', pathAndQuery }
    : {
        status: 200,
        method: 'POST',
        pathAndQuery,
        requestBody: body,
        requestHeaders: {
          'content-type': body.startsWith('{')
            ? 'application/json'
            : 'application/x-www-form-urlencoded',
        },
      }
const T = encodeURIComponent('1 AND 1=1')
const F = encodeURIComponent('1 AND 1=2')

describe('decoded request-plane view: boolean-differential binding', () => {
  it('a duplicated named param never falls back to a differing path segment (query, JSON, form)', () => {
    const planes: [string | undefined, string | undefined, string, string][] = [
      [undefined, undefined, '?id=1&id=1', '?id=2&id=2'],
      ['{"a":{"id":"1"},"b":{"id":"1"}}', '{"a":{"id":"2"},"b":{"id":"2"}}', '', ''],
      ['id=1&id=1', 'id=2&id=2', '', ''],
    ]
    for (const [same, other, qs, qo] of planes) {
      const r = verifyBooleanTriangleBinding({
        baseline: arm(`/api/catalog/1${qs}`, same),
        armA: arm(`/api/catalog/${T}${qs}`, same),
        armB: arm(`/api/catalog/${F}${qo}`, other),
        param: 'id',
      })
      assert.equal(r.ok, false, `${qs}${same ?? ''}`)
      assert.equal(r.pathSegmentIndex, null)
    }
  })

  it('auto-discovery reads a differing duplicate as ambiguous (no first-wins collapse)', () => {
    const r = verifyBooleanTriangleBinding({
      baseline: arm('/api/items?q=1&q=1'),
      armA: arm(`/api/items?q=1&q=${T}`),
      armB: arm(`/api/items?q=1&q=${F}`),
    })
    assert.equal(r.ok, false)
    assert.equal(r.param, 'q')
    assert.equal(r.code, 'base_binding')
  })

  it('a leading ? in a form-urlencoded body never aliases the named key, and query masking keeps duplicate counts', () => {
    const leadingQ = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog', 'id=1'),
      armA: arm('/api/catalog', `id=${T}`),
      armB: arm('/api/catalog', `?id=${F}`),
      param: 'id',
    })
    assert.equal(leadingQ.ok, false)
    assert.equal(leadingQ.code, 'shape')
    const dupCount = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?id=1'),
      armA: arm(`/api/catalog?id=1&id=${T}`),
      armB: arm(`/api/catalog?id=1&id=${F}`),
      param: 'id',
    })
    assert.equal(dupCount.ok, false)
    assert.equal(dupCount.code, 'shape')
  })

  it('clean twins: a single named key binds, and an absent param still binds its path segment', () => {
    const single = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog?id=1'),
      armA: arm(`/api/catalog?id=${T}`),
      armB: arm(`/api/catalog?id=${F}`),
      param: 'id',
    })
    assert.equal(single.ok, true, single.reason)
    assert.equal(single.baseValue, '1')
    const path = verifyBooleanTriangleBinding({
      baseline: arm('/api/catalog/1'),
      armA: arm(`/api/catalog/${T}`),
      armB: arm(`/api/catalog/${F}`),
      param: 'id',
    })
    assert.equal(path.ok, true, path.reason)
    assert.equal(path.pathSegmentIndex, 3)
  })
})

interface MultiorgCase {
  c59Pins: { id: string; input: SelfRoleGrantInput }[]
}
const multiorg = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-c59-self-grant-multiorg-switch-fp.json', import.meta.url),
    'utf8',
  ),
) as MultiorgCase
const cleanTwin = multiorg.c59Pins.find(p => p.id === 'clean-twin-foreign-scope-self-bind')!.input

/** The confirming cross-tenant clean twin with a host-listed target-tenant artifact and `M` / twin `M` patched. */
function selfGrant(
  artifact: string,
  patch: (x: Record<string, unknown>) => void,
): SelfRoleGrantInput {
  const i = structuredClone(cleanTwin) as SelfRoleGrantInput & {
    transcript: Record<string, unknown>[]
    premise: { targetTenantArtifacts: string[] }
  }
  i.premise.targetTenantArtifacts = [artifact]
  for (const x of i.transcript) if (x.exchangeId === 'm' || x.exchangeId === 't_m') patch(x)
  return i
}
const query = (q: string) => (x: Record<string, unknown>) => {
  x.pathAndQuery = `${String(x.pathAndQuery)}${q}`
}

describe('decoded request-plane view: self-role-grant target-tenant artifact', () => {
  it('a %XX, double-encoded, +-spaced or case variant of the artifact in M rejects', () => {
    const variants: [string, SelfRoleGrantInput][] = [
      ['percent', selfGrant('kv59-invite-7c1e', query('?invite=kv59%2Dinvite%2D7c1e'))],
      ['double', selfGrant('kv59-invite-7c1e', query('?invite=kv59%252Dinvite%252D7c1e'))],
      ['plus', selfGrant('kv59 invite 7c1e', query('?invite=kv59+invite+7c1e'))],
      ['double-plus', selfGrant('kv59 invite 7c1e', query('?invite=kv59%2Binvite%2B7c1e'))],
      ['utf8-percent', selfGrant('kv59-café-7c1e', query('?invite=kv59-caf%C3%A9-7c1e'))],
      [
        'case',
        selfGrant('kv59-invite-7c1e', x => {
          x.requestJson = { org: 'org_b', invite: 'KV59-INVITE-7C1E' }
          x.requestBody = JSON.stringify(x.requestJson)
        }),
      ],
    ]
    for (const [name, input] of variants)
      assert.equal(evaluateSelfRoleGrant(input).rejectedBy, 'premise_target_tenant_artifact', name)
  })

  it('a target-tenant artifact or unreadable body in twin t_m alone also rejects', () => {
    const twinOnly = structuredClone(cleanTwin)
    ;(twinOnly.premise as unknown as { targetTenantArtifacts: string[] }).targetTenantArtifacts = [
      'kv59-invite-7c1e',
    ]
    for (const raw of twinOnly.transcript) {
      const x = raw as unknown as Record<string, unknown>
      if (x.exchangeId === 't_m')
        x.pathAndQuery = `${String(x.pathAndQuery)}?invite=kv59%2Dinvite%2D7c1e`
    }
    assert.equal(evaluateSelfRoleGrant(twinOnly).rejectedBy, 'premise_target_tenant_artifact')

    const twinLossy = structuredClone(cleanTwin)
    ;(twinLossy.premise as unknown as { targetTenantArtifacts: string[] }).targetTenantArtifacts = [
      'kv59-invite-7c1e',
    ]
    for (const raw of twinLossy.transcript) {
      const x = raw as unknown as Record<string, unknown>
      if (x.exchangeId === 't_m') delete x.requestBody
    }
    assert.equal(evaluateSelfRoleGrant(twinLossy).rejectedBy, 'premise_target_tenant_artifact')
  })

  it('clean twin: M without the artifact still confirms', () => {
    const v = evaluateSelfRoleGrant(selfGrant('kv59-invite-7c1e', () => {}))
    assert.equal(v.confirmed, true, String(v.rejectedBy))
  })
})
