// @kernel
/**
 * Independent R3-05 review pins for FIX-QA-D3B9C4FCF-DECODED-IDENTITY-KEYS:
 *   - tenancy_canary + tenancy-visibility: RFC 3986 vs WHATWG `+`/`%2B`/`%20` query aliasing, double-`?` leading
 *     delimiter stripping, case-colliding/semicolon query keys, E1 anonymous boundary witness repeated-key bypass,
 *     and the shared `vetoQueryMayAlias` veto polarity across WHATWG `+` and first-wins repeats (its C26
 *     `serverDefaultedEnums` caller was retired by c60-578ba1d0ca; boundary-witness keeps the primitive live);
 *   - capability-lattice: exactKey / assessCapabilityDominance fail closed on `+`/`%2B`, `+`/`%20` duplicate-key
 *     smuggling, double-`?`, case-colliding query/JSON keys, `;` delimiters, and absent-vs-null request bodies.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  sameConcreteTarget,
  sameQueryReading,
  vetoQueryMayAlias,
} from '../src/server/kernel/support/tenancy-visibility-helpers.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  exactKey,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-review-qa-d3b9c4fcf-query-plus-e1-alias-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review: tenancy_canary + tenancy-visibility query identity and E1 binding', () => {
  it('corpus c21Pins: plus/%2B, E1 repeated-key anon, and double-? controls reject; byte-identical twin confirms (now an open policy, Tier 2)', () => {
    assert.equal(CORPUS.side, 'fp')
    assert.ok(
      CORPUS.c21Pins.some(p => p.side === 'fp') && CORPUS.c21Pins.some(p => p.side === 'tp'),
    )
    for (const p of CORPUS.c21Pins) {
      const v = judgeRecordedTenancy(p.input)
      if (p.side === 'tp') {
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
      } else {
        assert.equal(v.confirmed, false, `${p.id} confirmed`)
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
      }
    }
  })

  it('sameQueryReading rejects +/%20 smuggling, case-colliding keys, and semicolon delimiters; unique non-ambiguous queries commute', () => {
    assert.equal(sameQueryReading('/a?view=public+view', '/a?view=public%2Bview'), false)
    assert.equal(sameQueryReading('/a?view=public+view', '/a?view=public%20view'), false)
    assert.equal(sameQueryReading('/a?a+b=private&a%20b=full', '/a?a%20b=full&a+b=private'), false)
    assert.equal(sameQueryReading('/a??view=full', '/a?view=full'), false)
    assert.equal(sameQueryReading('/a?View=private&view=full', '/a?view=full&View=private'), false)
    assert.equal(sameQueryReading('/a?view=a;b', '/a?view=a%3Bb'), false)
    assert.equal(sameQueryReading('/a?view=public+view', '/a?view=public+view'), true)
    assert.equal(sameQueryReading('/a?b=2&a=1', '/a?a=1&b=2'), true)
  })

  it('E1 mixed anon pool with one repeated-key and one single-reading anon control still confirms (zero FN) (now an open policy, Tier 2)', () => {
    const e1Fp = CORPUS.c21Pins.find(p => p.id === 'qa-d3b9c4fcf-review-e1-dup-query-anon-fp')!
    const input: TenancyCanaryInput = {
      ...e1Fp.input,
      anonExchanges: [
        ...e1Fp.input.anonExchanges!,
        {
          ...e1Fp.input.anonExchanges![0]!,
          exchangeId: 'anon-exact',
          seq: 5,
          sentOrder: 9,
          doneOrder: 10,
          path: '/api/v1/templates/tpl_r1?view=full',
        },
      ],
    }
    const v = judgeRecordedTenancy(input)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} ${v.reason}`)
  })

  it('VETO polarity: sameConcreteTarget keeps WHATWG +/%20 aliasing without widening +/%2B; vetoQueryMayAlias vetoes first-wins and WHATWG + 200 OK', () => {
    const makeEx = (
      id: string,
      seq: number,
      sentOrder: number,
      doneOrder: number,
      method: string,
      path: string,
      status: number,
      tenant: string | null,
      persona: string | null,
      headers: Record<string, string>,
      responseJson: Record<string, unknown>,
      requestBody?: Record<string, unknown>,
    ): OracleExchangeLike => ({
      exchangeId: id,
      seq,
      sentOrder,
      doneOrder,
      origin: 'http://127.0.0.1:4431',
      method,
      path,
      requestHeaders: headers,
      ...(requestBody ? { requestBody: JSON.stringify(requestBody) } : {}),
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(responseJson),
      responseJson,
      actorPersona: persona,
      actorTenant: tenant,
    })

    const anchor = makeEx(
      'create',
      1,
      1,
      2,
      'POST',
      '/api/v1/docs',
      201,
      'tenant-b',
      'owner-b',
      { authorization: 'Bearer tok-b', 'content-type': 'application/json' },
      { id: 'doc_1', visibility: 'workspace_default' },
      { title: 'draft' },
    )
    const probe = makeEx(
      'probe',
      2,
      3,
      4,
      'GET',
      '/api/v1/docs/doc_1?view=public%20view',
      200,
      'tenant-a',
      'member-a',
      { authorization: 'Bearer tok-a' },
      { id: 'doc_1', visibility: 'workspace_default' },
    )
    const anonDeny = makeEx(
      'anon-deny',
      3,
      5,
      6,
      'GET',
      '/api/v1/docs/doc_1?view=public%20view',
      401,
      null,
      null,
      {},
      { error: 'unauth' },
    )
    const outDeny = makeEx(
      'out-deny',
      4,
      7,
      8,
      'GET',
      '/api/v1/docs/doc_1?view=public%20view',
      403,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      { error: 'forbidden' },
    )
    const anonPlusOk = makeEx(
      'anon-plus-ok',
      5,
      9,
      10,
      'GET',
      '/api/v1/docs/doc_1?view=public+view',
      200,
      null,
      null,
      {},
      { id: 'doc_1', visibility: 'workspace_default' },
    )
    const anonPct2b = makeEx(
      'anon-pct2b',
      6,
      11,
      12,
      'GET',
      '/api/v1/docs/doc_1?view=public%2Bview',
      401,
      null,
      null,
      {},
      { error: 'unauth' },
    )
    const outFirstWinsOk = makeEx(
      'out-first-wins-ok',
      7,
      13,
      14,
      'GET',
      '/api/v1/docs/doc_1?view=public%20view&view=private',
      200,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      { id: 'doc_1', visibility: 'workspace_default' },
    )

    const basePool = [anchor, probe, anonDeny, outDeny]
    const gBase = buildOracleFactGraph(basePool)
    const pf = gBase.exchangesById.get(oracleFactId(probe))!
    const outFact = gBase.exchangesById.get(oracleFactId(outDeny))!
    assert.equal(
      sameQueryReading(outFact.pathAndQuery, pf.pathAndQuery),
      true,
      'exact control binds',
    )

    const plusPool = [...basePool, anonPlusOk, anonPct2b]
    const gPlus = buildOracleFactGraph(plusPool)
    const pfPlus = gPlus.exchangesById.get(oracleFactId(probe))!
    const plusOkFact = gPlus.exchangesById.get(oracleFactId(anonPlusOk))!
    const pct2bFact = gPlus.exchangesById.get(oracleFactId(anonPct2b))!
    assert.equal(sameConcreteTarget(plusOkFact, pfPlus), true, 'WHATWG +/%20 veto alias preserved')
    assert.equal(
      sameConcreteTarget(pct2bFact, plusOkFact),
      false,
      '+ and %2B never collide in sameConcreteTarget',
    )
    assert.equal(
      vetoQueryMayAlias(plusOkFact.pathAndQuery, pfPlus.pathAndQuery),
      true,
      'WHATWG + 200 OK may alias the probe (vetoes)',
    )

    const gFw = buildOracleFactGraph([...basePool, outFirstWinsOk])
    assert.equal(
      vetoQueryMayAlias(
        gFw.exchangesById.get(oracleFactId(outFirstWinsOk))!.pathAndQuery,
        gFw.exchangesById.get(oracleFactId(probe))!.pathAndQuery,
      ),
      true,
      'first-wins repeated-key 200 OK may alias the probe (vetoes)',
    )
  })
})

describe('R3-05 review: capability-lattice exactKey parser-differential hardening', () => {
  const ORIGIN = 'https://app.example.test'
  const T = 'tenant-a'
  const OK = { report: { id: 'r7', rows: 12 } }
  let seq = 0
  const ex = (
    actor: string,
    method: string,
    path: string,
    status: number,
    body?: string,
  ): RawFactExchangeInput => {
    seq += 1
    return {
      exchangeId: `rev-${seq}`,
      seq,
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      actorPersona: actor,
      tenant: T,
      status,
      responseJson: status === 200 ? OK : { error: 'forbidden' },
      requestHeaders: {
        authorization: `Bearer tok-${actor}`,
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(body !== undefined ? { requestBody: body } : {}),
    }
  }
  const facts = (raws: readonly RawFactExchangeInput[]): readonly CapabilityFact[] =>
    buildEvidenceFactGraph({ exchanges: raws }).exchanges
  const dominates = (raws: readonly RawFactExchangeInput[]): boolean =>
    assessCapabilityDominance(buildCapabilityLattice(facts(raws)), T, 'r_low', 'r_high')

  it('rejects +/%2B, +/%20 dup-key smuggling, double-?, case-colliding query keys, and ; delimiters; byte-identical twins still pair', () => {
    const P = '/api/reports/r7/export'
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?fmt=a%2Bb`, 403),
        ex('r_high', 'GET', `${P}?fmt=a+b`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?a+b=private&a%20b=full`, 403),
        ex('r_high', 'GET', `${P}?a%20b=full&a+b=private`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}??fmt=csv`, 403),
        ex('r_high', 'GET', `${P}?fmt=csv`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?Fmt=private&fmt=full`, 403),
        ex('r_high', 'GET', `${P}?fmt=full&Fmt=private`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?a=1;b=2`, 403),
        ex('r_high', 'GET', `${P}?a=1%3Bb=2`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?fmt=a+b`, 403),
        ex('r_high', 'GET', `${P}?fmt=a+b`, 200),
      ]),
      true,
    )
  })

  it('rejects case-colliding JSON body keys and absent-vs-null bodies; byte-identical twins still pair', () => {
    const P = '/api/reports/r7/share'
    assert.equal(
      dominates([
        ex('r_low', 'POST', P, 403, '{"Scope":"org","scope":"self"}'),
        ex('r_high', 'POST', P, 200, '{"scope":"self","Scope":"org"}'),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'POST', P, 403, '{"Scope":"org","scope":"self"}'),
        ex('r_high', 'POST', P, 200, '{"Scope":"org","scope":"self"}'),
      ]),
      true,
    )
    const [absent, literalNull] = facts([
      ex('r_low', 'POST', P, 403),
      ex('r_high', 'POST', P, 200, 'null'),
    ])
    assert.notEqual(exactKey(absent!), exactKey(literalNull!))
    assert.equal(
      dominates([ex('r_low', 'POST', P, 403), ex('r_high', 'POST', P, 200, 'null')]),
      false,
    )
  })
})
