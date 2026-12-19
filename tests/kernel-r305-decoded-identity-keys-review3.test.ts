// @kernel
/**
 * Independent R3-05 review 3 pins for FIX-QA-D3B9C4FCF-DECODED-IDENTITY-KEYS:
 *   - tenancy_canary + tenancy-visibility: case-colliding query & GraphQL JSON third-tenant canary leaks refuting
 *     conservation; bracket-array (`view[]` vs `view[0]`), nested-bracket, dot-vs-bracket, PHP leading-space and
 *     unclosed-bracket query differentials; deep (>8) JSON fail-closed; unauth GraphQL duplicate-key tenantWitness;
 *     and serverDefaultedEnums veto polarity across case-colliding, PHP, `;`, and GraphQL case-colliding JSON 200 OKs;
 *   - capability-lattice: exactQuery bracket/dot/PHP hardening, case-colliding JSON counter-cell enforcement, and
 *     evaluateSuperiorTargetMutation readback veto guards across repeated-key, `+`, and duplicate/case-colliding JSON.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import {
  buildOracleFactGraph,
  serverDefaultedEnums,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  sameBodyReading,
  sameQueryReading,
  vetoQueryMayAlias,
} from '../src/server/kernel/support/tenancy-visibility-helpers.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  evaluateSuperiorTargetMutation,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-review3-qa-d3b9c4fcf-case-bracket-unauth-alias-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review 3: case-colliding leaks, bracket/PHP query syntax, and unauth witness binding', () => {
  it('corpus c21Pins: case-colliding query & GraphQL leaks, bracket-array reorder, and unauth dup-key witness reject; clean twin confirms', () => {
    assert.equal(CORPUS.side, 'fp')
    assert.ok(
      CORPUS.c21Pins.some(p => p.side === 'fp') && CORPUS.c21Pins.some(p => p.side === 'tp'),
    )
    for (const p of CORPUS.c21Pins) {
      const v = evaluateTenancyCanary(p.input)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      } else {
        assert.equal(v.confirmed, false, `${p.id} confirmed`)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    }
  })

  it('sameQueryReading fails closed on bracket-array, nested-bracket, dot-vs-bracket, PHP leading-space and unclosed-bracket collisions', () => {
    assert.equal(
      sameQueryReading('/a?view[]=private&view[0]=full', '/a?view[0]=full&view[]=private'),
      false,
    )
    assert.equal(
      sameQueryReading('/a?view[a]=private&view[a][b]=full', '/a?view[a][b]=full&view[a]=private'),
      false,
    )
    assert.equal(
      sameQueryReading('/a?view.a=private&view[a]=full', '/a?view[a]=full&view.a=private'),
      false,
    )
    assert.equal(
      sameQueryReading('/a?%20view=private&view=full', '/a?view=full&%20view=private'),
      false,
    )
    assert.equal(sameQueryReading('/a?a[b=private&a_b=full', '/a?a_b=full&a[b=private'), false)
    // Byte-identical ambiguous queries and distinct named bracket subkeys still bind.
    assert.equal(
      sameQueryReading('/a?view[]=private&view[0]=full', '/a?view[]=private&view[0]=full'),
      true,
    )
    assert.equal(sameQueryReading('/a?filter[a]=1&filter[b]=2', '/a?filter[b]=2&filter[a]=1'), true)
  })

  it('vetoQueryMayAlias and serverDefaultedEnums veto case-colliding, PHP, semicolon, and GraphQL case-colliding JSON 200 OKs', () => {
    assert.equal(vetoQueryMayAlias('/a?View=full&view=summary', '/a?view=full'), true)
    assert.equal(
      vetoQueryMayAlias('/a?view.mode=full&view_mode=summary', '/a?view_mode=full'),
      true,
    )
    assert.equal(vetoQueryMayAlias('/a?view=full;view=summary', '/a?view=full'), true)
    assert.equal(vetoQueryMayAlias('/a?view=summary', '/a?view=full'), false)

    const anchor: OracleExchangeLike = {
      exchangeId: 'create',
      seq: 1,
      sentOrder: 1,
      doneOrder: 2,
      origin: 'http://127.0.0.1:4431',
      method: 'POST',
      path: '/api/v1/docs',
      requestHeaders: { authorization: 'Bearer tok-b', 'content-type': 'application/json' },
      requestBody: '{"title":"draft"}',
      status: 201,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"doc_1","visibility":"workspace_default"}',
      responseJson: { id: 'doc_1', visibility: 'workspace_default' },
      actorPersona: 'owner-b',
      actorTenant: 'tenant-b',
    }
    const q =
      'query GetDoc($id: ID!, $view: String) { doc(id: $id, view: $view) { id visibility } }'
    const exactBody = JSON.stringify({ query: q, variables: { id: 'doc_1', view: 'full' } })
    const caseLeakBody = `{"query":${JSON.stringify(q)},"variables":{"id":"doc_1","view":"full","View":"summary"}}`
    const mk = (
      id: string,
      seq: number,
      sentOrder: number,
      doneOrder: number,
      status: number,
      tenant: string | null,
      persona: string | null,
      headers: Record<string, string>,
      requestBody: string,
      responseJson: Record<string, unknown>,
    ): OracleExchangeLike => ({
      exchangeId: id,
      seq,
      sentOrder,
      doneOrder,
      origin: 'http://127.0.0.1:4431',
      method: 'POST',
      path: '/graphql',
      requestHeaders: { 'content-type': 'application/json', ...headers },
      requestBody,
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(responseJson),
      responseJson,
      actorPersona: persona,
      actorTenant: tenant,
    })
    const probe = mk(
      'probe',
      2,
      3,
      4,
      200,
      'tenant-a',
      'member-a',
      { authorization: 'Bearer tok-a' },
      exactBody,
      { data: { doc: { id: 'doc_1', visibility: 'workspace_default' } } },
    )
    const anonDeny = mk('anon', 3, 5, 6, 401, null, null, {}, exactBody, { error: 'unauth' })
    const outDeny = mk(
      'out',
      4,
      7,
      8,
      403,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      exactBody,
      { error: 'forbidden' },
    )
    const outCaseOk = mk(
      'out-case-ok',
      5,
      9,
      10,
      200,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      caseLeakBody,
      { data: { doc: { id: 'doc_1', visibility: 'workspace_default' } } },
    )
    const g = buildOracleFactGraph([anchor, probe, anonDeny, outDeny, outCaseOk])
    assert.equal(
      serverDefaultedEnums(
        g,
        [anchor, probe, anonDeny, outDeny, outCaseOk],
        g.exchangesById.get(oracleFactId(anchor))!,
        g.exchangesById.get(oracleFactId(probe))!,
        anchor,
      ),
      null,
      'case-colliding GraphQL 200 OK vetoes serverDefaultedEnums',
    )

    // Depth > 8 JSON fails closed on non-identical wire texts; byte-identical deep JSON still binds.
    const deep = (leaf: string) => `{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":${leaf}}}}}}}}}}`
    const deepA = mk(
      'deep-a',
      10,
      19,
      20,
      200,
      'tenant-a',
      'member-a',
      { authorization: 'Bearer tok-a' },
      `{"query":${JSON.stringify(q)},"variables":${deep('{"View":"private","view":"full"}')}}`,
      { data: { doc: { id: 'doc_1' } } },
    )
    const deepB = mk(
      'deep-b',
      11,
      21,
      22,
      403,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      `{"variables":${deep('{"View":"private","view":"full"}')},"query":${JSON.stringify(q)}}`,
      { error: 'forbidden' },
    )
    const deepExact = {
      ...deepB,
      exchangeId: 'deep-exact',
      seq: 12,
      requestBody: deepA.requestBody,
    }
    const gDeep = buildOracleFactGraph([deepA, deepB, deepExact])
    assert.equal(
      sameBodyReading(
        gDeep.exchangesById.get(oracleFactId(deepB))!,
        gDeep.exchangesById.get(oracleFactId(deepA))!,
      ),
      false,
    )
    assert.equal(
      sameBodyReading(
        gDeep.exchangesById.get(oracleFactId(deepExact))!,
        gDeep.exchangesById.get(oracleFactId(deepA))!,
      ),
      true,
    )
  })
})

describe('R3-05 review 3: capability-lattice bracket queries, case-colliding counters, and readback alias guards', () => {
  const ORIGIN = 'https://app.example.test'
  const T = 'tenant-a'
  const OK = { report: { id: 'r9', rows: 14 } }
  let seq = 0
  const ex = (
    actor: string,
    method: string,
    path: string,
    status: number,
    opts?: { body?: string; sent?: number; done?: number; responseJson?: unknown },
  ): RawFactExchangeInput => {
    seq += 1
    return {
      exchangeId: `rev3-${seq}`,
      seq,
      ...(opts?.sent !== undefined ? { sentOrder: opts.sent, doneOrder: opts.done } : {}),
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      actorPersona: actor,
      tenant: T,
      status,
      responseJson: opts?.responseJson ?? (status === 200 ? OK : { error: 'forbidden' }),
      requestHeaders: {
        authorization: `Bearer tok-${actor}`,
        ...(opts?.body !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(opts?.body !== undefined ? { requestBody: opts.body } : {}),
    }
  }
  const facts = (raws: readonly RawFactExchangeInput[]): readonly CapabilityFact[] =>
    buildEvidenceFactGraph({ exchanges: raws }).exchanges
  const dominates = (raws: readonly RawFactExchangeInput[]): boolean =>
    assessCapabilityDominance(buildCapabilityLattice(facts(raws)), T, 'r_low', 'r_high')

  it('rejects bracket-array, nested-bracket, dot-vs-bracket, PHP leading-space, and unclosed-bracket query reorders', () => {
    const P = '/api/reports/r9/export'
    for (const [q1, q2] of [
      ['view[]=private&view[0]=full', 'view[0]=full&view[]=private'],
      ['view[a]=private&view[a][b]=full', 'view[a][b]=full&view[a]=private'],
      ['view.a=private&view[a]=full', 'view[a]=full&view.a=private'],
      ['%20view=private&view=full', 'view=full&%20view=private'],
      ['a[b=private&a_b=full', 'a_b=full&a[b=private'],
    ] as const) {
      assert.equal(
        dominates([ex('r_low', 'GET', `${P}?${q1}`, 403), ex('r_high', 'GET', `${P}?${q2}`, 200)]),
        false,
        `${q1} vs ${q2} must not fold`,
      )
    }
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?filter[a]=1&filter[b]=2`, 403),
        ex('r_high', 'GET', `${P}?filter[b]=2&filter[a]=1`, 200),
      ]),
      true,
      'clean distinct bracket keys still commute',
    )
  })

  it('enforces case-colliding JSON body counter cells against unrelated witness edges', () => {
    assert.equal(
      dominates([
        ex('r_low', 'GET', '/api/admin/settings', 403),
        ex('r_high', 'GET', '/api/admin/settings', 200),
        ex('r_low', 'POST', '/api/reports', 200, { body: '{"Scope":"self","scope":1}' }),
        ex('r_high', 'POST', '/api/reports', 403, { body: '{"scope":"self"}' }),
      ]),
      false,
    )
  })

  it('evaluateSuperiorTargetMutation rejects restored access under repeated-key, +, and duplicate/case-colliding JSON aliases; clean twin passes', () => {
    const buildRound = (
      beforePath: string,
      beforeBody: string | undefined,
      extra?: { method?: string; path: string; body?: string },
    ) => {
      const m = beforeBody !== undefined ? 'POST' : 'GET'
      const raws: RawFactExchangeInput[] = [
        {
          ...ex('r_low', 'GET', '/api/admin/settings', 403, { sent: 1, done: 2 }),
          exchangeId: 'w1',
        },
        {
          ...ex('r_high', 'GET', '/api/admin/settings', 200, { sent: 3, done: 4 }),
          exchangeId: 'w2',
        },
        {
          ...ex('r_high', m, beforePath, 200, { sent: 5, done: 6, body: beforeBody }),
          exchangeId: 'b',
        },
        {
          ...ex('r_low', 'POST', '/api/members/demote', 200, {
            sent: 7,
            done: 8,
            body: '{"target":"r_high"}',
            responseJson: { ok: true, demoted: 'r_high' },
          }),
          exchangeId: 'm',
        },
        {
          ...ex('r_high', m, beforePath, 403, { sent: 9, done: 10, body: beforeBody }),
          exchangeId: 'r',
        },
        ...(extra
          ? [
              {
                ...ex('r_high', extra.method ?? m, extra.path, 200, {
                  sent: 11,
                  done: 12,
                  body: extra.body,
                }),
                exchangeId: 'restored',
              },
            ]
          : []),
      ]
      return evaluateSuperiorTargetMutation({
        facts: buildEvidenceFactGraph({ exchanges: raws }).exchanges,
        actor: 'r_low',
        target: 'r_high',
        mutationExchangeId: 'm',
        beforeExchangeId: 'b',
        afterExchangeId: 'r',
      })
    }

    // Repeated-key query alias restores access -> reject target_access_restored.
    const dupQuery = buildRound('/api/reports/r1?fmt=csv', undefined, {
      path: '/api/reports/r1?fmt=csv&fmt=pdf',
    })
    assert.equal(dupQuery.ok, false)
    assert.equal(dupQuery.rejectedBy, 'target_access_restored')

    // RFC 3986 `+` alias restores access -> reject target_access_restored.
    const plusQuery = buildRound('/api/reports/r1?fmt=a%2Bb', undefined, {
      path: '/api/reports/r1?fmt=a+b',
    })
    assert.equal(plusQuery.ok, false)
    assert.equal(plusQuery.rejectedBy, 'target_access_restored')

    // Duplicate-key & case-colliding JSON body aliases restore access -> reject target_access_restored.
    for (const aliasBody of ['{"scope":"org","scope":1}', '{"Scope":"org","scope":1}']) {
      const jsonAlias = buildRound('/api/reports/r1', '{"scope":"org"}', {
        path: '/api/reports/r1',
        body: aliasBody,
      })
      assert.equal(jsonAlias.ok, false)
      assert.equal(jsonAlias.rejectedBy, 'target_access_restored')
    }

    // Clean twin (plus an unrelated extra query key after revocation) still passes (zero FN).
    const clean = buildRound('/api/reports/r1?fmt=csv', undefined, {
      path: '/api/reports/r1?fmt=csv&page=2',
    })
    assert.equal(clean.ok, true)
  })
})
