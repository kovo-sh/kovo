// @kernel
/**
 * Independent R3-05 review 4 pins for FIX-QA-D3B9C4FCF-DECODED-IDENTITY-KEYS:
 *   - tenancy_canary + tenancy-visibility: unauth non-victim 200 OK veto under duplicate/case-colliding JSON body
 *     aliases; bracket-array, dot-vs-bracket, and double-? query aliases plus mixed exact-duplicate/case-colliding
 *     wire-order JSON and depth > 8 case-colliding JSON leaks refuting conservation and serverDefaultedEnums;
 *     trailing-after-`]` query syntax failing closed;
 *   - capability-lattice: capitalized non-colliding witness vs case-colliding counter cells, mixed wire-order JSON
 *     counter cells, and evaluateSuperiorTargetMutation readback veto guards across PHP `.`/leading-space, double-?,
 *     bracket-array, dot-vs-bracket, capitalized-vs-case-colliding JSON, and mixed wire-order JSON aliases.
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
      './parity/corpus/r305-review4-qa-d3b9c4fcf-unauth-veto-wire-order-alias-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review 4: unauth 200 alias veto, structural query aliases, and wire-order JSON folding', () => {
  it('corpus c21Pins: unauth dup-200 veto, bracket-array leak, mixed wire-order JSON leak, and double-? leak reject; clean twin confirms', () => {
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

  it('unauth mode also vetoes a non-victim 200 OK carrying a case-colliding GraphQL JSON body', () => {
    const base = CORPUS.c21Pins.find(
      p => p.id === 'qa-d3b9c4fcf-review4-unauth-graphql-dup-200-veto-fp',
    )!.input
    const casePin: TenancyCanaryInput = {
      ...base,
      controlExchanges: [
        base.controlExchanges![0]!,
        {
          ...base.controlExchanges![1]!,
          requestBody:
            '{"query":"query GetDoc($id: ID!, $view: String) { doc(id: $id, view: $view) { id description } }","variables":{"id":"tpl_r4","view":"full","View":"summary"}}',
        },
      ],
    }
    const v = evaluateTenancyCanary(casePin)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'missing_same_operation_denied_control')
  })

  it('vetoQueryMayAlias, sameQueryReading, and serverDefaultedEnums handle bracket/dot/double-?, trailing-], deep JSON, and mixed wire-order JSON', () => {
    assert.equal(vetoQueryMayAlias('/a?view[]=full', '/a?view[0]=full'), true)
    assert.equal(vetoQueryMayAlias('/a?view.a=full', '/a?view[a]=full'), true)
    assert.equal(vetoQueryMayAlias('/a??view=full', '/a?view=full'), true)
    assert.equal(vetoQueryMayAlias('/a?view[0]=full', '/a?view[1]=full'), false)
    assert.equal(
      sameQueryReading('/a?a[b]x=private&a[b]y=full', '/a?a[b]y=full&a[b]x=private'),
      false,
    )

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
    const q = 'query GetDoc($arg: JSON) { doc(arg: $arg) { id visibility } }'
    const deep = (leaf: string) => `{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":${leaf}}}}}}}}}}`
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

    // Depth > 8 case-colliding GraphQL 200 OK vetoes serverDefaultedEnums.
    const deepProbeBody = `{"query":${JSON.stringify(q)},"variables":${deep('{"id":"doc_1","view":"full"}')}}`
    const deepLeakBody = `{"query":${JSON.stringify(q)},"variables":${deep('{"id":"doc_1","View":"full","view":"summary"}')}}`
    const probe = mk(
      'probe',
      2,
      3,
      4,
      200,
      'tenant-a',
      'member-a',
      { authorization: 'Bearer tok-a' },
      deepProbeBody,
      { data: { doc: { id: 'doc_1', visibility: 'workspace_default' } } },
    )
    const anonDeny = mk('anon', 3, 5, 6, 401, null, null, {}, deepProbeBody, { error: 'unauth' })
    const outDeny = mk(
      'out',
      4,
      7,
      8,
      403,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      deepProbeBody,
      { error: 'forbidden' },
    )
    const outDeepOk = mk(
      'out-deep-ok',
      5,
      9,
      10,
      200,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      deepLeakBody,
      { data: { doc: { id: 'doc_1', visibility: 'workspace_default' } } },
    )
    const g = buildOracleFactGraph([anchor, probe, anonDeny, outDeny, outDeepOk])
    assert.equal(
      serverDefaultedEnums(
        g,
        [anchor, probe, anonDeny, outDeny, outDeepOk],
        g.exchangesById.get(oracleFactId(anchor))!,
        g.exchangesById.get(oracleFactId(probe))!,
        anchor,
      ),
      null,
      'depth > 8 case-colliding GraphQL 200 OK vetoes serverDefaultedEnums',
    )

    // Mixed exact-duplicate + case-colliding wire-order GraphQL 200 OK vetoes serverDefaultedEnums.
    const mixProbeBody = JSON.stringify({
      query: q,
      variables: { id: 'doc_1', view: 'full', mode: 'all' },
    })
    const mixLeakBody = `{"query":${JSON.stringify(q)},"variables":{"id":"doc_1","view":"draft","\\u0056iew":"hidden","view":"full","mode":"none","Mode":"all"}}`
    const mProbe = { ...probe, exchangeId: 'm-probe', requestBody: mixProbeBody }
    const mAnon = { ...anonDeny, exchangeId: 'm-anon', requestBody: mixProbeBody }
    const mOut = { ...outDeny, exchangeId: 'm-out', requestBody: mixProbeBody }
    const mOk = { ...outDeepOk, exchangeId: 'm-ok', requestBody: mixLeakBody }
    const gm = buildOracleFactGraph([anchor, mProbe, mAnon, mOut, mOk])
    assert.equal(
      serverDefaultedEnums(
        gm,
        [anchor, mProbe, mAnon, mOut, mOk],
        gm.exchangesById.get(oracleFactId(anchor))!,
        gm.exchangesById.get(oracleFactId(mProbe))!,
        anchor,
      ),
      null,
      'mixed exact-duplicate + case-colliding wire-order JSON 200 OK vetoes serverDefaultedEnums',
    )
  })
})

describe('R3-05 review 4: capability-lattice capitalized/wire-order JSON counters and PHP/bracket readback guards', () => {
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
      exchangeId: `rev4-${seq}`,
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

  it('rejects trailing-after-] query reorders and enforces capitalized-witness and mixed wire-order JSON counter cells', () => {
    assert.equal(
      dominates([
        ex('r_low', 'GET', '/api/reports/r9?a[b]x=private&a[b]y=full', 403),
        ex('r_high', 'GET', '/api/reports/r9?a[b]y=full&a[b]x=private', 200),
      ]),
      false,
    )
    // Capitalized non-colliding witness vs case-colliding / lowercase counter cell.
    assert.equal(
      dominates([
        ex('r_low', 'POST', '/api/reports', 403, { body: '{"Scope":"org"}' }),
        ex('r_high', 'POST', '/api/reports', 200, { body: '{"Scope":"org"}' }),
        ex('r_low', 'POST', '/api/reports', 200, { body: '{"scope":"org","Scope":1}' }),
      ]),
      false,
    )
    // Mixed exact-duplicate + case-colliding wire-order counter cell.
    assert.equal(
      dominates([
        ex('r_low', 'GET', '/api/admin/settings', 403),
        ex('r_high', 'GET', '/api/admin/settings', 200),
        ex('r_low', 'POST', '/api/reports', 200, {
          body: '{"a":1,"A":2,"a":"s","b":1,"B":"s"}',
        }),
        ex('r_high', 'POST', '/api/reports', 403, { body: '{"a":"s","b":"s"}' }),
      ]),
      false,
    )
  })

  it('evaluateSuperiorTargetMutation rejects restored access across PHP, double-?, bracket/dot, capitalized JSON, and mixed wire-order JSON aliases', () => {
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

    for (const [beforePath, restorePath] of [
      ['/api/reports/r1?filter_mode=all', '/api/reports/r1?filter.mode=all'],
      ['/api/reports/r1?filter_mode=all', '/api/reports/r1?%20filter_mode=all'],
      ['/api/reports/r1?filter_mode=all', '/api/reports/r1??filter_mode=all'],
      ['/api/reports/r1?view[0]=all', '/api/reports/r1?view[]=all'],
      ['/api/reports/r1?view[a]=all', '/api/reports/r1?view.a=all'],
    ] as const) {
      const res = buildRound(beforePath, undefined, { path: restorePath })
      assert.equal(res.ok, false, `${beforePath} vs ${restorePath} must reject`)
      assert.equal(res.rejectedBy, 'target_access_restored')
    }

    for (const [beforeBody, restoreBody] of [
      ['{"Scope":"org"}', '{"scope":"org","Scope":1}'],
      ['{"a":"s","b":"s"}', '{"a":1,"A":2,"a":"s","b":1,"B":"s"}'],
    ] as const) {
      const res = buildRound('/api/reports/r1', beforeBody, {
        path: '/api/reports/r1',
        body: restoreBody,
      })
      assert.equal(res.ok, false, `${beforeBody} vs ${restoreBody} must reject`)
      assert.equal(res.rejectedBy, 'target_access_restored')
    }

    const clean = buildRound('/api/reports/r1?view[0]=all', undefined, {
      path: '/api/reports/r1?view[1]=all',
    })
    assert.equal(clean.ok, true)
  })
})
