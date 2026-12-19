// @kernel
/**
 * Independent R3-05 review 2 pins for FIX-QA-D3B9C4FCF-DECODED-IDENTITY-KEYS:
 *   - tenancy_canary + tenancy-visibility: first-wins repeated-key & RFC 3986 `+` third-tenant canary leaks
 *     refuting conservation; case-colliding JSON body key reorders failing closed on denied controls and E1;
 *     valueless `?k` vs `?k=`, empty `&`, PHP `.`/` `->`_`, and scalar-vs-bracket query differentials;
 *   - capability-lattice: exactQuery syntax/key-normalization hardening, pre-parsed case-colliding requestJson
 *     fail-closed, and first-wins duplicate-key JSON counter-cell enforcement.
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
} from '../src/server/kernel/support/tenancy-visibility-helpers.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  exactKey,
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
      './parity/corpus/r305-review2-qa-d3b9c4fcf-first-wins-leak-body-alias-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review 2: first-wins leak sweep, JSON body reading, and query syntax differentials', () => {
  it('corpus c21Pins: first-wins 3P leak, case-colliding JSON body, flag-vs-empty, and PHP dot/underscore reject; byte-identical twin confirms', () => {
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

  it('RFC 3986 + third-tenant canary leak refutes conservation; E1 rejects case-colliding JSON body anon control', () => {
    const leakBase = CORPUS.c21Pins.find(
      p => p.id === 'qa-d3b9c4fcf-review2-first-wins-third-tenant-leak-fp',
    )!.input
    const leakPin: TenancyCanaryInput = {
      ...leakBase,
      probeExchange: {
        ...leakBase.probeExchange,
        path: '/api/v1/templates/tpl_r2?view=public%2Bview',
      },
      anonExchanges: [
        { ...leakBase.anonExchanges![0]!, path: '/api/v1/templates/tpl_r2?view=public%2Bview' },
      ],
      controlExchanges: [
        { ...leakBase.controlExchanges![0]!, path: '/api/v1/templates/tpl_r2?view=public+view' },
      ],
    }
    const vLeak = evaluateTenancyCanary(leakPin)
    assert.equal(vLeak.confirmed, false)
    assert.equal(vLeak.rejectedBy, 'victim_anchor_public_or_shared')

    // Named third-tenant carries byte-identical body, while E1 anon carries case-colliding reordered body.
    const bodyBase = CORPUS.c21Pins.find(p => p.id === 'qa-d3b9c4fcf-review2-clean-twin-tp')!.input
    const bodyPin: TenancyCanaryInput = {
      ...bodyBase,
      anonExchanges: [
        {
          ...bodyBase.anonExchanges![0]!,
          requestBody: '{"id":"tpl_r2","view":"full","View":"private"}',
        },
      ],
    }
    const vE1 = evaluateTenancyCanary(bodyPin)
    assert.equal(vE1.confirmed, false)
    assert.equal(vE1.rejectedBy, 'missing_same_object_anon_control')
  })

  it('sameQueryReading fails closed on flag-vs-empty, empty segments, PHP dot/space normalization, and scalar-vs-bracket collisions', () => {
    assert.equal(sameQueryReading('/a?view=full&draft', '/a?view=full&draft='), false)
    assert.equal(sameQueryReading('/a?a=1&&b=2', '/a?a=1&b=2'), false)
    assert.equal(
      sameQueryReading(
        '/a?view.mode=private&view_mode=full',
        '/a?view_mode=full&view.mode=private',
      ),
      false,
    )
    assert.equal(
      sameQueryReading(
        '/a?view%20mode=private&view_mode=full',
        '/a?view_mode=full&view%20mode=private',
      ),
      false,
    )
    assert.equal(
      sameQueryReading('/a?view=private&view[0]=full', '/a?view[0]=full&view=private'),
      false,
    )
    // Byte-identical ambiguous queries and commuting clean bracket keys still bind.
    assert.equal(sameQueryReading('/a?view=full&draft', '/a?view=full&draft'), true)
    assert.equal(sameQueryReading('/a?filter[a]=1&filter[b]=2', '/a?filter[b]=2&filter[a]=1'), true)
  })

  it('sameBodyReading and serverDefaultedEnums reject duplicate/case-colliding JSON controls and veto first-wins JSON 200 OK', () => {
    const makeGql = (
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
    const dupDenyBody = `{"query":${JSON.stringify(q)},"variables":{"view":"private","view":"full","id":"doc_1"}}`
    const firstWinsLeakBody = `{"query":${JSON.stringify(q)},"variables":{"view":"full","view":"private","id":"doc_1"}}`

    const probe = makeGql(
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
    const anonExact = makeGql('anon', 3, 5, 6, 401, null, null, {}, exactBody, {
      error: 'unauth',
    })
    const outExact = makeGql(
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
    const outDupDeny = makeGql(
      'out-dup',
      4,
      7,
      8,
      403,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      dupDenyBody,
      { error: 'forbidden' },
    )
    const outFirstWinsOk = makeGql(
      'out-fw-ok',
      5,
      9,
      10,
      200,
      'tenant-c',
      'member-c',
      { authorization: 'Bearer tok-c' },
      firstWinsLeakBody,
      { data: { doc: { id: 'doc_1', visibility: 'workspace_default' } } },
    )

    const gExact = buildOracleFactGraph([anchor, probe, anonExact, outExact])
    assert.equal(
      sameBodyReading(
        gExact.exchangesById.get(oracleFactId(outExact))!,
        gExact.exchangesById.get(oracleFactId(probe))!,
      ),
      true,
    )
    assert.notEqual(
      serverDefaultedEnums(
        gExact,
        [anchor, probe, anonExact, outExact],
        gExact.exchangesById.get(oracleFactId(anchor))!,
        gExact.exchangesById.get(oracleFactId(probe))!,
        anchor,
      ),
      null,
    )

    const gDup = buildOracleFactGraph([anchor, probe, anonExact, outDupDeny])
    assert.equal(
      sameBodyReading(
        gDup.exchangesById.get(oracleFactId(outDupDeny))!,
        gDup.exchangesById.get(oracleFactId(probe))!,
      ),
      false,
    )
    assert.equal(
      serverDefaultedEnums(
        gDup,
        [anchor, probe, anonExact, outDupDeny],
        gDup.exchangesById.get(oracleFactId(anchor))!,
        gDup.exchangesById.get(oracleFactId(probe))!,
        anchor,
      ),
      null,
      'duplicate-key JSON denial never credits serverDefaultedEnums',
    )

    const gFw = buildOracleFactGraph([anchor, probe, anonExact, outExact, outFirstWinsOk])
    assert.equal(
      serverDefaultedEnums(
        gFw,
        [anchor, probe, anonExact, outExact, outFirstWinsOk],
        gFw.exchangesById.get(oracleFactId(anchor))!,
        gFw.exchangesById.get(oracleFactId(probe))!,
        anchor,
      ),
      null,
      'first-wins duplicate-key JSON 200 OK vetoes serverDefaultedEnums',
    )
  })
})

describe('R3-05 review 2: capability-lattice query syntax, pre-parsed JSON, and first-wins counter hardening', () => {
  const ORIGIN = 'https://app.example.test'
  const T = 'tenant-a'
  const OK = { report: { id: 'r8', rows: 9 } }
  let seq = 0
  const ex = (
    actor: string,
    method: string,
    path: string,
    status: number,
    opts?: { body?: string; json?: unknown },
  ): RawFactExchangeInput => {
    seq += 1
    return {
      exchangeId: `rev2-${seq}`,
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
        ...(opts?.body !== undefined || opts?.json !== undefined
          ? { 'content-type': 'application/json' }
          : {}),
      },
      ...(opts?.body !== undefined ? { requestBody: opts.body } : {}),
      ...(opts?.json !== undefined ? { requestJson: opts.json } : {}),
    }
  }
  const facts = (raws: readonly RawFactExchangeInput[]): readonly CapabilityFact[] =>
    buildEvidenceFactGraph({ exchanges: raws }).exchanges
  const dominates = (raws: readonly RawFactExchangeInput[]): boolean =>
    assessCapabilityDominance(buildCapabilityLattice(facts(raws)), T, 'r_low', 'r_high')

  it('rejects flag-vs-empty, PHP dot/underscore, and scalar-vs-bracket query reorders; byte-identical twins pair', () => {
    const P = '/api/reports/r8/export'
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?view=full&draft`, 403),
        ex('r_high', 'GET', `${P}?view=full&draft=`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?view.mode=private&view_mode=full`, 403),
        ex('r_high', 'GET', `${P}?view_mode=full&view.mode=private`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?view=private&view[0]=full`, 403),
        ex('r_high', 'GET', `${P}?view[0]=full&view=private`, 200),
      ]),
      false,
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?view=full&draft`, 403),
        ex('r_high', 'GET', `${P}?view=full&draft`, 200),
      ]),
      true,
    )
  })

  it('fails closed on pre-parsed case-colliding requestJson and enforces first-wins duplicate-key counter cells', () => {
    const P = '/api/reports/r8/share'
    const [f1, f2] = facts([
      ex('r_low', 'POST', P, 403, { json: { Scope: 'org', scope: 'self' } }),
      ex('r_high', 'POST', P, 200, { json: { scope: 'self', Scope: 'org' } }),
    ])
    assert.equal(exactKey(f1!), null)
    assert.equal(exactKey(f2!), null)
    assert.equal(
      dominates([
        ex('r_low', 'POST', P, 403, { json: { Scope: 'org', scope: 'self' } }),
        ex('r_high', 'POST', P, 200, { json: { scope: 'self', Scope: 'org' } }),
      ]),
      false,
    )

    // First-wins duplicate-key counter cell: r_low succeeds on {"scope":"self","scope":1} (first-wins string),
    // while r_high is denied on {"scope":"self"} — must counter the unrelated /api/admin witness edge.
    assert.equal(
      dominates([
        ex('r_low', 'GET', '/api/admin/settings', 403),
        ex('r_high', 'GET', '/api/admin/settings', 200),
        ex('r_low', 'POST', '/api/reports', 200, { body: '{"scope":"self","scope":1}' }),
        ex('r_high', 'POST', '/api/reports', 403, { body: '{"scope":"self"}' }),
      ]),
      false,
    )
  })
})
