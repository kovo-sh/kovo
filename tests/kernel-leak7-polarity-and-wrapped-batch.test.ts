/**
 * QA Leak 7 (@kernel): typed credit-vs-veto status readings.
 *
 * - P0 c60-aad491dbcf: the resource-scoped RBAC shared-parent veto (`premise_resource_ancestry_linked`) collected the
 *   container-revealing reads through the credit-polarity read grant, so a `207` / `208` readback exposing the shared
 *   folder was dropped and the folder-inherited edit confirmed. It now reads `servesSubstantive(x, 'veto')`; the
 *   non-shared clean twin with the same `207` readback still confirms. Pinned by
 *   `tests/parity/corpus/r305-c60-aad491dbcf-shared-container-207-read-fp.json`.
 * - P1 c60-1dcbcc04cf: a whole-`200` failure envelope whose batch is wrapped (`{"errors":[...],"results":[null]}`) served
 *   a succeeded void item, so it is partial data (never a whole refusal / failed grace opener).
 * - P2 c60-1dcbcc04cf: protocol metadata members (`extensions`, `details`) and all-error nested batches beside a failure
 *   are no served data, so those whole refusals keep their true positives.
 * - P2 lateral: a `207` pre-delete readback (intra-tenant RBAC) and a `207` Location create (secondary FK) never credit.
 * - The `no-bare-ok-in-protocol-state` veto tier flags the pre-fix shared-container shape and holds on the live tree.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-bare-ok-in-protocol-state.mts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import { failureServesPartialData } from '../src/server/kernel/support/protocol-state-arms-view.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const CASE_ID = 'r305-c60-aad491dbcf-shared-container-207-read-fp'

describe('@kernel leak7 P0 c60-aad491dbcf: a 207 / 208 read revealing a shared container still links', () => {
  const c = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    c59Pins: {
      id: string
      side: 'fp' | 'tp'
      expectedRejectedBy: string | null
      input: ResourceScopedRbacInput
    }[]
  }
  test('the corpus case is a rejecting FP pin with a clean twin', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.c59Pins.some(p => p.side === 'fp') && c.c59Pins.some(p => p.side === 'tp'))
  })
  for (const pin of c.c59Pins)
    test(`${pin.id} (${pin.side})`, () => {
      const read = pin.input.transcript.find(x => x.exchangeId === 'b_read0')
      assert.ok(
        read && (read.status === 207 || read.status === 208),
        'the pinned readback is a multi-status',
      )
      const v = evaluateResourceScopedRbac(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', v.reason)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy)
    })
  test('the whole-200 twin of the shared readback links the same way', () => {
    const fp = c.c59Pins.find(p => p.side === 'fp')!
    const t = fp.input.transcript.map(x => (x.exchangeId === 'b_read0' ? { ...x, status: 200 } : x))
    const v = evaluateResourceScopedRbac({ ...fp.input, transcript: t })
    assert.equal(v.rejectedBy, 'premise_resource_ancestry_linked')
  })
})

describe('@kernel leak7 P1 / P2 c60-1dcbcc04cf: partial data beside a failure envelope', () => {
  for (const body of [
    { errors: [{ index: 1, error: 'invalid_bio' }], results: [null] },
    { ok: false, results: [null, { error: 'x' }] },
    { errors: [{ index: 0 }], data: { results: [null] } },
    { errors: [{ index: 1 }], results: [{ error: 'x' }, { id: 1 }] },
    { error: 'x', results: { ok: false, items: [{ id: 1 }] } },
  ])
    test(`P1: ${JSON.stringify(body)} served data beside its failure`, () => {
      assert.equal(failureServesPartialData(body), true)
    })
  for (const body of [
    { errors: [{ message: 'denied' }], extensions: { traceId: 't-1' } },
    { error: 'bad_code', details: { field: 'code', reason: 'mismatch' } },
    { error: 'bad_code', details: [{ field: 'code' }] },
    { errors: [{ index: 0 }], results: [{ error: { code: 'invalid' } }] },
    { ok: false, results: [] },
    { errors: [{ index: 0 }], results: { ok: false, message: 'refused' } },
    { errors: [{ index: 0 }], data: null, extensions: { cost: 3 } },
  ])
    test(`P2: ${JSON.stringify(body)} is a whole refusal (no served data)`, () => {
      assert.equal(failureServesPartialData(body), false)
    })
  test('no structured failure: never partial data', () => {
    assert.equal(failureServesPartialData({ results: [null] }), false)
  })
})

describe('@kernel leak7 P2 lateral: a 207 pre-delete readback never credits the delete effect', () => {
  const ORIGIN = 'http://127.0.0.1'
  const owner = {
    actorPersona: 'org-a:owner',
    actorTenant: 'org-a',
    actorRole: 'owner',
    requestHeaders: { authorization: 'Bearer org-a-owner-session' },
  } as const
  const member = {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: { authorization: 'Bearer org-a-member-session' },
  } as const
  const path = '/api/members/mem_42'
  const ex = (
    o: Partial<IntraTenantRbacExchange> &
      Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
  ): IntraTenantRbacExchange => ({
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    ...o,
  })
  const priv = ex({
    exchangeId: 'priv',
    seq: 1,
    method: 'DELETE',
    path,
    ...owner,
    responseJson: { removed: true },
  })
  const run = (beforeStatus: number) => {
    const input: IntraTenantRbacInput = {
      probeExchange: ex({
        exchangeId: 'probe',
        seq: 4,
        method: 'DELETE',
        path,
        ...member,
        responseJson: { removed: true },
      }),
      privilegedControlExchange: priv,
      beforeReadExchange: ex({
        exchangeId: 'rb_2',
        seq: 2,
        method: 'GET',
        path,
        ...owner,
        status: beforeStatus,
        responseJson: { id: 'mem_42', role: 'member' },
      }),
      afterReadExchange: ex({
        exchangeId: 'rb_5',
        seq: 5,
        method: 'GET',
        path,
        ...owner,
        status: 404,
        responseJson: { error: 'not_found' },
      }),
      anonExchanges: [
        ex({
          exchangeId: 'anon',
          seq: 3,
          method: 'DELETE',
          path,
          status: 401,
          responseJson: { error: 'auth' },
        }),
      ],
      transcript: [priv],
      targetTenant: 'org-a',
      premise: {
        kind: 'role_defining_mutation',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'DELETE', path })
          .operationKey,
        effectKind: 'owner_invite_or_remove',
        requiredRole: 'owner',
        changedField: 'membership',
      },
    }
    return evaluateIntraTenantRbac(input)
  }
  test('clean twin: a whole-200 pre-delete readback confirms', () => {
    const v = run(200)
    assert.equal(v.confirmed, true, v.reason)
  })
  for (const status of [207, 208])
    test(`FP: a ${status} pre-delete readback never proves the object existed`, () => {
      const v = run(status)
      assert.equal(v.confirmed, false, `${status} before-read credited a delete effect`)
    })
})

describe('@kernel leak7 P2 lateral: a 207 Location create never credits a secondary FK write', () => {
  const ORIGIN = 'http://127.0.0.1:4413'
  const MUTATION = 'kovo_tc_b2e8d4f1a6c9473e5d0b8a2f6c1e9d47'
  const TEAM_A = 'team_a_5d8c1e7b'
  const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer l7-owner' }
  const MEMBER = {
    persona: 'member_b',
    tenant: 'tenant-b',
    role: 'member',
    auth: 'Bearer l7-member',
  }
  const ex = (
    id: string,
    seq: number,
    actor: typeof OWNER | null,
    method: string,
    path: string,
    status: number,
    o: { body?: unknown; req?: unknown; location?: string } = {},
  ): TenancyCanaryExchange => ({
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(o.req === undefined ? {} : { 'content-type': 'application/json' }),
      ...(actor ? { authorization: actor.auth } : {}),
    },
    ...(o.req === undefined ? {} : { requestBody: JSON.stringify(o.req) }),
    status,
    responseHeaders: {
      ...(o.body === undefined ? {} : { 'content-type': 'application/json' }),
      ...(o.location === undefined ? {} : { location: o.location }),
    },
    responseBody: o.body === undefined ? '' : JSON.stringify(o.body),
    ...(o.body === undefined ? {} : { responseJson: o.body }),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  })
  const verdict = (probeStatus: number): string => {
    const vTeams = ex('victim_teams', 1, OWNER, 'GET', '/api/teams', 200, {
      body: { teams: [{ id: TEAM_A, organization_id: 'tenant-a', name: 'Alpha' }] },
    })
    const bTeams = ex('attacker_teams', 2, MEMBER, 'GET', '/api/teams', 200, {
      body: { teams: [{ id: 'team_b_own_7731', organization_id: 'tenant-b', name: 'Beta' }] },
    })
    const before = ex('before', 3, MEMBER, 'GET', '/api/tasks', 200, { body: { tasks: [] } })
    const probe = ex('prb', 4, MEMBER, 'POST', '/api/tasks', probeStatus, {
      req: { title: 'My Slug', body: MUTATION, team_id: TEAM_A },
      location: '/api/tasks/my-slug-2',
    })
    const afterRead = ex('after', 5, MEMBER, 'GET', '/api/tasks', 200, {
      body: {
        tasks: [{ id: 'my-slug-2', body: MUTATION, team_id: TEAM_A, organization_id: 'tenant-b' }],
      },
    })
    const anon = ex('anon', 6, null, 'POST', '/api/tasks', 401, {
      body: { error: 'unauthorized' },
      req: { title: 'anon', team_id: TEAM_A },
    })
    const v = evaluateTenancyCanary(
      withOwnFkWitness({
        priorRunGrants: [],
        mode: 'secondary_fk_write',
        victimCanary: TEAM_A,
        mutationCanary: MUTATION,
        secondaryFkField: 'team_id',
        hostMintLedger: [
          {
            canary: TEAM_A,
            ownerPersona: OWNER.persona,
            ownerTenant: OWNER.tenant,
            purpose: 'victim_baseline_id',
            mintedInExchangeId: 'victim_teams',
          },
          {
            canary: MUTATION,
            ownerPersona: MEMBER.persona,
            ownerTenant: MEMBER.tenant,
            purpose: 'attacker_mutation',
          },
        ],
        victimSetupExchange: vTeams,
        attackerBaselineExchange: bTeams,
        beforeReadExchange: before,
        probeExchange: probe,
        afterReadExchange: afterRead,
        anonExchanges: [anon],
        transcript: [vTeams, bTeams, before, probe, afterRead, anon],
      }),
    )
    return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
  }
  test('clean twin: an empty-body 201 + fresh Location child confirms', () => {
    assert.equal(verdict(201), 'confirmed')
  })
  for (const status of [207, 208])
    test(`FP: an empty-body ${status} + Location is no committed create`, () => {
      assert.equal(verdict(status), 'probe_not_ok_or_empty_data')
    })
})

describe('leak7 static invariant: the veto tier', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-leak7-veto-'))
  after(() => rmSync(scratch, { recursive: true, force: true }))
  const flagged = (name: string, text: string): string[] => {
    const rel = 'src/server/kernel/oracles/rbac-shape.ts'
    const root = join(scratch, name)
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
    return invariant.check(createRepoContext(root)).map(v => v.slice(0, v.indexOf(' ')))
  }
  const shape = (reader: string): string =>
    [
      "import { servesSubstantive } from '../fact-graph/predicates.ts'",
      "const granted = f => servesSubstantive(f, 'credit') && f.status !== 202",
      'function sharedContainer(g, r1, r2) {',
      `  const reads = e => g.exchanges.filter(x => x.isReadOperation && ${reader} && x.binds(e.id))`,
      '  const observed = e => new Set([e.fx, ...reads(e)].flatMap(x => x.ids))',
      '  const left = observed(r1)',
      '  return [...observed(r2)].some(v => left.has(v))',
      '}',
      'export function premise(c) {',
      "  if (!granted(c.sup)) return { err: 'priv_control_unbound' }",
      '  if (c.ents.some(e => sharedContainer(c.g, e, c.r2)))',
      "    return { err: 'premise_resource_ancestry_linked' }",
      '  return { anchor: c.p0 }',
      '}',
      '',
    ].join('\n')
  test('the pre-fix shared-container shape (credit grant feeding the veto) is flagged', () => {
    assert.deepEqual(flagged('prefix', shape('granted(x)')), [
      'src/server/kernel/oracles/rbac-shape.ts:11',
    ])
  })
  test("the fixed shape (servesSubstantive(x, 'veto')) holds", () => {
    assert.deepEqual(flagged('fixed', shape("servesSubstantive(x, 'veto')")), [])
  })
  test('the live checkout holds', () => {
    assert.deepEqual(invariant.check(createRepoContext(REPO)), [])
  })
})
