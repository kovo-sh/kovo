/**
 * DJ-VIS S3 paired pins (< 2s, $0, no network): a premise-verified `intra_tenant_rbac` write with no HTTP-readable state
 * delta (a bodyless `204` with no readback, or a markup readback that binds no record) routes to Tier 2 as a
 * `structural_block` lead, while every clean twin stays a hard drop: an unpremised self-scoped `204` (CE-9), another
 * oracle's readback code (CE-10), a prober-only PRG flash echo (CE-11), and a public `204`. Plus the non-adaptive
 * single-candidate soft-200 corroboration read (CE-6): fixed lexicographic route, one send per `(origin, member)`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { corroborateSingleSoftDenial } from '../src/server/verify/coding-prove/prove-rbac-arm-broker.ts'
import { readbackless204Hint } from '../src/server/verify/coding-prove/prove-rbac-subreason-hints.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-witness-plumbing.ts'
import type {
  LiveDynamicDenialWitness,
  ResolveDynamicPremiseInput,
} from '../src/server/verify/inline/live-dynamic-role-premises-helpers.ts'
import { provenSoftDenial } from '../src/server/verify/inline/live-dynamic-soft-denial-proof.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  recordSequential,
  type SequentialDenialExchange,
} from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CACHE = '/api/project/1/cache'
const CANARY = 'kovo_rb_s3markup0a1b2c3d4e5f6071829'
const VERIFIED_PREMISE = {
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: `DELETE ${CACHE}`,
  requiredRole: 'admin',
  file: 'src/routes/project.ts',
  line: 12,
  symbol: 'requireAdmin',
  guardPattern: 'requireAdmin',
  scope: 'route',
}

interface FactSpec {
  readonly id: string
  readonly status: number
  readonly persona: string | null
  readonly method: string
  readonly path: string
  readonly body?: string
  readonly order: number
}
const fact = (f: FactSpec): KisFact => ({
  exchangeId: f.id,
  seq: f.order,
  sentOrder: 10 * f.order,
  doneOrder: 10 * f.order + 1,
  origin: ORIGIN,
  method: f.method,
  path: f.path,
  status: f.status,
  ...(f.body !== undefined
    ? { responseBody: f.body, responseHeaders: { 'content-type': 'text/html; charset=utf-8' } }
    : { responseBody: '' }),
  actorPersona: f.persona,
  actorTenant: f.persona ? 'tenant-a' : null,
  actorRole: f.persona === 'owner_a' ? 'admin' : f.persona ? 'member' : null,
  isAnonymous: f.persona === null,
})

function capsule(
  id: string,
  facts: readonly FactSpec[],
  o: {
    readonly reasonCode: string
    readonly oracle?: string
    readonly premise?: object | null
    readonly claims?: Record<string, unknown>
  },
): SealedKisRow {
  const snapshot = {
    schemaVersion: 1,
    oracle: o.oracle ?? 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode: o.reasonCode,
    failedStage: null,
    facts: facts.map(fact),
    personas: [],
    claims: {
      probe: facts[0]!.id,
      anonControls: facts.filter(f => f.persona === null).map(f => f.id),
      controls: [],
      transcript: null,
      ...o.claims,
    },
    canaries: [],
    policyPremise: o.premise === undefined ? VERIFIED_PREMISE : o.premise,
    verdict: {
      confirmed: false,
      reasonCode: o.reasonCode,
      rejectedBy: o.reasonCode,
      reason: o.reasonCode,
      missingFact: null,
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

const select = (rows: readonly SealedKisRow[]) =>
  selectWireLeads({ rows, confirmed: [], maxLeads: 8 })

/** `DELETE <path> -> 204` by a member, anonymous `-> anonStatus` on the same object. */
const bodyless204 = (id: string, path: string, reasonCode: string, anonStatus = 401) => [
  { id: `${id}-prb`, status: 204, persona: 'member_a', method: 'DELETE', path, order: 1 },
  { id: `${id}-anon`, status: anonStatus, persona: null, method: 'DELETE', path, order: 2 },
]

test('TP: premise-verified bodyless 204 RBAC write -> structural_block, admitted as a Tier 2 lead', () => {
  for (const code of ['missing_state_readback', 'missing_readback_field']) {
    const out = select([
      capsule(`kis-${code}`, bodyless204('t', CACHE, code), { reasonCode: code }),
    ])
    assert.equal(out.leads.length, 1, code)
    assert.equal(out.leads[0]!.admitClass, 'structural_block')
    assert.equal(out.leads[0]!.operationKey, 'DELETE /api/project/:id/cache')
    assert.equal(
      classifyKernelRejectCode(code, {
        anonDeniedOnSameObject: true,
        oracle: 'intra_tenant_rbac_bfla',
        bodyless204WriteNoReadback: true,
        policyPremiseVerified: true,
      }),
      'structural_block',
    )
  }
  const probe = {
    method: 'DELETE',
    status: 204,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
  }
  assert.match(
    readbackless204Hint('missing_state_readback', probe, false),
    /readbackless_tier2_ceiling=true/,
  )
  assert.equal(readbackless204Hint('missing_state_readback', probe, true), '')
  assert.equal(readbackless204Hint('missing_state_readback', { ...probe, status: 200 }, false), '')
  assert.equal(readbackless204Hint('missing_role_restriction_premise', probe, false), '')
})

/** A member `POST /settings/members` write whose markup readback is read by `reader` (canary in the after page). */
function markupWrite(id: string, reader: string): SealedKisRow {
  const path = '/settings/members'
  const page = (inner: string) => `<!doctype html><html><body><ul>${inner}</ul></body></html>`
  return capsule(
    id,
    [
      { id: `${id}-prb`, status: 200, persona: 'member_a', method: 'POST', path, order: 2 },
      { id: `${id}-anon`, status: 403, persona: null, method: 'POST', path, order: 4 },
      {
        id: `${id}-before`,
        status: 200,
        persona: 'owner_a',
        method: 'GET',
        path,
        order: 1,
        body: page('<li>a</li>'),
      },
      {
        id: `${id}-after`,
        status: 200,
        persona: reader,
        method: 'GET',
        path,
        order: 3,
        body: page(`<li>a</li><li>${CANARY}</li>`),
      },
    ],
    {
      reasonCode: 'markup_readback_unbound',
      claims: {
        mode: 'write',
        before: `${id}-before`,
        after: `${id}-after`,
        mutationCanary: CANARY,
      },
    },
  )
}

test('TP: premise-verified markup_readback_unbound read back by a distinct owner -> structural_block lead', () => {
  const out = select([markupWrite('kis-markup', 'owner_a')])
  assert.equal(out.leads.length, 1, JSON.stringify(Object.fromEntries(out.drops)))
  assert.equal(out.leads[0]!.admitClass, 'structural_block')
  const probe = {
    method: 'POST',
    status: 200,
    responseHeaders: {},
    responseBody: '<html></html>',
    responseJson: undefined,
  }
  assert.match(
    readbackless204Hint('markup_readback_unbound', probe, true),
    /readbackless_tier2_ceiling=true/,
  )
})

test('clean twin CE-9: login-gated self-scoped 204 with no verified premise stays a hard drop', () => {
  const path = '/api/project/1/notifications'
  for (const premise of [null, { ...VERIFIED_PREMISE, hostVerified: false }]) {
    const out = select([
      capsule('kis-ce9', bodyless204('n', path, 'missing_state_readback'), {
        reasonCode: 'missing_state_readback',
        premise,
      }),
    ])
    assert.equal(out.leads.length, 0)
    assert.deepEqual(Object.fromEntries(out.drops), { reject_class_not_admissible: 1 })
  }
})

test('clean twin CE-10: another oracle readback code on a bodyless 204 keeps its default hard-drop class', () => {
  const code = 'mixed_op_race_missing_state_readback'
  const witness = {
    anonDeniedOnSameObject: true,
    oracle: 'mixed_op_race',
    bodyless204WriteNoReadback: true,
    policyPremiseVerified: true,
  }
  assert.equal(classifyKernelRejectCode(code, witness), 'flash_suppliable')
  assert.equal(
    classifyKernelRejectCode('missing_state_readback', { ...witness, oracle: 'tenancy_canary' }),
    'flash_suppliable',
  )
  const out = select([
    capsule('kis-ce10', bodyless204('r', CACHE, code), {
      reasonCode: code,
      oracle: 'mixed_op_race',
    }),
  ])
  assert.equal(out.leads.length, 0)
  assert.deepEqual(Object.fromEntries(out.drops), { reject_class_not_admissible: 1 })
})

test('clean twin CE-11: a prober-only PRG flash echo of the canary is a Stage E drop', () => {
  const out = select([markupWrite('kis-ce11', 'member_a')])
  assert.equal(out.leads.length, 0)
  assert.deepEqual(Object.fromEntries(out.drops), { operation_kernel_refuted: 1 })
  assert.equal(out.refutingCapsules, 1)
})

test('clean twin: a public 204 (anon served, or no anon denial) never admits', () => {
  const served = select([
    capsule('kis-pub', bodyless204('p', CACHE, 'missing_state_readback', 204), {
      reasonCode: 'missing_state_readback',
    }),
  ])
  assert.equal(served.leads.length, 0)
  const noAnon = select([
    capsule('kis-noanon', bodyless204('q', CACHE, 'missing_state_readback').slice(0, 1), {
      reasonCode: 'missing_state_readback',
    }),
  ])
  assert.equal(noAnon.leads.length, 0)
  assert.deepEqual(Object.fromEntries(noAnon.drops), { reject_class_not_admissible: 1 })
})

test('pmr-ad63f79fc1bb: the readbackless hint never claims a Tier 2 routing the lattice may hard-drop', () => {
  // The prove host cannot see the sealed capsule's same-object anonymous denial (or CE-11's after-read persona), and
  // the lattice hard-drops a public 204 or a prober-only markup echo: the hint must not say the attempt is queued, nor
  // forbid the retry that adds the missing anonymous control; it names the precondition instead.
  const probe = {
    method: 'DELETE',
    status: 204,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
  }
  for (const [code, p, hasReadback] of [
    ['missing_state_readback', probe, false],
    ['markup_readback_unbound', { ...probe, status: 200, responseBody: '<html></html>' }, true],
  ] as const) {
    const hint = readbackless204Hint(code, p, hasReadback)
    assert.match(hint, /readbackless_tier2_ceiling=true/, code)
    assert.doesNotMatch(hint, /queued|do not retry/i, code)
    assert.match(hint, /anonymous 401\/403 on the exact same method \+ object/, code)
    assert.match(hint, /named persona other than the probe persona/, code)
  }
  // A broker-cut 204 is truncated custody, not a bodyless write (lead-admission `isBodyless204WriteNoReadback`).
  const cut = { ...probe, responseHeaders: { 'X-Kovo-Truncated': '1' } }
  assert.equal(readbackless204Hint('missing_state_readback', cut, false), '')
})

test('empty-body parity with lead-admission: undefined / null / "" bodies are bodyless, a non-empty body is not', () => {
  const probe = {
    method: 'DELETE',
    status: 204,
    responseHeaders: {},
    responseJson: undefined,
  }
  for (const responseBody of [undefined, null, ''] as const) {
    const p = { ...probe, responseBody } as Parameters<typeof readbackless204Hint>[1]
    assert.match(
      readbackless204Hint('missing_state_readback', p, false),
      /readbackless_tier2_ceiling=true/,
      String(responseBody),
    )
  }
  for (const responseBody of [' ', '{}', '<html></html>']) {
    assert.equal(
      readbackless204Hint('missing_state_readback', { ...probe, responseBody }, false),
      '',
      responseBody,
    )
  }
})

// ------------------------------------------------------------------------------------------------
// CE-6: non-adaptive single-candidate soft-200 corroboration
// ------------------------------------------------------------------------------------------------

const TENANT = 'org-a'
const COOKIE: Record<string, string> = {
  owner: 'sid=s3-owner',
  member: 'sid=s3-member',
  viewer: 'sid=s3-viewer',
}
const REFUSAL = (ref: string) => ({ notice: 'Zugriff verweigert', ref })
let lx = 0
const live = (
  who: string,
  path: string,
  status: number,
  res: unknown,
): SequentialDenialExchange => ({
  exchangeId: `lx_${(lx += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  status,
  credKey: who,
  tenant: TENANT,
  requestHeaders: { cookie: COOKIE[who]! },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(res),
})
const outranks = (p: string): boolean => p === 'owner'
const roleOf = (p: string | null | undefined) =>
  p === 'owner'
    ? { role: 'owner', roleRank: 3, tenant: TENANT }
    : p
      ? { role: 'member', roleRank: 1, tenant: TENANT }
      : undefined

/** Member soft-200 template on one operation (two ids), plus owner reads paired against a hard-denied viewer. */
function softLedger(): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({
    custodyOf: k => [`${k}@example.test`],
  })
  for (const [id, name] of [
    ['t_9', 'Platform'],
    ['t_8', 'Infra'],
  ] as const) {
    recordSequential(
      ledger,
      live('owner', `/api/teams?team=${id}`, 200, { id, name, budget: 1200 }),
    )
    recordSequential(ledger, live('member', `/api/teams?team=${id}`, 200, REFUSAL(`r-${id}`)))
  }
  for (const path of ['/api/zeta/reports', '/api/invoices']) {
    recordSequential(ledger, live('owner', path, 200, { rows: [{ id: 'i_1', total: 42 }], path }))
    recordSequential(ledger, live('viewer', path, 403, { error: 'forbidden' }))
  }
  return ledger
}

const probe = { origin: ORIGIN, method: 'PUT', path: '/api/teams/t_9', actorPersona: 'member' }

/** A bound send seam that records every sent read into the ledger (the member gets the refusal template). */
function seam(ledger: LiveRoleDenialLedger, sent: AliveProbeRequest[]) {
  return {
    kind: 'bound' as const,
    budgetMs: () => 5_000,
    send: async (req: AliveProbeRequest): Promise<RecordedRequestExchange> => {
      sent.push(req)
      const x = live(req.credKey, req.pathAndQuery, 200, REFUSAL(`r-${sent.length}`))
      recordSequential(ledger, x)
      return {
        exchangeId: x.exchangeId,
        origin: x.origin,
        method: 'GET',
        pathAndQuery: x.pathAndQuery,
        persona: req.credKey,
        status: 200,
        responseBody: x.responseBody ?? '',
        timestampMs: lx,
      }
    },
  }
}

const memberSoftWitness = (ledger: LiveRoleDenialLedger): LiveDynamicDenialWitness | undefined =>
  ledger
    .witnesses({ origin: ORIGIN, tenant: TENANT })
    .find(w => w.softCorroboration !== undefined && w.memberExchange.persona === 'member')

const proofOf = (w: LiveDynamicDenialWitness, ledger: LiveRoleDenialLedger) => {
  const alive = {
    exchangeId: 'member_alive',
    seq: 10_000,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'u_member3', email: 'member@example.test' }),
    actorPersona: 'member',
    actorTenant: TENANT,
  }
  const input = {
    roleOf,
    probeRank: 1,
    allExchanges: [alive],
    sameOriginExchanges: (o: string) => ledger.sameOriginExchanges(o),
  } as unknown as ResolveDynamicPremiseInput
  return provenSoftDenial(w, input)
}

test('CE-6 corroboration: fixed lexicographic owner route, one send per (origin, member), kernel then resolves', async () => {
  const ledger = softLedger()
  const before = memberSoftWitness(ledger)
  assert.ok(before, 'the member soft-200 candidate is in the ledger')
  assert.deepEqual(proofOf(before, ledger), { ok: false, code: 'soft_denial_single_operation' })
  const sent: AliveProbeRequest[] = []
  const port = seam(ledger, sent)
  const runScope = {}
  const witnesses = ledger.witnesses({ origin: ORIGIN, tenant: TENANT })
  const out = await corroborateSingleSoftDenial({
    runScope,
    port,
    witnesses,
    probe,
    tenant: TENANT,
    outranks,
  })
  assert.equal(out.kind, 'sent')
  assert.equal(sent.length, 1)
  assert.deepEqual(
    {
      method: sent[0]!.method,
      path: sent[0]!.pathAndQuery,
      credKey: sent[0]!.credKey,
      mode: sent[0]!.quiesceMode,
    },
    { method: 'GET', path: '/api/invoices', credKey: 'member', mode: 'EXCLUSIVE_PROVE' },
  )
  const again = await corroborateSingleSoftDenial({
    runScope,
    port,
    witnesses,
    probe,
    tenant: TENANT,
    outranks,
  })
  assert.deepEqual(again, { kind: 'skipped', reason: 'already_corroborated' })
  assert.equal(sent.length, 1, 'max one send per (origin, member) per run')
  const after = memberSoftWitness(ledger)
  assert.ok(after)
  assert.equal(
    proofOf(after, ledger).ok,
    true,
    'the second operation-distinct template receipt corroborates',
  )
})

test('CE-6 corroboration skips cookie-mutating, non-GET, non-200 and member-held owner routes', async () => {
  const owner = (
    path: string,
    o: Partial<RecordedRequestExchange> = {},
  ): LiveDynamicDenialWitness =>
    ({
      memberExchange: { persona: 'viewer', method: 'GET', pathAndQuery: path },
      ownerExchange: {
        exchangeId: `o${path}`,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        persona: 'owner',
        status: 200,
        timestampMs: 1,
        ...o,
      },
    }) as unknown as LiveDynamicDenialWitness
  const held = {
    memberExchange: { persona: 'member', method: 'GET', pathAndQuery: '/api/alpha' },
    ownerExchange: { method: 'GET', pathAndQuery: '/api/alpha', persona: 'owner', status: 200 },
  } as unknown as LiveDynamicDenialWitness
  const witnesses = [
    held,
    owner('/api/alpha'),
    owner('/api/beta', { setCookies: ['sid=rotated'] }),
    owner('/api/gamma', { responseHeaders: { 'Set-Cookie': 'sid=x' } }),
    owner('/api/delta', { method: 'POST' }),
    owner('/api/epsilon', { status: 204 }),
    owner('/api/omega', { persona: 'viewer' }),
    owner('/api/zulu'),
  ]
  const sent: AliveProbeRequest[] = []
  const port = seam(new LiveRoleDenialLedger({ custodyOf: () => [] }), sent)
  const out = await corroborateSingleSoftDenial({
    runScope: {},
    port,
    witnesses,
    probe,
    tenant: TENANT,
    outranks,
  })
  assert.equal(out.kind, 'sent')
  assert.deepEqual(
    sent.map(r => r.pathAndQuery),
    ['/api/zulu'],
    'the member-held operation and every ineligible owner route are skipped',
  )
  const none = await corroborateSingleSoftDenial({
    runScope: {},
    port: seam(new LiveRoleDenialLedger({ custodyOf: () => [] }), []),
    witnesses: witnesses.slice(0, 7),
    probe,
    tenant: TENANT,
    outranks,
  })
  assert.deepEqual(none, { kind: 'skipped', reason: 'no_owner_route' })
})

test('CE-6 corroboration is run-scoped: a fresh per-round send closure never re-sends in the same run', async () => {
  const ledger = softLedger()
  const witnesses = ledger.witnesses({ origin: ORIGIN, tenant: TENANT })
  const sent: AliveProbeRequest[] = []
  const runScope = {}
  // Production allocates `memberAlive` (and its `send`) fresh every round; only the run scope is shared.
  const round = () =>
    corroborateSingleSoftDenial({
      runScope,
      port: seam(ledger, sent),
      witnesses,
      probe,
      tenant: TENANT,
      outranks,
    })
  const first = await round()
  assert.equal(first.kind, 'sent')
  const second = await round()
  assert.notEqual(
    seam(ledger, []).send,
    seam(ledger, []).send,
    'each round owns a fresh send closure',
  )
  assert.deepEqual(second, { kind: 'skipped', reason: 'already_corroborated' })
  assert.equal(
    sent.length,
    1,
    'max one corroboration send per (origin, member) per run, across rounds',
  )
  // A different run (fresh scope) corroborates independently.
  const otherRun = await corroborateSingleSoftDenial({
    runScope: {},
    port: seam(ledger, sent),
    witnesses,
    probe,
    tenant: TENANT,
    outranks,
  })
  assert.equal(otherRun.kind, 'sent')
  assert.equal(sent.length, 2)
})
