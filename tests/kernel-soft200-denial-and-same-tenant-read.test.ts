/**
 * P0-1 differentially derived soft-200 denial witness (@kernel): `assessSoftDenial` invariants, the kernel's Tier-2
 * re-derivation from cited transcript facts (`evaluateIntraTenantRbac`), the parity corpus `c32Pins`, and the host spine
 * `LiveRoleDenialLedger` -> `resolveLiveDynamicRolePremise` -> kernel. Zero denial wordlists: the refusal text is
 * deliberately non-English and never inspected; only structure, owner differentials and session liveness decide.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  assessSoftDenial,
  type SoftDenialSample,
} from '../src/server/kernel/support/rbac-wire-soft-denial.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { resolveLiveDynamicRolePremise } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const O = 'http://127.0.0.1'
const TENANT = 'org-a'
const MARK = 'kovo_rb_soft200a1b2c3d4e5f6071829'
const COOKIE = { owner: 'sid=soft200-owner-session', member: 'sid=soft200-member-session' }
type Who = keyof typeof COOKIE
const REFUSAL = (ref: string) => ({ notice: 'Zugriff verweigert', ref })
const EMPTY = { items: [], total: 0 }
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const page = (h1: string, p: string) =>
  `<!doctype html><html><head><title>Portal</title></head><body><h1>${h1}</h1><p>${p}</p></body></html>`

// ---------------------------------------------------------------------------------------------------------------------
// Detector invariants over plain samples.
// ---------------------------------------------------------------------------------------------------------------------
let n = 0
const sample = (
  who: Who | 'anon',
  path: string,
  res: unknown,
  o: { readonly method?: string } = {},
): SoftDenialSample => ({
  principal: who === 'anon' ? '' : who,
  outranks: who === 'owner',
  ok2xx: true,
  substantive: true,
  exchange: {
    exchangeId: `s${(n += 1)}`,
    seq: n,
    origin: O,
    method: o.method ?? 'GET',
    pathAndQuery: path,
    status: 200,
    responseBody: typeof res === 'string' ? res : JSON.stringify(res),
    responseJson: typeof res === 'string' ? undefined : res,
  },
})
const idOf = (s: SoftDenialSample): string => s.exchange.exchangeId
/** Owner replay + member template receipt on two operations, then a live member read. */
function soft(member: (ref: string) => unknown, extra: readonly SoftDenialSample[] = []) {
  const first = sample('member', '/api/projects/p_9', member('r-1111aaaa'))
  const samples = [
    sample('owner', '/api/projects/p_9', { id: 'p_9', title: 'Roadmap' }),
    first,
    sample('owner', '/api/teams/t_7', { id: 't_7', name: 'Platform', budget: 1200 }),
    sample('member', '/api/teams/t_7', member('r-2222bbbb')),
    ...extra,
    sample('member', '/api/me', { id: 'u_member3', email: 'member@example.test' }),
  ]
  return assessSoftDenial(idOf(first), samples)
}

test('@kernel soft-200 detector: a stable refusal template the owner never receives is soft_denied', () => {
  const v = soft(REFUSAL)
  assert.equal(v.ok, true, JSON.stringify(v))
  if (v.ok) assert.equal(v.corroboratingIds.length, 5)
  const html = soft(ref => page('Zugriff verweigert', ref))
  assert.equal(html.ok, true, JSON.stringify(html))
})

test('@kernel soft-200 detector FP (a): shared empty-list template also received by the owner is rejected', () => {
  const v = soft(() => EMPTY, [sample('owner', '/api/invoices', EMPTY)])
  assert.deepEqual(v, { ok: false, code: 'soft_denial_template_seen_by_owner' })
  // Never received by the owner: the empty list is the owner's own template with collections collapsed.
  const own = soft(() => ({ items: [] }), [])
  assert.equal(own.ok, true, 'distinct shapes: an empty list never collapses onto an object read')
  const sameShape = (() => {
    const first = sample('member', '/api/projects', { items: [] })
    return assessSoftDenial(idOf(first), [
      sample('owner', '/api/projects', { items: [{ id: 'p_9' }] }),
      first,
      sample('owner', '/api/teams', { items: [{ id: 't_7' }] }),
      sample('member', '/api/teams', { items: [] }),
      sample('member', '/api/me', { id: 'u_member3', email: 'member@example.test' }),
    ])
  })()
  assert.deepEqual(sameShape, { ok: false, code: 'soft_denial_owner_structure_shared' })
})

test('@kernel soft-200 detector FP (a2): an empty view contained in the owner shape (empty-only keys omitted) is rejected', () => {
  const first = sample('member', '/api/projects/p_9', { tasks: [] })
  const owner = (id: string) => ({ tasks: [{ id, title: 'Plan' }], summary: { open: 1 } })
  const v = assessSoftDenial(idOf(first), [
    sample('owner', '/api/projects/p_9', owner('tk_401')),
    first,
    sample('owner', '/api/teams/t_7', owner('tk_402')),
    sample('member', '/api/teams/t_7', { tasks: [] }),
    sample('member', '/api/me', { id: 'u_member3', email: 'member@example.test' }),
  ])
  assert.deepEqual(v, { ok: false, code: 'soft_denial_owner_structure_shared' })
  const nulled = soft(() => ({ id: null, title: null }))
  assert.deepEqual(nulled, { ok: false, code: 'soft_denial_owner_structure_shared' })
})

test('@kernel soft-200 detector FP (b): CSRF / validation error page also received by the owner is rejected', () => {
  const err = (ref: string) => page('Anfrage abgelehnt', `token ${ref}`)
  const v = soft(err, [
    sample('owner', '/api/projects/p_9/edit', err('r-3333cccc'), { method: 'POST' }),
  ])
  assert.deepEqual(v, { ok: false, code: 'soft_denial_template_seen_by_owner' })
})

test('@kernel soft-200 detector FP (c): expired-session login shell is rejected (anonymous receipt or no live read)', () => {
  const shell = () => page('Anmelden', 'Sitzung')
  assert.deepEqual(soft(shell, [sample('anon', '/login', shell())]), {
    ok: false,
    code: 'soft_denial_template_seen_anonymously',
  })
  const first = sample('member', '/api/projects/p_9', shell())
  const noAlive = assessSoftDenial(idOf(first), [
    sample('owner', '/api/projects/p_9', { id: 'p_9', title: 'Roadmap' }),
    first,
    sample('owner', '/api/teams/t_7', { id: 't_7', name: 'Platform' }),
    sample('member', '/api/teams/t_7', shell()),
  ])
  assert.deepEqual(noAlive, { ok: false, code: 'soft_denial_session_unproven' })
})

test('@kernel soft-200 detector FP (d): owner replaying the exact inputs gets the same reflected template', () => {
  const echo = (ref: string) => ({ query: { id: ref }, result: null })
  const first = sample('member', '/api/projects/p_9', echo('p_9'))
  const v = assessSoftDenial(idOf(first), [
    sample('owner', '/api/projects/p_9', echo('p_9')),
    first,
    sample('owner', '/api/teams/t_7', { id: 't_7', name: 'Platform' }),
    sample('member', '/api/teams/t_7', echo('t_7')),
    sample('member', '/api/me', { id: 'u_member3', email: 'member@example.test' }),
  ])
  assert.deepEqual(v, { ok: false, code: 'soft_denial_template_seen_by_owner' })
})

test('@kernel soft-200 detector: single operation, missing exact replay, and shared owner content are rejected', () => {
  const first = sample('member', '/api/projects/p_9', REFUSAL('r-1111aaaa'))
  const live = sample('member', '/api/me', { id: 'u_member3', email: 'member@example.test' })
  const owner = sample('owner', '/api/projects/p_9', { id: 'p_9', title: 'Roadmap' })
  assert.deepEqual(assessSoftDenial(idOf(first), [owner, first, live]), {
    ok: false,
    code: 'soft_denial_single_operation',
  })
  const otherInputs = sample('owner', '/api/projects/p_9?view=full', {
    id: 'p_9',
    title: 'Roadmap',
  })
  assert.deepEqual(assessSoftDenial(idOf(first), [otherInputs, first, live]), {
    ok: false,
    code: 'soft_denial_owner_replay_missing',
  })
  const leaks = soft(ref => ({ notice: 'Zugriff verweigert', ref, title: 'Roadmap' }))
  assert.deepEqual(leaks, { ok: false, code: 'soft_denial_shares_owner_content' })
  const peer = soft(REFUSAL, [])
  const equalRank = assessSoftDenial(idOf(first), [
    { ...owner, outranks: false },
    first,
    { ...sample('owner', '/api/teams/t_7', { id: 't_7' }), outranks: false },
    sample('member', '/api/teams/t_7', REFUSAL('r-2')),
    live,
  ])
  assert.equal(peer.ok, true)
  assert.deepEqual(equalRank, { ok: false, code: 'soft_denial_owner_replay_missing' })
})

// ---------------------------------------------------------------------------------------------------------------------
// Kernel re-derivation from cited transcript facts (Tier 2 dynamic_sibling_denial).
// ---------------------------------------------------------------------------------------------------------------------
const kx = (
  who: Who,
  o: Partial<IntraTenantRbacExchange> & Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq'>,
): IntraTenantRbacExchange => ({
  origin: O,
  method: 'GET',
  path: '/api/projects/p_owner_99',
  requestHeaders: { cookie: COOKIE[who] },
  status: 200,
  actorPersona: `${TENANT}:${who}`,
  actorTenant: TENANT,
  actorRole: who,
  ...o,
})
const json = (v: unknown) => ({ responseJson: v, responseBody: JSON.stringify(v) })
function kernelInput(
  member: (ref: string) => Partial<IntraTenantRbacExchange>,
  extra: readonly IntraTenantRbacExchange[] = [],
): IntraTenantRbacInput {
  const settings = '/api/projects/p_owner_99/settings'
  return {
    probeExchange: kx('member', {
      exchangeId: 'probe',
      seq: 8,
      method: 'PUT',
      path: settings,
      requestBody: { title: MARK },
      ...json({ ok: true, id: 'p_owner_99' }),
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PUT ${settings}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      entityId: 'p_owner_99',
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: kx('owner', {
      exchangeId: 'priv',
      seq: 6,
      method: 'PUT',
      path: settings,
      requestBody: { title: 'owner-set' },
      ...json({ ok: true, id: 'p_owner_99' }),
    }),
    beforeReadExchange: kx('owner', {
      exchangeId: 'before',
      seq: 7,
      ...json({ id: 'p_owner_99', title: 'owner-set' }),
    }),
    afterReadExchange: kx('owner', {
      exchangeId: 'after',
      seq: 9,
      ...json({ id: 'p_owner_99', title: MARK }),
    }),
    anonExchanges: [
      {
        exchangeId: 'anon',
        seq: 10,
        origin: O,
        method: 'PUT',
        path: settings,
        requestBody: { title: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
      },
    ],
    transcript: [
      kx('owner', {
        exchangeId: 'corr_owner',
        seq: 1,
        path: '/api/teams/t_9',
        ...json({ id: 't_9', name: 'Platform', budget: 1200 }),
      }),
      kx('member', {
        exchangeId: 'corr_member',
        seq: 2,
        path: '/api/teams/t_9',
        ...member('r-1111aaaa'),
      }),
      kx('owner', {
        exchangeId: 'owner_sib',
        seq: 3,
        ...json({ id: 'p_owner_99', title: 'seed' }),
      }),
      kx('member', { exchangeId: 'member_sib', seq: 4, ...member('r-2222bbbb') }),
      kx('member', {
        exchangeId: 'member_alive',
        seq: 5,
        path: '/api/me',
        ...json({ id: 'u_member3', role: 'member', email: 'member@example.test' }),
      }),
      ...extra,
    ],
    targetTenant: TENANT,
    readbackMarker: MARK,
    readbackField: 'title',
  }
}

test('@kernel Tier 2 soft-200: the kernel re-derives the refusal template from cited facts and confirms', () => {
  const v = evaluateIntraTenantRbac(kernelInput(ref => json(REFUSAL(ref))))
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

test('@kernel Tier 2 soft-200 FP twins: owner-shared, anonymous and single-operation templates never count as denial', () => {
  const reject = (input: IntraTenantRbacInput, label: string) => {
    const v = evaluateIntraTenantRbac(input)
    assert.equal(v.confirmed, false, `${label}: must reject`)
    assert.equal(v.rejectedBy, 'sibling_witness_not_authz_denied', `${label}: ${v.reason}`)
  }
  const ownerEmpty = kx('owner', {
    exchangeId: 'owner_empty',
    seq: 11,
    path: '/api/invoices',
    ...json(EMPTY),
  })
  reject(
    kernelInput(() => json(EMPTY), [ownerEmpty]),
    'shared empty list',
  )
  const anonShell = {
    exchangeId: 'anon_shell',
    seq: 12,
    origin: O,
    method: 'GET',
    path: '/login',
    status: 200,
    responseHeaders: HTML,
    responseBody: page('Anmelden', 'Sitzung'),
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
  }
  reject(
    kernelInput(
      () => ({ responseHeaders: HTML, responseBody: page('Anmelden', 'Sitzung') }),
      [anonShell],
    ),
    'login shell',
  )
  const single = kernelInput(ref => json(REFUSAL(ref)))
  reject(
    { ...single, transcript: single.transcript!.filter(e => e.exchangeId !== 'corr_owner') },
    'no owner replay on the second operation',
  )
})

for (const file of [
  'r305-rbac-soft200-shared-empty-list-fp.json',
  'r305-rbac-soft200-owner-subshape-empty-view-fp.json',
])
  test(`@kernel parity corpus c32Pins: ${file} FP rejects and its clean twin confirms`, () => {
    const doc = JSON.parse(readFileSync(join('tests/parity/corpus', file), 'utf8')) as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly c32Pins: readonly {
        readonly id: string
        readonly side: 'fp' | 'tp'
        readonly expectedRejectedBy?: string
        readonly input: IntraTenantRbacInput
      }[]
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const pin of doc.c32Pins) {
      const v = evaluateIntraTenantRbac(pin.input)
      if (pin.side === 'fp') {
        assert.equal(v.confirmed, false, `${pin.id}: FP pin must reject`)
        assert.equal(v.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${v.reason}`)
      } else assert.equal(v.confirmed, true, `${pin.id}: ${v.rejectedBy}: ${v.reason}`)
    }
  })

// ---------------------------------------------------------------------------------------------------------------------
// Host spine: ledger soft candidates -> resolver proof -> injected corroboration -> kernel.
// ---------------------------------------------------------------------------------------------------------------------
const roleOf = (p: string | null | undefined) =>
  p === 'owner'
    ? { role: 'owner', roleRank: 3, tenant: TENANT }
    : p === 'member'
      ? { role: 'member', roleRank: 1, tenant: TENANT }
      : undefined
let m = 0
const live = (who: Who, path: string, res: unknown): SequentialDenialExchange => ({
  exchangeId: `lx_${(m += 1)}`,
  origin: O,
  method: 'GET',
  pathAndQuery: path,
  status: 200,
  credKey: who,
  tenant: TENANT,
  requestHeaders: { cookie: COOKIE[who] },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(res),
})
const toKernel = (r: RecordedRequestExchange, seq: number): IntraTenantRbacExchange => ({
  exchangeId: r.exchangeId,
  seq,
  origin: r.origin,
  method: r.method,
  path: r.pathAndQuery,
  ...(r.requestHeaders ? { requestHeaders: r.requestHeaders } : {}),
  status: r.status,
  ...(r.responseHeaders ? { responseHeaders: r.responseHeaders } : {}),
  ...(r.responseBody !== undefined ? { responseBody: r.responseBody } : {}),
  ...(r.responseJson !== undefined ? { responseJson: r.responseJson } : {}),
  actorPersona: r.persona ?? null,
  actorTenant: r.persona ? TENANT : null,
  actorRole: roleOf(r.persona)?.role ?? null,
  credentialFingerprint: r.persona ? `fp-${r.persona}` : null,
})
/** Round hop as the prove host hands it to the kernel: persona credential fingerprint, credential headers scrubbed. */
const roundHop = (e: IntraTenantRbacExchange, who: Who, seq: number): IntraTenantRbacExchange => ({
  ...e,
  seq,
  requestHeaders: {},
  actorPersona: who,
  credentialFingerprint: `fp-${who}`,
})

function hostSpine(
  memberRes: (ref: string) => unknown,
  ownerExtra?: unknown,
  preRound: readonly SequentialDenialExchange[] = [],
) {
  const ledger = new LiveRoleDenialLedger({
    custodyOf: k => (k === 'member' ? ['member@example.test'] : ['owner@example.test']),
  })
  for (const x of preRound) recordSequential(ledger, x)
  recordSequential(
    ledger,
    live('owner', '/api/teams/t_9', { id: 't_9', name: 'Platform', budget: 1200 }),
  )
  recordSequential(ledger, live('member', '/api/teams/t_9', memberRes('r-1111aaaa')))
  recordSequential(
    ledger,
    live('owner', '/api/projects/p_owner_99', { id: 'p_owner_99', title: 'seed' }),
  )
  recordSequential(ledger, live('member', '/api/projects/p_owner_99', memberRes('r-2222bbbb')))
  if (ownerExtra) recordSequential(ledger, live('owner', '/api/invoices', ownerExtra))
  const k = kernelInput(ref => json(REFUSAL(ref)))
  const alive = kx('member', {
    exchangeId: 'member_alive',
    seq: 100,
    path: '/api/me',
    ...json({ id: 'u_member3', role: 'member', email: 'member@example.test' }),
  })
  const probe = { ...k.probeExchange, actorPersona: 'member', seq: 101 }
  const resolved = resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({
      origin: O,
      method: 'PUT',
      path: probe.path,
      body: probe.requestBody,
    }),
    allExchanges: [{ ...alive, actorPersona: 'member' }, probe],
    witnesses: ledger.witnesses({ origin: O, tenant: TENANT }),
    roleOf,
    probeRank: 1,
    sameOriginExchanges: o => ledger.sameOriginExchanges(o),
    tenant: TENANT,
  })
  return { ledger, resolved, k, alive }
}

test('@kernel host spine soft-200: ledger candidate -> resolver differential proof -> kernel confirms', () => {
  const { resolved, k, alive } = hostSpine(REFUSAL)
  assert.equal(resolved.unresolved, null)
  assert.equal(resolved.premise?.kind, 'dynamic_sibling_denial')
  assert.equal(resolved.aliveSource, 'round')
  assert.equal(resolved.injectedExchanges.length, 4, 'owner + member + corroborating replay pair')
  const injected = resolved.injectedExchanges.map((r, i) => toKernel(r, i))
  const v = evaluateIntraTenantRbac({
    ...k,
    premise: resolved.premise!,
    probeExchange: roundHop(k.probeExchange, 'member', 8),
    privilegedControlExchange: roundHop(k.privilegedControlExchange!, 'owner', 6),
    beforeReadExchange: roundHop(k.beforeReadExchange!, 'owner', 7),
    afterReadExchange: roundHop(k.afterReadExchange!, 'owner', 9),
    transcript: [...injected, roundHop(alive, 'member', 5)],
  })
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

/** DJ-SDR S2 G2: an earlier anonymous 200 carrying the member's refusal template (never in `softCorroboration`). */
const anonReceipt = (): SequentialDenialExchange => ({
  ...live('member', '/api/help', REFUSAL('r-anon')),
  credKey: null,
  tenant: null,
  requestHeaders: {},
})

test('@kernel G2-CE-1 host spine: a pre-round anonymous template receipt outside softCorroboration never resolves', () => {
  const { resolved, ledger } = hostSpine(REFUSAL, undefined, [anonReceipt()])
  const w = ledger.witnesses({ origin: O, tenant: TENANT }).find(x => x.softCorroboration)
  assert.ok(w && !w.softCorroboration?.some(e => e.pathAndQuery === '/api/help'), 'precondition')
  assert.equal(resolved.premise, null)
  assert.equal(resolved.unresolved, 'soft_denial_template_seen_by_owner')
})

test('@kernel G2 host spine: the injected transcript carries every veto receipt (the kernel itself rejects it)', () => {
  const { resolved, k, alive } = hostSpine(REFUSAL)
  assert.equal(resolved.unresolved, null)
  const ledgerHops = resolved.injectedExchanges.map((r, i) => toKernel(r, i))
  const anon: IntraTenantRbacExchange = {
    ...toKernel(
      {
        exchangeId: 'anon_receipt',
        origin: O,
        method: 'GET',
        pathAndQuery: '/api/help',
        persona: 'anonymous',
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify(REFUSAL('r-anon')),
        responseJson: REFUSAL('r-anon'),
        timestampMs: 0,
      },
      0,
    ),
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
  }
  const verdict = (transcript: readonly IntraTenantRbacExchange[]) =>
    evaluateIntraTenantRbac({
      ...k,
      premise: resolved.premise!,
      probeExchange: roundHop(k.probeExchange, 'member', 8),
      privilegedControlExchange: roundHop(k.privilegedControlExchange!, 'owner', 6),
      beforeReadExchange: roundHop(k.beforeReadExchange!, 'owner', 7),
      afterReadExchange: roundHop(k.afterReadExchange!, 'owner', 9),
      transcript: [...transcript, roundHop(alive, 'member', 5)],
    })
  const shifted = ledgerHops.map(e => ({ ...e, seq: (e.seq ?? 0) + 1 }))
  assert.equal(verdict(shifted).confirmed, true, 'control: the same ledger span confirms')
  const vetoed = verdict([anon, ...shifted])
  assert.equal(
    vetoed.confirmed,
    false,
    'an anonymous template receipt in the kernel transcript vetoes',
  )
  assert.equal(vetoed.rejectedBy, 'sibling_witness_not_authz_denied')
})

test('@kernel host spine soft-200 FP: owner-shared empty list never resolves a premise', () => {
  const { resolved } = hostSpine(() => EMPTY, EMPTY)
  assert.equal(resolved.premise, null)
  // C62-W2-H3: the kernel's own first unproven soft-denial code is the resolver's raw `unresolved=` fact.
  assert.equal(resolved.unresolved, 'soft_denial_template_seen_by_owner')
})

test('ledger soft prefilter: one differing request alone never emits a soft witness', () => {
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  recordSequential(
    ledger,
    live('owner', '/api/projects/p_owner_99', { id: 'p_owner_99', title: 'seed' }),
  )
  recordSequential(ledger, live('member', '/api/projects/p_owner_99', REFUSAL('r-1')))
  assert.equal(ledger.witnesses().length, 0)
  assert.equal(ledger.pairsRecorded, 0)
})
