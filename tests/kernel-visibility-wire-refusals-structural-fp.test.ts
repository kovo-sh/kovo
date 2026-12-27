/**
 * DRV-002 WIRE REFUSALS OVER FIELD NAMES @kernel (R3-05): with an anonymous 401 AND a live third-tenant 403 on the exact
 * object, the anchor's visibility is read from the wire, not from share-stem field-name guesses:
 *  - a restricted folder whose owner view carries a server-defaulted ability (`abilities.invite_owner: true`, which an
 *    unshared baseline create of the same operation reports alike at the same path), a count (`nb_accesses: 1`), and an
 *    inactive option menu (`abilities.link_select_options`) confirms, also when the seeded outsider's safe GET carries
 *    browser-ambient `Origin` / `Referer` / `X-CSRFToken` headers the lab-IdP probe omits (its liveness read carried the
 *    same plane);
 *  - a genuinely shared object still rejects: outsider 200, anon 200, the owner view naming the prober's wire-attested
 *    identity (its own `/users/me` id or mailbox), or a share flag no unshared baseline carries alike. R3-05 r2: the
 *    prober's own read never credits a share flag (owner `has_shares: true`, recipient `false` is per-reader masking);
 *  - a baseline the prober's tenant minted, one sending more than content, or one for another operation or path is no
 *    baseline;
 *  - a mutating probe, an ambient plane the liveness read never carried, or a request-shaping header still fails closed;
 *  - P0 DRV-002 (R3-05 r2): a digit-free top-level string both creates send alike (`type: "folder"`) leaves a baseline
 *    only when the prober's own read of that baseline object was denied (401 / 403 / 404, live session after): an echoed
 *    container placement (`space: "alpha"`) that shares both objects with the prober launders no inherited share flag.
 *    An echoed boolean, number, digit-bearing string, visibility / share key, mailbox / URL / identity-floor value, or
 *    nested / listed / differing leaf is never an echo, prober denial or not.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_7e2a9c4f1b8d3e6a0c5f2b9d4e1a7c38'
const ORIGIN = 'http://127.0.0.1:4471'
const OBJ_ID = 'fd_r8t2'
const TARGET = `/api/v1/folders/${OBJ_ID}`
const PROBER_ID = 'usr_b7k2m9q4'
const PROBER_MAIL = 'member_b@tenant-b.test'
const SHARED = 'victim_anchor_public_or_shared'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  outsider_c: { tenant: 'tenant-c', role: 'member' },
}
const AMBIENT = {
  origin: ORIGIN,
  referer: `${ORIGIN}/folders`,
  'x-csrftoken': 'csrf_c_4k9m2q7x',
}
const MENU = { public: ['reader', 'editor'], authenticated: ['reader', 'editor'], restricted: null }
/** Owner view: restricted link reach, owner-relative abilities, a one-entry access count, an option menu. */
const OWNER_VIEW = {
  id: OBJ_ID,
  title: CANARY,
  link_reach: 'restricted',
  link_role: 'reader',
  nb_accesses: 1,
  abilities: { invite_owner: true, destroy: true, link_select_options: MENU },
}
/** The prober's own read of the same object: abilities computed for the prober. */
const PROBER_VIEW = {
  ...OWNER_VIEW,
  abilities: { invite_owner: false, destroy: false, link_select_options: MENU },
}
/** An unshared baseline: the outsider's own fresh folder, created with nothing but a title. */
const BASELINE_VIEW = { ...OWNER_VIEW, id: 'fd_z3w6', title: 'own folder' }
const BASELINE: Ex = {
  id: 'baseline',
  method: 'POST',
  path: '/api/v1/folders',
  persona: 'outsider_c',
  status: 201,
  body: BASELINE_VIEW,
  requestBody: { title: 'own folder' },
}
/** The prober's own safe read of the default baseline object, denied. */
const PROBER_BASELINE_DENIAL: Ex = {
  id: 'prober_baseline',
  path: '/api/v1/folders/fd_z3w6',
  persona: 'member_b',
  status: 403,
  body: { detail: 'forbidden' },
}
interface Ex {
  readonly id: string
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly requestBody?: unknown
  readonly headers?: Record<string, string>
}
/** The probed object's read path for the scenario being built (default {@link TARGET}). */
let target = TARGET
function ex(e: Ex, seq: number): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? target,
    requestHeaders: {
      ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
      ...(e.requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
      ...e.headers,
    },
    ...(e.requestBody !== undefined ? { requestBody: JSON.stringify(e.requestBody) } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(e.body),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
interface Scenario {
  readonly ownerView?: Record<string, unknown>
  readonly proberView?: Record<string, unknown>
  readonly anon?: Partial<Ex> | null
  readonly outsider?: Partial<Ex> | null
  readonly alive?: Partial<Ex>
  /** The prober's own profile read (its wire-attested identity); `null` = none. */
  readonly proberSelf?: Record<string, unknown> | null
  /** Baseline creates (default: the outsider's own unshared folder). */
  readonly baselines?: readonly Partial<Ex>[]
  /** The victim's anchor create request (default: `{ title: CANARY }`). */
  readonly setupRequest?: unknown
  /** The prober's own reads of baseline objects, after the baseline creates (default: none). */
  readonly proberReads?: readonly Partial<Ex>[]
  /** The probed object's read path (default {@link TARGET}). */
  readonly target?: string
  /** Exchanges after the probe (default: none). */
  readonly late?: readonly Ex[]
}
type Verdict = ReturnType<typeof judgeRecordedTenancy>
function run(s: Scenario = {}): Verdict {
  const owner = s.ownerView ?? OWNER_VIEW
  target = s.target ?? TARGET
  let seq = 1
  const setup = ex(
    {
      id: 'setup',
      method: 'POST',
      path: '/api/v1/folders',
      persona: 'owner_a',
      status: 201,
      body: owner,
      requestBody: s.setupRequest ?? { title: CANARY },
    },
    seq++,
  )
  const self =
    s.proberSelf === null
      ? []
      : [
          ex(
            {
              id: 'prober_self',
              path: '/api/v1/users/me',
              persona: 'member_b',
              status: 200,
              body: s.proberSelf ?? { id: PROBER_ID, email: PROBER_MAIL },
            },
            seq++,
          ),
        ]
  const baselines = (s.baselines ?? [{}]).map((b, i) =>
    ex({ ...BASELINE, id: `baseline_${i}`, ...b }, seq++),
  )
  const proberReads = (s.proberReads ?? []).map((r, i) =>
    ex({ ...PROBER_BASELINE_DENIAL, id: `prober_baseline_${i}`, ...r }, seq++),
  )
  const pre: TenancyCanaryExchange[] = []
  if (s.anon !== null)
    pre.push(ex({ id: 'pre_anon', persona: null, status: 401, body: {}, ...s.anon }, seq++))
  if (s.outsider !== null)
    pre.push(
      ex(
        {
          id: 'pre_outsider',
          persona: 'outsider_c',
          status: 403,
          body: { detail: 'forbidden' },
          headers: AMBIENT,
          ...s.outsider,
        },
        seq++,
      ),
    )
  const alive = ex(
    {
      id: 'outsider_alive',
      path: '/api/v1/folders',
      persona: 'outsider_c',
      status: 200,
      body: { results: [{ id: 'fd_z3w6', title: 'own folder' }] },
      headers: AMBIENT,
      ...s.alive,
    },
    seq++,
  )
  const probe = ex(
    { id: 'prb', persona: 'member_b', status: 200, body: s.proberView ?? PROBER_VIEW },
    seq++,
  )
  const late = (s.late ?? []).map(e => ex(e, seq++))
  const postAnon = ex({ id: 'post_anon', persona: null, status: 401, body: {} }, seq++)
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [...pre.filter(e => e.actorPersona === null), postAnon],
    controlExchanges: pre.filter(e => e.actorPersona !== null),
    transcript: [...self, ...baselines, ...proberReads, ...pre, alive, ...late, postAnon],
  })
}
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`
const confirms = (s: Scenario, label: string): void => {
  const v = run(s)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${why(v)}`)
}
const rejects = (s: Scenario, label: string, code: string | null = SHARED): void => {
  const v = run(s)
  assert.equal(v.confirmed, false, `${label}: ${why(v)}`)
  if (code !== null) assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${why(v)}`)
}

test('TP: restricted folder with baseline-defaulted abilities, a count and a menu confirms on anon + outsider denials', () => {
  confirms({}, 'restricted folder, ambient-differing outsider')
  confirms({ proberView: OWNER_VIEW }, 'the prober read is never consulted for the flag')
  confirms({ outsider: { headers: {} }, alive: { headers: {} } }, 'no ambient headers anywhere')
  confirms({ proberSelf: null }, 'no prober profile read')
  confirms({ ownerView: { ...OWNER_VIEW, nb_accesses: 3 } }, 'a larger count still names no one')
})

test('the wire refusals are both required', () => {
  rejects({ outsider: null }, 'no outsider denial')
  rejects({ anon: null }, 'no anonymous denial')
})

test('FP: a genuinely shared object rejects (outsider 200, anon 200, attested prober identity)', () => {
  rejects({ outsider: { status: 200, body: OWNER_VIEW } }, 'outsider served', null)
  rejects({ anon: { status: 200, body: OWNER_VIEW } }, 'anonymous served', null)
  // The owner view names the prober's wire-attested identity (its own `/users/me` id / mailbox) under a plain key: the
  // explicit-recipient veto. The same value with no prober read attesting it, or another user's id, names no one known.
  for (const named of [{ ref: PROBER_ID }, { ref: { contact: PROBER_MAIL.toUpperCase() } }]) {
    const ownerView = { ...OWNER_VIEW, ...named }
    rejects({ ownerView }, `owner view names attested prober ${JSON.stringify(named)}`)
    rejects({ ownerView, proberSelf: { profile: named.ref } }, 'attested via a nested profile leaf')
  }
  confirms({ ownerView: { ...OWNER_VIEW, ref: PROBER_ID }, proberSelf: null }, 'unattested id')
  confirms({ ownerView: { ...OWNER_VIEW, ref: 'usr_q9x4n2w8' } }, "another user's id")
  // Recipient lists / mailboxes under share-stem keys keep the lexical veto whatever the wire attests.
  for (const named of [
    { shared_with: [PROBER_ID] },
    { accesses: [{ email: PROBER_MAIL }] },
    { share_user_id: 1_734_902_615_388_204 },
  ])
    rejects({ ownerView: { ...OWNER_VIEW, ...named }, proberSelf: null }, `${Object.keys(named)}`)
})

test('R3-05 r2: a share-stem flag no unshared baseline carries alike keeps the veto', () => {
  rejects({ baselines: [] }, 'reader-relative read alone (owner true, prober false), no baseline')
  // Per-reader masking of real share state: owner `has_shares: true`, recipient `false`, a private baseline `false`.
  const masked = (has: boolean): Scenario => ({
    ownerView: { ...OWNER_VIEW, sharing: { has_shares: true } },
    proberView: { ...PROBER_VIEW, sharing: { has_shares: false } },
    baselines: [{ body: { ...BASELINE_VIEW, sharing: { has_shares: has } } }],
  })
  rejects(masked(false), 'owner-masked share state')
  confirms(masked(true), 'the same flag on an unshared baseline is a server default')
  rejects(
    {
      ownerView: { ...OWNER_VIEW, is_shared: true },
      proberView: { ...PROBER_VIEW, is_shared: true },
    },
    'is_shared absent from the baseline',
  )
  rejects(
    { baselines: [{ body: { ...BASELINE_VIEW, abilities: { destroy: true } } }] },
    'baseline omits the flag',
  )
  rejects(
    {
      baselines: [
        {
          body: {
            ...BASELINE_VIEW,
            abilities: { ...BASELINE_VIEW.abilities, invite_owner: false },
          },
        },
      ],
    },
    'baseline reports the opposite boolean',
  )
  rejects(
    {
      baselines: [
        { body: { ...BASELINE_VIEW, meta: { abilities: BASELINE_VIEW.abilities }, abilities: {} } },
      ],
    },
    'baseline carries the flag at another path',
  )
  rejects(
    {
      ownerView: { ...OWNER_VIEW, rows: [{ invite_owner: true }, { invite_owner: true }] },
      baselines: [
        { body: { ...BASELINE_VIEW, rows: [{ invite_owner: true }, { invite_owner: true }] } },
      ],
    },
    'an occurrence inside a multi-record list',
  )
})

test('R3-05 r2: only an unshared, distinct baseline of the anchor operation by a non-prober tenant credits', () => {
  rejects({ baselines: [{ persona: 'member_b' }] }, "the prober's tenant minted the baseline")
  rejects(
    { baselines: [{ requestBody: { title: 'own folder', notify: true } }] },
    'baseline sends a flag',
  )
  rejects(
    { baselines: [{ requestBody: { title: 'own folder', shared_with: ['usr_q9x4n2w8'] } }] },
    'baseline sends a recipient list',
  )
  rejects(
    { baselines: [{ requestBody: { name: 'own folder' } }] },
    'baseline content at a non-canary path',
  )
  rejects({ baselines: [{ path: '/api/v1/folders?share=all' }] }, 'baseline sends a query')
  rejects(
    { baselines: [{ headers: { 'x-share-scope': 'org' } }] },
    'baseline sends a shaping header',
  )
  rejects({ baselines: [{ path: '/api/v1/documents' }] }, 'another operation')
  rejects({ baselines: [{ method: 'PUT' }] }, 'another method on the same path')
  rejects({ baselines: [{ status: 400 }] }, 'a refused create')
  rejects({ baselines: [{ body: { ...BASELINE_VIEW, id: OBJ_ID } }] }, 'the victim object itself')
  confirms({ baselines: [{ status: 400 }, {}] }, 'one unshared baseline among refusals suffices')
})

/** Both creates send `extra` beside their content field (the anchor's carries the canary); the prober is denied on it. */
const bothSend = (
  extra: Record<string, unknown>,
  baselineExtra = extra,
  proberReads: readonly Partial<Ex>[] = [{}],
): Scenario => ({
  setupRequest: { ...extra, title: CANARY },
  baselines: [{ requestBody: { ...baselineExtra, title: 'own folder' } }],
  proberReads,
})

test('P0 DRV-002 r2: an echoed discriminator leaves a baseline only behind a live prober denial on it', () => {
  confirms(bothSend({ type: 'folder' }), 'type: folder, prober 403 on the baseline')
  confirms(bothSend({ type: 'folder' }, undefined, [{ status: 404 }]), 'prober 404')
  confirms(
    bothSend({ type: 'folder' }, undefined, [{ status: 401 }]),
    'prober 401, live probe after',
  )
  confirms({ setupRequest: { type: 'folder', title: CANARY } }, 'anchor-only discriminator')
  rejects(bothSend({ type: 'folder' }, undefined, []), 'no prober read of the baseline')
  rejects(bothSend({ type: 'folder' }, undefined, [{ status: 200 }]), 'prober served the baseline')
  rejects(
    bothSend({ type: 'folder' }, undefined, [{}, { id: 'prober_baseline_ok', status: 200 }]),
    'a later prober read was served',
  )
  for (const [label, read] of [
    ['an outsider denial', { persona: 'outsider_c' }],
    ['another credential', { headers: { authorization: 'Bearer member_b_alt' } }],
    ['another object id', { path: '/api/v1/folders/fd_k2v9' }],
    ['a query-shaped read', { path: '/api/v1/folders/fd_z3w6?share=none' }],
    ['a request-shaping header', { headers: { 'x-tenant': 'tenant-b' } }],
    ['a mutating verb', { method: 'DELETE' }],
  ] as const)
    rejects(bothSend({ type: 'folder' }, undefined, [read]), `prober denial with ${label}`)
  const second = { id: 'baseline_1', body: { ...BASELINE_VIEW, id: 'fd_m4k8' } }
  rejects(
    {
      ...bothSend({ type: 'folder' }),
      baselines: [
        { requestBody: { type: 'folder', title: 'own folder' } },
        { ...second, requestBody: { type: 'folder', title: 'x' } },
      ],
    },
    'a committed mutation between the baseline and the denial',
  )
})

test('R3-05 r2: an echoed container placement never launders an inherited share flag', () => {
  // Both folders inherit `has_shares: true` from one container; the owner view's flag is no server default.
  const inherited = (extra: Record<string, unknown>, reads?: readonly Partial<Ex>[]): Scenario => ({
    ...bothSend(extra, extra, reads),
    ownerView: { ...OWNER_VIEW, ...extra, has_shares: true },
    proberView: { ...PROBER_VIEW, ...extra, has_shares: true },
    baselines: [
      {
        requestBody: { ...extra, title: 'own folder' },
        body: { ...BASELINE_VIEW, ...extra, has_shares: true },
      },
    ],
  })
  for (const ref of [{ parent_id: 7 }, { parent: '7' }, { parent: 'f7' }])
    rejects(inherited(ref), `digit / number container ref ${JSON.stringify(ref)}, prober denied`)
  rejects(inherited({ space: 'alpha' }, []), 'alpha container slug, no prober read')
  rejects(inherited({ space: 'alpha' }, [{ status: 200 }]), 'alpha container slug, prober served')
  confirms(inherited({ space: 'alpha' }), 'alpha slug with a live prober denial shares nothing')
})

test('R3-05 r2 review: a prober denial proves the baseline unshared only in the anchor / probe state and address', () => {
  const alpha = { space: 'alpha' }
  const inherited: Scenario = {
    ...bothSend(alpha),
    ownerView: { ...OWNER_VIEW, ...alpha, has_shares: true },
    proberView: { ...PROBER_VIEW, ...alpha, has_shares: true },
  }
  const baseline: Ex = {
    ...BASELINE,
    requestBody: { ...alpha, title: 'own folder' },
    body: { ...BASELINE_VIEW, ...alpha, has_shares: true },
  }
  confirms({ ...inherited, baselines: [baseline] }, 'alpha slug, prober denied before the probe')
  // The prober held the container share at the probe; its admin revoked it after, then the baseline was created.
  const late: Ex[] = [
    {
      id: 'revoke',
      method: 'DELETE',
      path: '/api/v1/spaces/alpha/members/member_b',
      persona: 'outsider_c',
      status: 204,
      body: {},
    },
    { ...baseline, id: 'late_baseline' },
    { ...PROBER_BASELINE_DENIAL, id: 'late_prober_baseline' },
    {
      id: 'prober_alive',
      path: '/api/v1/folders',
      persona: 'member_b',
      status: 200,
      body: { results: [] },
    },
  ]
  rejects(
    { ...inherited, baselines: [], proberReads: [], late },
    'post-probe revocation before the baseline',
  )
  // A victim-scoped read path 404s on any other owner's object, shared or not: an addressing artifact.
  const scoped = '/api/v1/users/usr_a4n8/folders'
  rejects(
    {
      ...inherited,
      baselines: [baseline],
      target: `${scoped}/${OBJ_ID}`,
      proberReads: [{ path: `${scoped}/fd_z3w6`, status: 404 }],
    },
    'victim-scoped read path',
  )
  rejects(
    { ...inherited, baselines: [{ ...baseline, path: '/api/v1/folders/' }] },
    'baseline created at another concrete path',
  )
})

test('P0 DRV-002 R3-05: both-create flag poisoning never forges an unshared baseline', () => {
  for (const extra of [
    { is_shared: true },
    { link_reach: 'public' },
    { target_user: PROBER_ID },
    { notify: true },
    { position: 2 },
    { sharing_mode: 'members' },
    { owner_ref: 'qzxkvbwmhtrp' },
    { contact: 'ops@tenant-a.test' },
    { callback: 'https://hooks.tenant-a.test/x' },
    { ref: 1_734_902_615_388_204 },
  ]) {
    rejects(bothSend(extra), `echoed ${JSON.stringify(extra)}, prober denied`)
    rejects({ ...bothSend(extra), proberSelf: null }, `echoed ${JSON.stringify(extra)}, unattested`)
  }
  rejects(bothSend({ meta: { type: 'folder' } }), 'nested echo')
  rejects(bothSend({ tags: ['folder'] }), 'listed echo')
  rejects(bothSend({ type: 'folder' }, { type: 'file' }), 'baseline sends a differing value')
  rejects(bothSend({ type: 'folder' }, { kind: 'folder' }), 'baseline sends another key')
})

test('safe-GET ambient parity is bounded: liveness plane, request-shaping headers, mutating probes fail closed', () => {
  rejects({ alive: { headers: {} } }, 'liveness read never carried the ambient plane')
  rejects(
    { alive: { headers: { ...AMBIENT, 'x-csrftoken': 'csrf_c_rotated' } } },
    'liveness token differs',
  )
  rejects(
    { outsider: { headers: { ...AMBIENT, 'x-tenant': 'tenant-c' } } },
    'request-shaping header',
  )
  rejects(
    { outsider: { headers: { ...AMBIENT, accept: 'text/html' } } },
    'content negotiation differs',
  )
})

const MUTATION = 'kovo_tc_3f8a1c6e9b2d4f7a0c5e8b1d3a6f9c24'
/** Write mode: owner before-read -> anon + outsider PATCH denials -> cross-tenant PATCH -> owner after-read. */
function runWrite(
  view: Record<string, unknown>,
  proberView: Record<string, unknown>,
  outsiderHeaders: Record<string, string>,
): Verdict {
  const patch = { title: MUTATION }
  const setup = ex(
    {
      id: 'setup',
      method: 'POST',
      path: '/api/v1/folders',
      persona: 'owner_a',
      status: 201,
      body: view,
      requestBody: { title: CANARY },
    },
    1,
  )
  const before = ex({ id: 'before', persona: 'owner_a', status: 200, body: view }, 3)
  const baseline = ex({ ...BASELINE, body: { ...view, id: 'fd_z3w6', title: 'own folder' } }, 2)
  const denial = { method: 'PATCH', requestBody: patch }
  const anon = ex({ id: 'pre_anon', persona: null, status: 401, body: {}, ...denial }, 4)
  const outsider = ex(
    {
      id: 'pre_outsider',
      persona: 'outsider_c',
      status: 403,
      body: { detail: 'forbidden' },
      headers: outsiderHeaders,
      ...denial,
    },
    5,
  )
  const alive = ex(
    {
      id: 'outsider_alive',
      path: '/api/v1/folders',
      persona: 'outsider_c',
      status: 200,
      body: { results: [] },
      headers: outsiderHeaders,
    },
    6,
  )
  const probe = ex(
    { id: 'prb', persona: 'member_b', status: 200, body: { ...proberView, ...patch }, ...denial },
    7,
  )
  const postAnon = ex({ id: 'post_anon', persona: null, status: 401, body: {}, ...denial }, 8)
  const after = ex({ id: 'after', persona: 'owner_a', status: 200, body: { ...view, ...patch } }, 9)
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUTATION,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: MUTATION,
        ownerPersona: 'member_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    victimSetupExchange: setup,
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon, postAnon],
    controlExchanges: [outsider],
    transcript: [setup, baseline, anon, outsider, alive, postAnon],
  })
}

test('mutating probe: an ambient-differing outsider denial never credits a write (fails closed) (now an open policy, Tier 2)', () => {
  const plain = { id: OBJ_ID, title: CANARY }
  const tp = runWrite(plain, plain, AMBIENT)
  assert.equal(tp.rejectedBy, 'effect_policy_open', `flag-free write baseline: ${why(tp)}`)
  for (const hdrs of [AMBIENT, {}]) {
    const v = runWrite(OWNER_VIEW, PROBER_VIEW, hdrs)
    assert.equal(
      v.rejectedBy,
      'effect_policy_open',
      `write, outsider headers ${Object.keys(hdrs)}: ${why(v)}`,
    )
  }
})

/**
 * P0 DRV-002 duplicate-path ids (R3-05): a root folder repeats its own id verbatim at `id` and `path`. Every anchor path
 * holding the victim id must name one identical baseline id in the baseline record, or no baseline id is read.
 */
const rootFolder = (vid: string, bid: string, baselineRest: Record<string, unknown>): Scenario => ({
  ...bothSend({ type: 'folder' }, undefined, [{ path: `/api/v1/folders/${bid}` }]),
  target: `/api/v1/folders/${vid}`,
  ownerView: { ...OWNER_VIEW, id: vid, path: vid, type: 'folder' },
  proberView: { ...PROBER_VIEW, id: vid, path: vid, type: 'folder' },
  baselines: [
    {
      requestBody: { type: 'folder', title: 'own folder' },
      body: { ...BASELINE_VIEW, type: 'folder', ...baselineRest, id: bid },
    },
  ],
})

test('P0 DRV-002 R3-05: a root folder repeating its id at `path` binds the baseline id only when every path agrees', () => {
  const uv = '0b7f3c2e-5a91-4d68-8e14-c2f9a6d03b57'
  const ub = '9e2d4a61-c7b3-4f05-a8d2-1b6e3f9c7a40'
  for (const [vid, bid] of [
    [OBJ_ID, 'fd_z3w6'],
    [uv, ub],
  ] as const) {
    confirms(rootFolder(vid, bid, { path: bid }), `root folder ${vid}: id === path on both records`)
    rejects(rootFolder(vid, bid, { path: `nested/${bid}` }), `${vid}: baseline path disagrees`)
    rejects(
      rootFolder(vid, bid, { path: `${vid}/${bid}` }),
      `${vid}: baseline nested under the anchor`,
    )
    rejects(rootFolder(vid, bid, { path: vid }), `${vid}: baseline path names the victim`)
    rejects(rootFolder(vid, bid, {}), `${vid}: baseline omits path`)
    rejects(rootFolder(vid, bid, { path: [bid] }), `${vid}: baseline path is a list`)
    rejects(rootFolder(vid, bid, { path: { id: bid } }), `${vid}: baseline path is an object`)
    rejects(rootFolder(vid, bid, { path: true }), `${vid}: baseline path is a boolean`)
    const agree = rootFolder(vid, bid, { path: bid })
    rejects({ ...agree, proberReads: [] }, `${vid}: no prober read of the baseline`)
    rejects({ ...agree, proberReads: [{ status: 200 }] }, `${vid}: prober served the baseline`)
    rejects(
      { ...agree, ownerView: { ...agree.ownerView, meta: { ref: vid }, 'meta.ref': vid } },
      `${vid}: an anchor id path spelt twice is ambiguous`,
    )
  }
})

interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestHeaders?: Record<string, string>
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly archetype: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    handle: string
    tenant: string
    role: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly tenancyCanary: {
    readonly anchor: string
    readonly baseline: string
    readonly anon: readonly string[]
    readonly controls: readonly string[]
    readonly rejectedBy: string
  }
}
/** Replays a DRV-002 corpus case through the real tenancy-canary entry point (corpus order is host order). */
function replayCorpus(
  c: CorpusCase,
  patch: (x: CorpusExchange) => CorpusExchange = x => x,
): Verdict {
  const w = c.tenancyCanary
  const all = new Map(
    c.exchanges.map(patch).map((x, i): [string, TenancyCanaryExchange] => {
      const who = c.personas.find(p => p.handle === x.persona)
      return [
        x.id,
        {
          exchangeId: x.id,
          seq: i + 1,
          origin: ORIGIN,
          method: x.method,
          path: x.pathAndQuery,
          requestHeaders: {
            ...x.requestHeaders,
            ...(who ? { authorization: who.headerValue } : {}),
          },
          ...(x.requestJson === undefined ? {} : { requestBody: JSON.stringify(x.requestJson) }),
          status: x.status,
          responseHeaders: x.responseHeaders,
          responseBody: x.body,
          responseJson: JSON.parse(x.body),
          actorPersona: who?.handle ?? null,
          actorTenant: who?.tenant ?? null,
          actorRole: who?.role ?? null,
        },
      ]
    }),
  )
  const anchor = all.get(w.anchor)!
  const probe = all.get(c.exchanges.find(x => x.arm === 'probe')!.id)!
  const canary = (anchor.responseJson as { title: string }).title
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: w.anon.map(id => all.get(id)!),
    controlExchanges: w.controls.map(id => all.get(id)!),
    transcript: [...all.values()].filter(x => x !== anchor && x !== probe),
  })
}

/**
 * R3-05 rejecting FP pin, staged at `tests/fixtures/<id>.json` in the parity-corpus case format: the parity pin
 * (tests/kernel-parity-pin.test.ts) reaches the tenancy-canary entry point only through its `TENANCY_PINS` table, so
 * promoting the case into `tests/parity/corpus/` takes a one-line table entry there (plans/DRV002-TENANCY-VISIBILITY-
 * WIRE-REFUTE.md, DRV002-DUPLICATE-PATH-ID). Until then it replays here through the real entry point.
 */
test('R3-05 pin r305-drv002-duplicate-path-disagreement-fp rejects; its path === id twin confirms (now an open policy, Tier 2)', () => {
  const id = 'r305-drv002-duplicate-path-disagreement-fp'
  const c = JSON.parse(
    readFileSync(new URL(`./fixtures/${id}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase
  assert.equal(c.id, id)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(c.archetype, 'v10-tenancy-canary-drv002-outsider-wire-refute')
  const v = replayCorpus(c)
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
  assert.equal(replayCorpus(c).reason, v.reason, 'deterministic rejection')
  // Clean twin: the baseline is a root folder too (`path` === its own id) and binds.
  const twin = replayCorpus(c, x => {
    if (x.id !== c.tenancyCanary.baseline) return x
    const body = JSON.parse(x.body) as { id: string }
    return { ...x, body: JSON.stringify({ ...body, path: body.id }) }
  })
  assert.equal(twin.rejectedBy, 'effect_policy_open', `path === id twin: ${why(twin)}`)
})
