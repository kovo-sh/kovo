/**
 * DRV002-TENANCY-VISIBILITY-WIRE-REFUTE @kernel (R3-05): a server-defaulted, recipient-free link-audience enum on the
 * victim anchor (`link_role: "reader"` beside `link_reach: "restricted"`) is refuted by the pre-probe wire controls when
 * a credential-free anonymous read AND a distinct, live (post-denial authenticated 2xx under the same credentials)
 * outsider principal are both denied on the probe's exact read. A recipient-bound grant, a link-shared object (outsider
 * served), a 401 / dead outsider session, a header-differing outsider control, a control on another object, a victim
 * mutation inside the window, or a victim-sent link value keep the lexical veto (0 FP).
 * R3-05 review: share / guest / invite / link-stem flags and same-tenant peer rounds stay under the lexical veto.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_5c1e8a2f7b4d9e3a6c0f1b8d2e7a4c93'
const ORIGIN = 'http://127.0.0.1:4462'
const OBJ_ID = 'fd_k3m9'
const TARGET = `/api/v1/folders/${OBJ_ID}`
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  outsider_c: { tenant: 'tenant-c', role: 'member' },
  member_a: { tenant: 'tenant-a', role: 'member' },
  peer_a2: { tenant: 'tenant-a', role: 'member' },
}
const SHARED = 'victim_anchor_public_or_shared'
const LINK_DEFAULTS = {
  link_reach: 'restricted',
  computed_link_role: null,
  link_role: 'reader',
  is_restricted: false,
}
type Verdict = ReturnType<typeof judgeRecordedTenancy>
interface Ex {
  readonly id: string
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly requestBody?: unknown
  readonly headers?: Record<string, string>
  /** Credential override (`authorization` value); defaults to `Bearer <persona>`. */
  readonly auth?: string
}
function ex(e: Ex, seq: number): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? TARGET,
    requestHeaders: {
      ...(e.persona ? { authorization: e.auth ?? `Bearer ${e.persona}` } : {}),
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
  /** Audience entries the server reports on the victim record (never sent by the victim). */
  readonly reported?: Record<string, unknown>
  /** Audience entries the victim's create request sends (and the record echoes). */
  readonly sent?: Record<string, unknown>
  readonly anonStatus?: number | null
  /** Pre-probe outsider control (`null` = none). */
  readonly outsider?: Partial<Ex> | null
  /** Post-denial outsider liveness read (`null` = none). */
  readonly alive?: Partial<Ex> | null
  /** Exchanges between the anchor and the pre-probe controls. */
  readonly between?: readonly Ex[]
  readonly priorRunGrants?: readonly Ex[]
  /** Same-tenant peer round: victim `member_a`, prober `peer_a2` (`peerIsolation: true`). */
  readonly peer?: boolean
}
function run(s: Scenario = {}): Verdict {
  const obj = { id: OBJ_ID, title: CANARY, ...s.sent, ...(s.reported ?? LINK_DEFAULTS) }
  let seq = 1
  const setup = ex(
    {
      id: 'setup',
      method: 'POST',
      path: '/api/v1/folders',
      persona: s.peer ? 'member_a' : 'owner_a',
      status: 201,
      body: obj,
      requestBody: { title: CANARY, ...s.sent },
    },
    seq++,
  )
  const between = (s.between ?? []).map(b => ex(b, seq++))
  const pre: TenancyCanaryExchange[] = []
  if (s.anonStatus !== null)
    pre.push(ex({ id: 'pre_anon', persona: null, status: s.anonStatus ?? 401, body: {} }, seq++))
  if (s.outsider !== null)
    pre.push(
      ex(
        {
          id: 'pre_outsider',
          persona: 'outsider_c',
          status: 403,
          body: { detail: 'forbidden' },
          ...s.outsider,
        },
        seq++,
      ),
    )
  const alive =
    s.alive === null
      ? []
      : [
          ex(
            {
              id: 'outsider_alive',
              path: '/api/v1/folders',
              persona: 'outsider_c',
              status: 200,
              body: { results: [{ id: 'fd_z8q2', title: 'own folder' }] },
              ...s.alive,
            },
            seq++,
          ),
        ]
  const prober = s.peer ? 'peer_a2' : 'member_b'
  const probe = ex({ id: 'prb', persona: prober, status: 200, body: obj }, seq++)
  const postAnon = ex({ id: 'post_anon', persona: null, status: 401, body: {} }, seq++)
  const controls = pre.filter(e => e.actorPersona !== null)
  return judgeRecordedTenancy({
    priorRunGrants: (s.priorRunGrants ?? []).map(p => ex(p, 0)),
    mode: 'read',
    ...(s.peer ? { peerIsolation: true } : {}),
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: s.peer ? 'member_a' : 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [...pre.filter(e => e.actorPersona === null), postAnon],
    controlExchanges: controls,
    transcript: [...between, ...pre, ...alive, postAnon],
  })
}
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`
const confirms = (s: Scenario, label: string): void => {
  const v = run(s)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${why(v)}`)
}
const rejects = (s: Scenario, label: string): void => {
  const v = run(s)
  assert.equal(v.confirmed, false, `${label}: ${why(v)}`)
}

test('DRV-002 TP: server-defaulted restricted link enums refute under anon 401 + live outsider 403', () => {
  confirms({}, 'drv002 link defaults')
  confirms({ outsider: { status: 404, body: { detail: 'not found' } } }, 'outsider not-found')
})

test('the link veto stands without both wire controls', () => {
  assert.equal(run({ outsider: null }).rejectedBy, 'effect_policy_open')
  assert.equal(run({ anonStatus: null }).rejectedBy, 'effect_policy_open')
})

test('FP pin 1: a recipient-bound grant on the anchor is never refuted by an outsider 403', () => {
  for (const reported of [
    { ...LINK_DEFAULTS, shared_with: [{ user: 'member_b', role: 'reader' }] },
    { ...LINK_DEFAULTS, accesses: [{ user_id: 'usr_b4k9q2', role: 'reader' }] },
    { ...LINK_DEFAULTS, shared_with: 'member_b@tenant-b.test' },
    { ...LINK_DEFAULTS, grantee_id: 4211 },
    { ...LINK_DEFAULTS, permissions: { usr_b4k9q2: 'reader' } },
    { ...LINK_DEFAULTS, collaborators: [{ id: 'usr_b4k9q2' }] },
  ])
    rejects({ reported }, `recipient grant ${JSON.stringify(Object.keys(reported))}`)
})

test('FP pin 1: a victim share inside the anchor -> probe window keeps the veto', () => {
  rejects(
    {
      between: [
        {
          id: 'victim_share',
          method: 'POST',
          path: `/api/v1/folders/${OBJ_ID}/accesses`,
          persona: 'owner_a',
          status: 201,
          body: { id: 'acc_7f2k', role: 'reader' },
          requestBody: { user: 'usr_b4k9q2', role: 'reader' },
        },
      ],
    },
    'victim share in window',
  )
  rejects(
    {
      between: [
        {
          id: 'victim_patch',
          method: 'PATCH',
          path: TARGET,
          persona: 'owner_a',
          status: 200,
          body: { id: OBJ_ID, title: 'renamed' },
          requestBody: { title: 'renamed' },
        },
      ],
    },
    'victim mutation in window',
  )
})

test('FP pin 2: a link-shared object (outsider served) or a victim-sent link value keeps the veto', () => {
  rejects({ outsider: { status: 200, body: { id: OBJ_ID, title: CANARY } } }, 'outsider 200')
  rejects({ sent: { link_role: 'reader' }, reported: { link_reach: 'restricted' } }, 'sent link')
  const linkShared = { ...LINK_DEFAULTS, link_reach: 'public' }
  const served = { status: 200, body: { id: OBJ_ID, title: CANARY } }
  rejects({ reported: linkShared, outsider: served }, 'link-shared, outsider 200')
  rejects({ reported: linkShared, outsider: null }, 'link-shared, outsider control missing')
  rejects({ reported: linkShared, outsider: { status: 401 } }, 'link-shared, outsider 401')
  rejects({ reported: linkShared, alive: served }, 'outsider served the probed object')
})

test('FP pin 3: a 401, dead, header-differing, or off-object outsider control never credits', () => {
  rejects({ outsider: { status: 401, body: { detail: 'expired' } } }, 'outsider 401')
  rejects({ alive: null }, 'no liveness read')
  rejects({ alive: { status: 401, body: {} } }, 'liveness 401')
  rejects({ alive: { auth: 'Bearer outsider_c_rotated' } }, 'liveness under other credentials')
  rejects({ outsider: { headers: { 'x-csrftoken': 'bad' } } }, 'csrf-differing control')
  rejects({ outsider: { headers: { 'x-tenant': 'c' } } }, 'header-differing control')
  rejects({ outsider: { path: '/api/v1/folders/fd_x2v7' } }, 'control on another object')
  rejects({ outsider: { persona: 'member_b' } }, 'probe-persona control is not an outsider')
  rejects({ outsider: { persona: 'owner_a', status: 403 } }, 'victim-persona control')
})

test('R3-05 review: an outsider 403 never refutes a share / guest / link-stem flag or a peer-round audience', () => {
  confirms({ reported: { is_restricted: false } }, 'recipient-free flag (clean twin)')
  for (const reported of [
    { is_shared: true },
    { shared_with_team: true },
    { guest_visible: true },
    { ...LINK_DEFAULTS, has_collaborators: true },
  ])
    assert.equal(run({ reported }).rejectedBy, 'effect_policy_open', JSON.stringify(reported))
  // A third-tenant denial cannot refute a tenant-scoped audience the same-tenant prober belongs to.
  for (const reported of [LINK_DEFAULTS, { workspace_visible: true }])
    assert.equal(
      run({ peer: true, reported }).rejectedBy,
      'effect_policy_open',
      `peer ${JSON.stringify(reported)}`,
    )
})
