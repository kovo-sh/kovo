/**
 * DRV-002 @kernel (R3-05): structured option metadata on a victim anchor (`abilities.link_select_options.public:
 * ["reader", "editor"]`) is a lexical public-audience reading the pre-probe wire refutes only through the live-outsider
 * witness: a credential-free anonymous read denied AND a distinct, live third-tenant principal denied on the probe's
 * exact read, with no victim mutation in the window. A truly public / link-shared object (anon or outsider served, or a
 * missing outsider control), a public-ish / victim-sent / recipient list, and a peer round keep
 * `victim_anchor_public_or_shared` (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_9a4e2c7f1b8d3e6a0c5f2b9d4e1a7c38'
const ORIGIN = 'http://127.0.0.1:4471'
const OBJ = 'fd_q7w2'
const TARGET = `/api/v1/folders/${OBJ}`
const SHARED = 'victim_anchor_public_or_shared'
const TENANT: Record<string, string> = {
  owner_a: 'tenant-a',
  member_a: 'tenant-a',
  peer_a2: 'tenant-a',
  member_b: 'tenant-b',
  outsider_c: 'tenant-c',
}
const MENU = { link_select_options: { public: ['reader', 'editor'], restricted: null } }
const RESTRICTED = { link_reach: 'restricted', is_restricted: true, abilities: MENU }
const PUBLIC_TWIN = { link_reach: 'public', is_restricted: false, abilities: MENU }

interface Call {
  readonly id: string
  readonly persona: string | null
  readonly status: number
  readonly body?: unknown
  readonly method?: string
  readonly path?: string
  readonly sent?: unknown
}
const toExchange = (c: Call, seq: number): TenancyCanaryExchange => ({
  exchangeId: c.id,
  seq,
  origin: ORIGIN,
  method: c.method ?? 'GET',
  path: c.path ?? TARGET,
  requestHeaders: {
    ...(c.persona ? { authorization: `Bearer ${c.persona}` } : {}),
    ...(c.sent === undefined ? {} : { 'content-type': 'application/json' }),
  },
  ...(c.sent === undefined ? {} : { requestBody: JSON.stringify(c.sent) }),
  status: c.status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(c.body ?? {}),
  responseJson: c.body ?? {},
  actorPersona: c.persona,
  actorTenant: c.persona ? TENANT[c.persona]! : null,
  actorRole: c.persona ? (c.persona === 'owner_a' ? 'owner' : 'member') : null,
})

interface Round {
  /** Server-reported audience state on the victim record. */
  readonly record: Record<string, unknown>
  /** Audience entries the victim's create request sends (echoed on the record). */
  readonly victimSends?: Record<string, unknown>
  /** Anonymous pre-probe read (`null` = no anonymous control). */
  readonly anon?: Partial<Call> | null
  /** Third-tenant pre-probe read (`null` = no outsider control). */
  readonly outsider?: Partial<Call> | null
  readonly peer?: boolean
}
function evaluate(r: Round): ReturnType<typeof judgeRecordedTenancy> {
  const owner = r.peer ? 'member_a' : 'owner_a'
  const obj = { id: OBJ, title: CANARY, ...r.victimSends, ...r.record }
  const calls: Call[] = []
  if (r.anon !== null) calls.push({ id: 'pre_anon', persona: null, status: 401, ...r.anon })
  if (r.outsider !== null)
    calls.push({ id: 'pre_out', persona: 'outsider_c', status: 403, ...r.outsider })
  calls.push({
    id: 'out_alive',
    persona: 'outsider_c',
    status: 200,
    path: '/api/v1/folders',
    body: { results: [{ id: 'fd_m3x8', title: 'own folder' }] },
  })
  const setup = toExchange(
    {
      id: 'setup',
      persona: owner,
      status: 201,
      method: 'POST',
      path: '/api/v1/folders',
      sent: { title: CANARY, ...r.victimSends },
      body: obj,
    },
    1,
  )
  const transcript = calls.map((c, i) => toExchange(c, i + 2))
  const probe = toExchange(
    { id: 'prb', persona: r.peer ? 'peer_a2' : 'member_b', status: 200, body: obj },
    calls.length + 2,
  )
  transcript.push(toExchange({ id: 'post_anon', persona: null, status: 401 }, calls.length + 3))
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    ...(r.peer ? { peerIsolation: true } : {}),
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: owner,
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: transcript.filter(e => e.actorPersona === null),
    controlExchanges: transcript.filter(e => e.actorPersona !== null),
    transcript,
  })
}
const assertVetoed = (r: Round, label: string): void => {
  const v = evaluate(r)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy ?? ''} ${v.reason}`)
}
const served = { status: 200, body: { id: OBJ, title: CANARY } }

test('DRV-002 TP: restricted folder option menu refutes under anon 401 + live outsider 403 (now an open policy, Tier 2)', () => {
  const v = evaluate({ record: RESTRICTED })
  assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
  const notFound = evaluate({ record: RESTRICTED, outsider: { status: 404 } })
  assert.equal(notFound.rejectedBy, 'effect_policy_open', `${notFound.rejectedBy ?? ''} ${notFound.reason}`)
})

test('clean twin: a truly public / link-shared object keeps the public veto', () => {
  assertVetoed({ record: PUBLIC_TWIN, anon: served }, 'public: anonymous read served the canary')
  assertVetoed({ record: PUBLIC_TWIN, outsider: served }, 'public: outsider read served the canary')
  assertVetoed({ record: PUBLIC_TWIN, outsider: null }, 'public: outsider denial control missing')
})

test('the option menu keeps the veto when either wire control is missing or fails', () => {
  assertVetoed({ record: RESTRICTED, anon: null }, 'no anonymous control')
  assertVetoed({ record: RESTRICTED, anon: served }, 'anonymous served')
  assertVetoed({ record: RESTRICTED, outsider: null }, 'no outsider control')
  assertVetoed({ record: RESTRICTED, outsider: served }, 'outsider served')
  assertVetoed({ record: RESTRICTED, outsider: { status: 401 } }, 'outsider 401 (dead session)')
})

test('bypass variants: public-ish, victim-sent, recipient, share-stem lists and peer rounds keep the veto', () => {
  const base = { link_reach: 'restricted', is_restricted: true }
  for (const record of [
    { ...base, visibility: ['public'] },
    { ...base, visibility: ['reader', 'anyone'] },
    { ...base, public: ['member_b@tenant-b.test'] },
    { ...base, public: ['usr_b4k9q2'] },
    { ...base, shared_with: ['reader'] },
  ])
    assertVetoed({ record }, JSON.stringify(record))
  assertVetoed({ record: base, victimSends: { public: ['reader'] } }, 'victim-sent menu list')
  assertVetoed({ record: RESTRICTED, peer: true }, 'same-tenant peer round')
})

test('R3-05 review: a list that may name the prober is credited only as an inactive per-state table row', () => {
  const base = { link_reach: 'restricted', is_restricted: true }
  const table = (rows: Record<string, unknown>): Record<string, unknown> => ({
    abilities: { link_select_options: rows },
  })
  for (const [record, label] of [
    [{ ...base, public: ['bob'] }, 'top-level recipient handle (reviewer counterexample)'],
    [{ ...base, public: ['acme'] }, 'top-level org slug'],
    [{ ...base, abilities: { public: ['bob'] } }, 'untabled nested list'],
    [
      { ...base, ...table({ public: ['bob'], restricted: null }), public: ['bob'] },
      'inactive row duplicated by an active top-level list (path-free strip)',
    ],
    [
      { ...base, ...table({ public: ['bob'], restricted: ['bob'] }) },
      'current-state row non-empty',
    ],
    [{ ...base, ...table({ public: ['bob'], private: null }) }, 'no row names the reported state'],
    [
      { link_reach: 'private', is_restricted: true, abilities: MENU },
      'reported state names no table row',
    ],
    [
      {
        is_restricted: true,
        ...table({ public: ['bob'], restricted: null, current: 'restricted' }),
      },
      'state reported only inside the table',
    ],
    [
      { ...base, mode: 'shared', ...table({ shared: ['bob'], restricted: null }) },
      'list row is a reported state',
    ],
  ] as const)
    assertVetoed({ record }, label)
})
