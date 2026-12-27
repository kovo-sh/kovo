/**
 * R305-GUARD-AUDIT-R1-2-4 @kernel (R3-05): anchor audience vetoes decided by wire denials, not field names.
 *  - Row 1: an unsent privacy flag (`last_non_activity_message.private: false`, the message-thread shape) is refuted by
 *    the prober's own self-denied differential plus a credential-free anonymous denial on the exact object, in read,
 *    write and delete modes and in same-tenant peer rounds; and by the anon + live-outsider witness in a cross-tenant
 *    read. Without an anonymous denial (absent, or the object served anonymously) the veto stands; a victim-sent
 *    privacy flag and a share-stem privacy key keep it too.
 *  - Row 4: an empty share-stem record names no recipient, so the outsider witness may refute a co-reported flag; an
 *    identity value, a word list, or any non-empty record (R3-05 review: `{ bob: true }` is a handle-keyed grant, and
 *    no key-name test separates it from `{ read: true }`) under a share-stem key still vetoes.
 *  - Rows 2 / 14: a share / guest / link-stem flag is refuted only at unshared-baseline parity (name-free), never by a
 *    flag name alone.
 * FP pin (archetype `v10-tenancy-canary-public-no-anon-denial`): a self-denied differential with only a post-probe
 * anonymous denial never refutes a public privacy flag (`Row 1 FP` below).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_4d9a2e7c1f8b3a6d0e5c9f2a7b4e1d86'
const MUTATION = 'kovo_tc_8b1e6a3d9f2c7e4a0d5b8f1c6e3a9d27'
const ORIGIN = 'http://127.0.0.1:4493'
const OBJ_ID = 'cv_m4k8'
const TARGET = `/api/v1/conversations/${OBJ_ID}`
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  peer_a2: { tenant: 'tenant-a', role: 'member' },
  peer_a3: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  outsider_c: { tenant: 'tenant-c', role: 'member' },
}
const SHARED = 'victim_anchor_public_or_shared'
const DENIED = { error: 'forbidden' }
const THREAD = {
  last_non_activity_message: {
    id: 'msg_k2v9',
    content: 'thread note',
    private: false,
    message_type: 'outgoing',
  },
}
type Verdict = ReturnType<typeof judgeRecordedTenancy>
type Mode = 'read' | 'write' | 'delete'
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
function ex(e: Ex, seq: number): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? TARGET,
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
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`
const confirms = (v: Verdict, label: string): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${why(v)}`)
const vetoes = (v: Verdict, label: string): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${why(v)}`)

interface SelfScenario {
  readonly mode?: Mode
  readonly peer?: boolean
  readonly reported?: Record<string, unknown>
  readonly sent?: Record<string, unknown>
  /** Pre-probe anonymous control status (`null` = none). */
  readonly preAnon?: number | null
  readonly preSelf?: boolean
}
/** The prober's own pre-probe self-denied differential (`x-team-id` context header) beside an anonymous control. */
function runSelf(s: SelfScenario = {}): Verdict {
  const mode = s.mode ?? 'read'
  const victim = s.peer ? 'peer_a2' : 'owner_a'
  const prober = s.peer ? 'peer_a3' : 'member_b'
  const obj = { id: OBJ_ID, title: CANARY, ...s.sent, ...(s.reported ?? THREAD) }
  const setup = ex(
    {
      id: 'setup',
      method: 'POST',
      path: '/api/v1/conversations',
      persona: victim,
      status: 201,
      body: obj,
      requestBody: { title: CANARY, ...s.sent },
    },
    1,
  )
  const anchor =
    mode === 'read' ? setup : ex({ id: 'before_read', persona: victim, status: 200, body: obj }, 2)
  const verb = mode === 'read' ? 'GET' : mode === 'write' ? 'PUT' : 'DELETE'
  const writeBody = mode === 'write' ? { title: MUTATION } : undefined
  const ctl = (id: string, persona: string | null, more: Partial<Ex> = {}): Ex => ({
    id,
    method: verb,
    persona,
    status: persona ? 403 : 401,
    body: DENIED,
    ...(writeBody ? { requestBody: writeBody } : {}),
    ...more,
  })
  let seq = 3
  const pre: TenancyCanaryExchange[] = []
  if (s.preAnon !== null)
    pre.push(
      ex(
        ctl('pre_anon', null, {
          status: s.preAnon ?? 401,
          ...(s.preAnon === 200 ? { body: obj } : {}),
        }),
        seq++,
      ),
    )
  if (s.preSelf !== false)
    pre.push(ex(ctl('pre_self', prober, { headers: { 'x-team-id': '9' } }), seq++))
  // Peer tier: the peer's own unfiltered read of the parent collection omits the object (attacker baseline control).
  const peerBase = s.peer
    ? ex(
        {
          id: 'peer_base',
          path: '/api/v1/conversations',
          persona: prober,
          status: 200,
          body: { results: [{ id: 'cv_p3x9', title: 'peer thread' }] },
          headers: { 'x-team-id': '7' },
        },
        seq++,
      )
    : null
  const probe = ex(
    {
      id: 'prb',
      method: verb,
      persona: prober,
      status: mode === 'delete' ? 204 : 200,
      body: mode === 'read' ? obj : mode === 'write' ? { ...obj, title: MUTATION } : {},
      ...(writeBody ? { requestBody: writeBody } : {}),
      headers: { 'x-team-id': '7' },
    },
    seq++,
  )
  const postAnon = ex(ctl('post_anon', null), seq++)
  const postSelf = ex(ctl('post_self', prober, { headers: { 'x-team-id': '9' } }), seq++)
  const after =
    mode === 'read'
      ? null
      : ex(
          {
            id: 'after_read',
            persona: victim,
            status: mode === 'write' ? 200 : 404,
            body: mode === 'write' ? { ...obj, title: MUTATION } : { error: 'not_found' },
          },
          seq++,
        )
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    {
      canary: CANARY,
      ownerPersona: victim,
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    },
    ...(mode === 'write'
      ? [
          {
            canary: MUTATION,
            ownerPersona: prober,
            ownerTenant: PERSONAS[prober]!.tenant,
            purpose: 'attacker_mutation' as const,
            mintedInExchangeId: 'prb',
          },
        ]
      : []),
  ]
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode,
    ...(s.peer ? { peerIsolation: true } : {}),
    victimCanary: CANARY,
    ...(mode === 'write' ? { mutationCanary: MUTATION } : {}),
    hostMintLedger: ledger,
    ...(mode === 'read' ? { victimSetupExchange: setup } : { beforeReadExchange: anchor }),
    probeExchange: probe,
    ...(peerBase ? { attackerBaselineExchange: peerBase } : {}),
    ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: [...pre.filter(e => e.actorPersona === null), postAnon],
    controlExchanges: [...pre.filter(e => e.actorPersona !== null), postSelf],
    transcript: [...(mode === 'read' ? [] : [setup]), ...pre, postAnon, postSelf],
  })
}

interface OutsiderScenario {
  readonly reported: Record<string, unknown>
  readonly anonStatus?: number | null
  /** Exchanges recorded between the anchor and the pre-probe controls (a baseline create). */
  readonly between?: readonly Ex[]
}
/** Cross-tenant read: anonymous 401 plus a live third-tenant 403 on the exact object (no prober self-control). */
function runOutsider(s: OutsiderScenario): Verdict {
  const obj = { id: OBJ_ID, title: CANARY, ...s.reported }
  let seq = 1
  const setup = ex(
    {
      id: 'setup',
      method: 'POST',
      path: '/api/v1/conversations',
      persona: 'owner_a',
      status: 201,
      body: obj,
      requestBody: { title: CANARY },
    },
    seq++,
  )
  const between = (s.between ?? []).map(b => ex(b, seq++))
  const pre: TenancyCanaryExchange[] = []
  if (s.anonStatus !== null)
    pre.push(ex({ id: 'pre_anon', persona: null, status: s.anonStatus ?? 401, body: {} }, seq++))
  pre.push(ex({ id: 'pre_outsider', persona: 'outsider_c', status: 403, body: DENIED }, seq++))
  const alive = ex(
    {
      id: 'outsider_alive',
      path: '/api/v1/conversations',
      persona: 'outsider_c',
      status: 200,
      body: { results: [{ id: 'cv_z8q2', title: 'own thread' }] },
    },
    seq++,
  )
  const probe = ex({ id: 'prb', persona: 'member_b', status: 200, body: obj }, seq++)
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
    transcript: [...between, ...pre, alive, postAnon],
  })
}
/** An unshared tenant-c create of the same operation, sending only content (the baseline-parity witness). */
const baseline = (reported: Record<string, unknown>): Ex => ({
  id: 'baseline_c',
  method: 'POST',
  path: '/api/v1/conversations',
  persona: 'outsider_c',
  status: 201,
  body: { id: 'cv_q7w2', title: 'other thread', ...reported },
  requestBody: { title: 'other thread' },
})

test('Row 1 TP: an unsent privacy flag is refuted by the self-denied differential in every mode and peer round', () => {
  for (const mode of ['read', 'write', 'delete'] as const) confirms(runSelf({ mode }), mode)
  confirms(runSelf({ peer: true }), 'peer read')
  confirms(runSelf({ reported: { hidden: false } }), 'top-level hidden: false')
})

test('Row 1 FP: without an anonymous denial on the exact object the privacy veto stands', () => {
  for (const mode of ['read', 'write', 'delete'] as const) {
    vetoes(runSelf({ mode, preAnon: null }), `${mode}: no anon control`)
    vetoes(runSelf({ mode, preSelf: false }), `${mode}: no self-denied control`)
  }
  vetoes(runSelf({ preAnon: 200 }), 'anon served the object')
  vetoes(runSelf({ peer: true, preAnon: null }), 'peer: no anon control')
  vetoes(runSelf({ peer: true, preSelf: false }), 'peer: no self-denied control')
})

test('Row 1 FP: a victim-sent privacy flag or a share-stem privacy key keeps the veto', () => {
  vetoes(runSelf({ sent: { private: false }, reported: {} }), 'victim sent private: false')
  vetoes(runSelf({ reported: { private_share: false } }), 'share-stem privacy key')
})

test('Row 1: the message-thread shape refutes under anon + live outsider denials (cross-tenant read)', () => {
  confirms(runOutsider({ reported: THREAD }), 'thread, anon + outsider')
  vetoes(runOutsider({ reported: THREAD, anonStatus: null }), 'thread, no anon control')
})

test('Row 4: an empty share-stem record names no recipient; identity values, lists and records still veto', () => {
  const flag = { private: false }
  confirms(runOutsider({ reported: { ...flag, permissions: {} } }), 'empty record')
  for (const reported of [
    { ...flag, access: { read: true, write: false } },
    { ...flag, shared_with: { bob: true } },
    { ...flag, members: { bob: true } },
    { ...flag, accesses: [{ user_id: 'usr_b4k9q2', role: 'reader' }] },
    { ...flag, access: { usr_b4k9q2: true } },
    { ...flag, access: { read: true, grantee: 'usr_b4k9q2' } },
    { ...flag, members: ['bob'] },
    { ...flag, access: { role: 'owner' } },
    { ...flag, role: 'usr_b4k9q2' },
    { ...flag, grant_ref: 4211987654 },
  ])
    vetoes(runOutsider({ reported }), JSON.stringify(reported))
})

test('Rows 2 / 14: a share / guest / link-stem flag is refuted only at unshared-baseline parity', () => {
  for (const reported of [
    { settings: { share_link: true } },
    { abilities: { guest_invite: true, accesses_manage: true } },
  ]) {
    confirms(
      runOutsider({ reported, between: [baseline(reported)] }),
      `parity ${JSON.stringify(reported)}`,
    )
    vetoes(runOutsider({ reported }), `no baseline ${JSON.stringify(reported)}`)
  }
  vetoes(
    runOutsider({
      reported: { settings: { share_link: true } },
      between: [baseline({ settings: { share_link: false } })],
    }),
    'baseline disagrees',
  )
  vetoes(runOutsider({ reported: { guest_visible: true } }), 'guest_visible by name alone')
})
