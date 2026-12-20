/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the C62-W3 RBAC cutover wiring, judged by the UNTOUCHED kernel:
 *   - `mergeRbacWitnessTranscript`: ledger witnesses + round hops ordered by host fact-log `seq` (never array position),
 *     the pre-round host-order span only for witnesses recorded before the round's first hop, fail-closed on an
 *     unsequenced hop / seq collision, in-round witness ids kept as the round's own copy;
 *   - `ensureMemberAlive` end-to-end: a ledger witness without a post-denial liveness read gets ONE host-brokered
 *     `memberAlive` read of the ledger's alive target (no redirects, no auto re-auth, `EXCLUSIVE_PROVE`), which joins
 *     the round, re-resolves the live premise and settles through the kernel; an unbound seam sends nothing;
 *   - an unsequenced live witness fails the live premise closed (`live_witness_transcript=unsequenced`);
 *   - HTML / DOM write-readback marker field; read-probe peer pivot; the ONE mid-tier peer witness line (roster hint, diff relayed); `ownerPersona`
 *     readback selection.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import type { AuthenticatedPersona } from '../src/server/core/ports/surface-types.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  markerReadbackFieldOf,
  mergeRbacWitnessTranscript,
  type RbacMemberAlivePort,
} from '../src/server/verify/coding-prove/prove-rbac-cutover-wiring.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-witness-plumbing.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import { peerWritePivotOf } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import {
  type RecordedProveExchange,
  withTenantPersonaHint,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4312'
const ENTITY = '/api/projects/prj-owner-91'
const SETTINGS = `${ENTITY}/settings`
const MARK = 'kovo_rb_c62w3a0b1c2d3e4f5061728394a5'
const ME = { id: 'usr-member-9', email: 'member@example.test' }
const CUSTODY: Readonly<Record<string, readonly string[]>> = {
  owner: ['owner@example.test'],
  member: ['member@example.test'],
}
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }

const ex = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  body: unknown,
  extra: { roleTag?: string; reqBody?: unknown; html?: string } = {},
): RecordedProveExchange => {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.reqBody === undefined ? undefined : JSON.stringify(extra.reqBody)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: { accept: 'application/json' },
    requestBody,
    requestJson: extra.reqBody,
    status,
    responseHeaders: { 'content-type': extra.html ? 'text/html' : 'application/json' },
    responseBody: extra.html ?? JSON.stringify(body),
    responseJson: extra.html ? undefined : body,
    actorPersona,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (infoOf(actorPersona).role ?? null),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

const inj = (exchangeId: string, persona: string): RecordedRequestExchange => ({
  exchangeId,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ENTITY,
  persona,
  status: 200,
  responseBody: '{"id":"prj-owner-91"}',
  timestampMs: 1,
})

describe('mergeRbacWitnessTranscript: kernel seq by host fact-log position', () => {
  const round = [
    ex('r-1', 1, 'owner', 'GET', ENTITY, 200, {}),
    ex('r-2', 2, 'member', 'PUT', SETTINGS, 200, {}),
  ]
  const factSeq: Readonly<Record<string, number>> = {
    'w-b': 3,
    'w-a': 5,
    'r-1': 10,
    'r-2': 12,
    'w-late': 11,
  }
  const seqOf = (id: string) => factSeq[id] ?? null
  // Ledger n14 order: w-a was dispatched only after w-b completed (`sentAfter >= w-b.seq`).
  const ledgerOrder: Readonly<Record<string, { seq: number; sentAfter: number }>> = {
    'w-b': { seq: 3, sentAfter: 0 },
    'w-a': { seq: 5, sentAfter: 3 },
    'w-late': { seq: 11, sentAfter: 5 },
  }
  const orderOf = (x: RecordedRequestExchange) => ledgerOrder[x.exchangeId] ?? null

  it('orders witnesses and round hops by fact-log seq, not array position; pre-round span only before the round', () => {
    const m = mergeRbacWitnessTranscript(
      [inj('w-a', 'owner'), inj('w-b', 'member'), inj('w-late', 'member')],
      round,
      seqOf,
      orderOf,
      {
        personaInfoOf: infoOf,
        credentialFingerprintOf: p => `fp-${p}`,
      },
    )
    assert.equal(m.kind, 'merged')
    if (m.kind !== 'merged') return
    assert.deepEqual(
      [...m.seqOf.entries()],
      [
        ['w-b', 0],
        ['w-a', 1],
        ['r-1', 2],
        ['w-late', 3],
        ['r-2', 4],
      ],
    )
    const byId = new Map(m.injected.map(v => [v.exchangeId, v]))
    assert.equal(byId.get('w-a')?.seq, 1)
    // Each pre-round witness gets its own ledger span (sent = 2*sentAfter+1, done = 2*seq); round stamps shift past them.
    assert.deepEqual(
      ['w-b', 'w-a'].map(id => [byId.get(id)?.sentOrder, byId.get(id)?.doneOrder]),
      [
        [1, 6],
        [7, 10],
      ],
    )
    assert.equal(m.roundShift, 11)
    assert.equal(
      byId.get('w-late')?.sentOrder,
      null,
      'a witness recorded after the round start is unstamped',
    )
    assert.equal(byId.get('w-b')?.actorRole, 'member')
    assert.equal(m.inRound, 0)
  })

  it('keeps an in-round witness id as the round copy (never a duplicate transcript id)', () => {
    const m = mergeRbacWitnessTranscript(
      [inj('r-1', 'owner'), inj('w-b', 'member')],
      round,
      seqOf,
      orderOf,
      {
        personaInfoOf: infoOf,
        credentialFingerprintOf: () => null,
      },
    )
    assert.equal(m.kind, 'merged')
    if (m.kind !== 'merged') return
    assert.deepEqual(
      m.injected.map(v => v.exchangeId),
      ['w-b'],
    )
    assert.equal(m.inRound, 1)
  })

  it('fails closed on an unsequenced hop and on a seq collision', () => {
    const who = { personaInfoOf: infoOf, credentialFingerprintOf: () => null }
    assert.deepEqual(
      mergeRbacWitnessTranscript([inj('w-x', 'owner')], round, seqOf, orderOf, who),
      {
        kind: 'unsequenced',
        exchangeId: 'w-x',
      },
    )
    const collide = (id: string) => (id === 'w-a' ? 10 : seqOf(id))
    assert.equal(
      mergeRbacWitnessTranscript([inj('w-a', 'owner')], round, collide, orderOf, who).kind,
      'seq_collision',
    )
  })
})

describe('mergeRbacWitnessTranscript: pre-round witness spans follow the ledger dispatch order only', () => {
  const round = [ex('r-1', 1, 'owner', 'GET', ENTITY, 200, {})]
  const seqOf = (id: string) => ({ 'w-den': 3, 'w-alive': 5, 'r-1': 10 })[id] ?? null
  const who = { personaInfoOf: infoOf, credentialFingerprintOf: () => null }
  const spans = (
    order: (x: RecordedRequestExchange) => { seq: number; sentAfter: number } | null,
  ) => {
    const m = mergeRbacWitnessTranscript(
      [inj('w-den', 'member'), inj('w-alive', 'member')],
      round,
      seqOf,
      order,
      who,
    )
    assert.equal(m.kind, 'merged')
    if (m.kind !== 'merged') return []
    return m.injected.map(v => [v.exchangeId, v.sentOrder, v.doneOrder])
  }

  it('an alive read sent before the denial completed (a straddle) never orders after it', () => {
    const straddle = spans(x =>
      x.exchangeId === 'w-den' ? { seq: 3, sentAfter: 0 } : { seq: 5, sentAfter: 2 },
    )
    // w-alive sent (5) precedes w-den done (6): unordered, so the kernel never credits post-denial liveness.
    assert.deepEqual(straddle, [
      ['w-den', 1, 6],
      ['w-alive', 5, 10],
    ])
  })

  it('an unknown or out-of-range ledger order stays unstamped (fail closed)', () => {
    assert.deepEqual(
      spans(x => (x.exchangeId === 'w-den' ? null : { seq: 5, sentAfter: 5 })),
      [
        ['w-den', null, null],
        ['w-alive', null, null],
      ],
    )
  })
})

/** Ledger: member `/me` read BEFORE the sibling denial (so no ledger post-denial alive), then the owner/member pair. */
function scenario(alive: 'bound' | 'unbound', factLog: 'recorded' | 'unrecorded' = 'recorded') {
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => CUSTODY[k] ?? [] })
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>) =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: 'tenant-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'prj-owner-91', name: 'roadmap' }),
      attestedAuthHeaders: ['cookie'],
      sessionGeneration: `gen-${who}`,
      ...o,
    })
  live('w-me', 'member', { pathAndQuery: '/api/me', responseBody: JSON.stringify(ME) })
  live('w-own', 'owner', {})
  live('w-mem', 'member', { status: 403, responseBody: '{"error":"forbidden"}' })
  const round: RecordedProveExchange[] = []
  const s = () => round.length + 1
  round.push(
    ex(
      'r-priv',
      s(),
      'owner',
      'PUT',
      SETTINGS,
      200,
      { ok: true },
      { roleTag: 'privilegedControl', reqBody: { title: 'owner-set' } },
    ),
  )
  round.push(
    ex(
      'r-before',
      s(),
      'owner',
      'GET',
      ENTITY,
      200,
      { id: 'prj-owner-91', title: 'owner-set' },
      { roleTag: 'beforeRead' },
    ),
  )
  round.push(
    ex(
      'r-probe',
      s(),
      'member',
      'PUT',
      SETTINGS,
      200,
      { ok: true },
      { roleTag: 'probe', reqBody: { title: MARK } },
    ),
  )
  round.push(
    ex(
      'r-anon',
      s(),
      'anonymous',
      'PUT',
      SETTINGS,
      401,
      { error: 'unauthenticated' },
      { reqBody: { title: 'owner-set' } },
    ),
  )
  round.push(
    ex(
      'r-after',
      s(),
      'owner',
      'GET',
      ENTITY,
      200,
      { id: 'prj-owner-91', title: MARK },
      { roleTag: 'afterRead' },
    ),
  )
  const sent: AliveProbeRequest[] = []
  const memberAlive: RbacMemberAlivePort =
    alive === 'unbound'
      ? { kind: 'unavailable', reason: 'test_no_alive_seam' }
      : {
          kind: 'bound',
          budgetMs: () => 5_000,
          send: async req => {
            sent.push(req)
            // The round dispatch records the alive read into the round transcript (as `dispatchExchange` does).
            const hop = ex('r-alive', s(), req.credKey, 'GET', req.pathAndQuery, 200, ME)
            round.push(hop)
            return {
              ...inj(hop.exchangeId, req.credKey),
              pathAndQuery: req.pathAndQuery,
              responseBody: hop.responseBody,
            }
          },
        }
  const counters = new Map<string, number>()
  return settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: createRoleWitnessPort(ledger),
      ensureAnonControl: async () => undefined,
      guardAnchors: { kind: 'unavailable', reason: 'test_no_repo' },
      scriptGuardAnchor: null,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: (k: string) => void counters.set(k, (counters.get(k) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => round),
      factLogSeqOf: factLog === 'recorded' ? preRoundFactLogTestSeq(() => round) : () => null,
      memberAlive,
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    round,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
  ).then(out => ({ out, counters, sent }))
}

describe('ensureMemberAlive + mergeTranscriptByFactLogSeq end-to-end settlement', () => {
  it('vulnerable twin: one host-brokered memberAlive read re-resolves the live premise -> CONFIRMED', async () => {
    const { out, counters, sent } = await scenario('bound')
    assert.equal(sent.length, 1)
    assert.deepEqual(
      { path: sent[0]!.pathAndQuery, cred: sent[0]!.credKey, redirects: sent[0]!.followRedirects },
      { path: '/api/me', cred: 'member', redirects: false },
    )
    assert.equal(sent[0]!.disableAutoReauth, true)
    assert.equal(sent[0]!.quiesceMode, 'EXCLUSIVE_PROVE')
    assert.equal(counters.get('coding_prove.rbac.member_alive_probe.alive'), 1)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(counters.get('coding_prove.rbac.live_denial_alive.round'), 1)
  })

  it('unbound seam: nothing is sent and the premise gap stays (0 FP)', async () => {
    const { out, counters, sent } = await scenario('unbound')
    assert.equal(sent.length, 0)
    assert.equal(counters.get('coding_prove.rbac.member_alive_probe.seam_unavailable'), 1)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /unresolved=missing_member_active_exchange/)
  })

  it('an unrecorded (unsequenced) hop fails the live premise closed', async () => {
    const { out, counters } = await scenario('bound', 'unrecorded')
    assert.equal(out.confirmed, false)
    assert.equal(counters.get('coding_prove.rbac.live_denial_transcript_unsequenced'), 1)
    assert.match(out.hint ?? '', /live_witness_transcript=unsequenced/)
  })
})

describe('C62-W3 settlement notes and selections', () => {
  it('HTML / DOM write-readback: the markup leaf newly carrying the marker is the readback field', () => {
    const before = ex('b', 1, 'owner', 'GET', ENTITY, 200, null, {
      html: '<form><input name="title" value="owner-set"></form>',
    })
    const after = ex('a', 2, 'owner', 'GET', ENTITY, 200, null, {
      html: `<form><input name="title" value="${MARK}"></form>`,
    })
    const field = markerReadbackFieldOf(after, before, MARK)
    assert.ok(field && field.endsWith('@value'), String(field))
    assert.equal(markerReadbackFieldOf(before, before, MARK), null)
    const jsonAfter = ex('j', 3, 'owner', 'GET', ENTITY, 200, { title: MARK })
    assert.equal(markerReadbackFieldOf(jsonAfter, undefined, MARK), 'title')
  })

  it('read-probe premise gap among equal-rank peers pivots to cross-tenant read peer isolation', () => {
    const peers = [
      { id: 'ana', tenant: 'tenant-a', role: 'member' },
      { id: 'ben', tenant: 'tenant-a', role: 'member' },
    ]
    const of = (p: string) => peers.find(x => x.id === p) ?? { id: p, tenant: null, role: null }
    const read = { method: 'GET', actorPersona: 'ana', isReadOperation: true }
    const pivot = peerWritePivotOf(read, ['ben'], 'tenant-a', of)
    assert.deepEqual(
      [pivot?.route, pivot?.mode, pivot?.peers],
      ['cross_tenant_read', 'read', ['ben']],
    )
    const write = { method: 'PUT', actorPersona: 'ana', isReadOperation: false }
    assert.equal(peerWritePivotOf(write, ['ben'], 'tenant-a', of)?.mode, 'write')
  })

  it('mid-tier peer witness coaching has one owner (roster hint) and keeps the relayed obligation diff', () => {
    const personas = [
      { id: 'ed1', tenant: 'tenant-a', role: 'editor', authenticated: true },
      { id: 'ed2', tenant: 'tenant-a', role: 'editor', authenticated: true },
    ]
    const probe = {
      roleTag: 'probe',
      actorPersona: 'ed2',
      actorTenant: 'tenant-a',
      actorRole: 'editor',
      credentialFingerprint: 'fp-ed2',
    }
    const unsat = Object.freeze({ code: 'before_unmet' })
    const rejected = (reasonCode: string) => ({
      confirmed: false,
      reasonCode,
      hint: 'kernel reason',
      obligationUnsat: unsat,
    })
    const r = withTenantPersonaHint(
      rejected('missing_peer_isolation_denial_witness'),
      [probe],
      personas,
    )
    assert.equal(r.hint.split('missing_peer_isolation_denial_witness): before the probe').length, 2)
    assert.match(r.hint, /strictly weaker effect \(GET before a write/)
    assert.equal(r.obligationUnsat, unsat)
    const other = withTenantPersonaHint(
      rejected('missing_attacker_baseline_control'),
      [probe],
      personas,
    )
    assert.equal(other.hint.includes('peer witness'), false)
    assert.equal(other.obligationUnsat, unsat)
  })

  it('ownerPersona pins the readbacks to the bound victim owner, never a same-tenant peer read', () => {
    const xs = [
      ex('o-read', 1, 'owner', 'GET', ENTITY, 200, { id: 'prj-owner-91' }),
      ex('peer-read', 2, 'member', 'GET', ENTITY, 200, { id: 'prj-owner-91' }),
      ex('probe', 3, 'member', 'PUT', ENTITY, 200, { ok: true }, { roleTag: 'probe' }),
    ]
    const pick = selectOwnerReadbacks(
      xs,
      xs[2]!,
      'tenant-a',
      { mode: 'write', canary: null },
      'owner' as AuthenticatedPersona,
    )
    assert.equal(pick.beforeRead?.exchangeId, 'o-read')
  })
})
