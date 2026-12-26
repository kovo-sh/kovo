/**
 * Phase-0 role-denial backfill + RBAC pre-probe witness armer.
 *
 *   - `backfillRoleDenialLedgerFromPhase0`: Phase-0 principal captures reach the REAL live role-denial ledger only when
 *     each hop carries an attested fingerprint, auth generation and wire seq; a superseded generation, an ambiguous
 *     fingerprint, a truncated body or a non-fresh ledger never feeds it.
 *   - `ensurePreProbeRoleWitness`: over a real 127.0.0.1 server, a GET read-framing gap brokers exactly one owner read and
 *     one member read of the query-stripped probe path; every other shape (session-ending GET, retired parent-entity
 *     child route, resolved premise, repeat attempt) sends nothing extra.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { ensurePreProbeRoleWitness } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import { backfillRoleDenialLedgerFromPhase0 } from '../src/server/verify/coding-prove/live-role-denial-backfill.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
const TENANTS: Record<string, string> = { admin: 'acme', member: 'acme' }

let n = 0
const frame = (persona: string, over: Partial<CapturedWireFrame> = {}): CapturedWireFrame => ({
  captureId: `cap_${(n += 1)}`,
  persona,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/reports/9',
  pathTemplate: '/api/reports/:id',
  pathTruncated: false,
  requestHeaders: { accept: 'application/json' },
  csrfHeaderName: null,
  rawRequestBody: null,
  requestBodyTruncated: false,
  status: persona === 'admin' ? 200 : 403,
  responseHeaders: JSON_HDR,
  responseMediaType: 'application/json',
  rawResponseBody: persona === 'admin' ? '{"id":9,"title":"q3"}' : '{"error":"forbidden"}',
  responseBodyTruncated: false,
  hostExchangeId: `bx_${n}`,
  transport: 'rest',
  operationKey: 'GET /api/reports/:id',
  isMutation: false,
  entityIds: ['9'],
  capturedAtMs: n,
  ...over,
})
type Att = {
  credentialFingerprint: string | null
  authGeneration: number | null
  wireSeq: number | null
}

function runBackfill(
  frames: readonly CapturedWireFrame[],
  att: (f: CapturedWireFrame, i: number) => Att | null,
  ledger = new LiveRoleDenialLedger({ custodyOf: () => [] }),
) {
  const events: { kind: string; outcome: unknown }[] = []
  const byId = new Map(frames.map((f, i) => [f.hostExchangeId, att(f, i)]))
  const outcome = backfillRoleDenialLedgerFromPhase0({
    ledger,
    frames,
    tenantOf: k => TENANTS[k] ?? null,
    attestationOf: id => byId.get(id) ?? null,
    emit: (kind, o) => events.push({ kind, outcome: o }),
  })
  return { ledger, outcome, events }
}
const fp = (persona: string) => (persona === 'admin' ? 'a'.repeat(32) : 'b'.repeat(32))

describe('Phase-0 role-denial backfill', () => {
  test('attested same-generation owner 2xx + member 403 pair in the live ledger, bound to the fingerprint', () => {
    const frames = [frame('admin'), frame('member')]
    const { ledger, outcome, events } = runBackfill(frames, (f, i) => ({
      credentialFingerprint: fp(f.persona),
      authGeneration: 1,
      wireSeq: i + 1,
    }))
    assert.equal(outcome.kind, 'backfilled')
    assert.ok(outcome.kind === 'backfilled' && outcome.fed === 2 && outcome.pairsRecorded === 1)
    assert.deepEqual(
      events.map(e => e.kind),
      ['rbac.live_denial_ledger.phase0_backfilled'],
    )
    const [pair] = ledger.pairs()
    assert.equal(pair?.ownerCredKey, 'admin')
    assert.equal(pair?.memberCredKey, 'member')
    assert.equal(pair?.memberExchangeId, frames[1]!.hostExchangeId)
    // Phase-0 concurrency is unattested: no backfilled hop claims a dispatch-after order.
    const w = ledger.witnesses()[0]!
    assert.equal(ledger.dispatchOrderOf(w.memberExchange)?.sentAfter, 0)
  })

  test('a denial from a superseded auth generation never reaches the ledger', () => {
    const frames = [
      frame('admin'),
      frame('member'),
      frame('member', { pathAndQuery: '/api/me', status: 200 }),
    ]
    const { ledger, outcome } = runBackfill(frames, (f, i) => ({
      credentialFingerprint: fp(f.persona),
      authGeneration: f.persona === 'member' && i === 1 ? 1 : 2,
      wireSeq: i + 1,
    }))
    assert.ok(outcome.kind === 'backfilled')
    assert.equal(outcome.dropped.superseded_generation, 1)
    assert.equal(ledger.pairsRecorded, 0)
  })

  test('unattested generation / fingerprint / wire seq, anon fingerprint, truncation and no tenant drop fail-closed', () => {
    const frames = [
      frame('admin'),
      frame('member'),
      frame('member', { responseBodyTruncated: true }),
      frame('member'),
      frame('member'),
      frame('outsider'),
      frame('admin', { hostExchangeId: null }),
    ]
    const atts: (Att | null)[] = [
      { credentialFingerprint: fp('admin'), authGeneration: 1, wireSeq: 1 },
      { credentialFingerprint: fp('member'), authGeneration: null, wireSeq: 2 },
      { credentialFingerprint: fp('member'), authGeneration: 1, wireSeq: 3 },
      { credentialFingerprint: 'anon', authGeneration: 1, wireSeq: 4 },
      { credentialFingerprint: fp('member'), authGeneration: 1, wireSeq: null },
      { credentialFingerprint: 'c'.repeat(32), authGeneration: 1, wireSeq: 6 },
      null,
    ]
    const { ledger, outcome } = runBackfill(frames, (_f, i) => atts[i]!)
    assert.ok(outcome.kind === 'backfilled')
    assert.deepEqual(outcome.dropped, {
      auth_generation_unattested: 1,
      truncated: 1,
      fingerprint_unattested: 1,
      wire_seq_unattested: 1,
      no_tenant: 1,
      no_host_exchange: 1,
    })
    assert.equal(outcome.fed, 1)
    assert.equal(ledger.pairsRecorded, 0)
  })

  test('two fingerprints inside one principal generation drop that principal entirely', () => {
    const frames = [
      frame('admin'),
      frame('member'),
      frame('member', { pathAndQuery: '/api/reports/10' }),
    ]
    const { ledger, outcome } = runBackfill(frames, (f, i) => ({
      credentialFingerprint: f.persona === 'member' && i === 2 ? 'd'.repeat(32) : fp(f.persona),
      authGeneration: 1,
      wireSeq: i + 1,
    }))
    assert.ok(outcome.kind === 'backfilled')
    assert.equal(outcome.dropped.generation_fingerprint_ambiguous, 2)
    assert.equal(ledger.pairsRecorded, 0)
  })

  test('a ledger that already recorded live exchanges refuses the backfill outright', () => {
    const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
    ledger.recordExchange({
      exchangeId: 'live_1',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/me',
      status: 200,
      credKey: 'member',
      tenant: 'acme',
      dispatchedAfter: 0,
      ...custodyStamps({}),
    })
    const frames = [frame('admin'), frame('member')]
    const { outcome, events } = runBackfill(
      frames,
      (f, i) => ({ credentialFingerprint: fp(f.persona), authGeneration: 1, wireSeq: i + 1 }),
      ledger,
    )
    assert.deepEqual(outcome, { kind: 'refused', reason: 'ledger_not_fresh', frames: 2 })
    assert.equal(events.length, 1)
    assert.equal(ledger.pairsRecorded, 0)
  })
})

// ---- pre-probe witness armer over a real loopback server ----

const hits: { persona: string; path: string }[] = []
let base = ''
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  const persona = String(req.headers['x-test-persona'] ?? '')
  const path = req.url ?? '/'
  hits.push({ persona, path })
  if (path.startsWith('/api/session-end')) res.setHeader('set-cookie', 'sid=; Path=/; Max-Age=0')
  const deny = persona === 'member' || (persona === 'admin' && path.startsWith('/api/locked'))
  res.writeHead(deny ? 403 : 200, JSON_HDR)
  res.end(deny ? '{"error":"forbidden"}' : '{"id":1}')
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

let sent = 0
async function loopbackSend(
  req: AliveProbeRequest,
  signal: AbortSignal,
): Promise<RecordedRequestExchange> {
  const res = await fetch(`${base}${req.pathAndQuery}`, {
    headers: { 'x-test-persona': req.credKey },
    redirect: 'manual',
    signal,
  })
  const responseHeaders = Object.fromEntries(res.headers.entries())
  return {
    exchangeId: `armed_${(sent += 1)}`,
    origin: req.origin,
    method: 'GET',
    pathAndQuery: req.pathAndQuery,
    persona: req.credKey,
    status: res.status,
    responseHeaders,
    responseBody: await res.text(),
    timestampMs: Date.now(),
  }
}
const boundPort = (): RbacMemberAlivePort => ({
  kind: 'bound',
  send: loopbackSend,
  budgetMs: () => 2000,
})
const probe = (pathAndQuery: string, over: { method?: string; clearCookie?: boolean } = {}) => ({
  origin: ORIGIN,
  method: over.method ?? 'GET',
  pathAndQuery,
  actorPersona: 'member',
  status: 200,
  responseHeaders: over.clearCookie ? { ...JSON_HDR, 'set-cookie': 'sid=; Max-Age=0' } : JSON_HDR,
})
async function armOnce(
  p: ReturnType<typeof probe>,
  over: Partial<Parameters<typeof ensurePreProbeRoleWitness>[0]> = {},
) {
  const counters: string[] = []
  const before = hits.length
  const out = await ensurePreProbeRoleWitness({
    probe: p,
    unresolved: 'read_premise_no_same_handler_denial',
    witnesses: [],
    ownerCredKey: 'admin',
    observedIdsOf: () => new Set(),
    attempts: newRoleWitnessAttempts(),
    port: boundPort(),
    onCounter: c => counters.push(c),
    ...over,
  })
  return { out, counters, sent: hits.slice(before) }
}

describe('RBAC pre-probe witness armer', () => {
  test('a GET read-framing gap brokers owner then member reads of the query-stripped probe path, once', async () => {
    const attempts = newRoleWitnessAttempts()
    const first = await armOnce(probe('/api/reports/7?view=full'), { attempts })
    assert.equal(first.out.kind, 'brokered')
    assert.ok(first.out.kind === 'brokered' && first.out.memberStatus === 403)
    assert.deepEqual(first.sent, [
      { persona: 'admin', path: '/api/reports/7' },
      { persona: 'member', path: '/api/reports/7' },
    ])
    assert.deepEqual(first.counters, ['coding_prove.auto_armer.rbac_witness_brokered'])
    // Zero automatic re-proof loops: the same target in the same run never re-brokers.
    const again = await armOnce(probe('/api/reports/7?view=full'), { attempts })
    assert.deepEqual(again.out, { kind: 'not_armed', reason: 'already_attempted' })
    assert.equal(again.sent.length, 0)
  })

  test('session-ending GETs are never armed past the first cleared cookie', async () => {
    const probeCookie = await armOnce(probe('/api/reports/8?view=full', { clearCookie: true }))
    assert.deepEqual(probeCookie.out, { kind: 'not_armed', reason: 'cookie_mutating_read' })
    assert.equal(probeCookie.sent.length, 0)
    const ownerCookie = await armOnce(probe('/api/session-end?view=full'))
    assert.equal(ownerCookie.out.kind, 'owner_cookie_mutating')
    assert.deepEqual(
      ownerCookie.sent.map(h => h.persona),
      ['admin'],
    )
  })

  test('an owner that is not served stops before any member read (no 403 fishing)', async () => {
    const r = await armOnce(probe('/api/locked/1?view=full'))
    assert.deepEqual(r.out, { kind: 'owner_not_served', status: 403 })
    assert.deepEqual(
      r.sent.map(h => h.persona),
      ['admin'],
    )
  })

  test('the retired parent-entity child route, non-GET, resolved and non-read gaps send nothing', async () => {
    const cases: [
      ReturnType<typeof probe>,
      Partial<Parameters<typeof ensurePreProbeRoleWitness>[0]>,
      string,
    ][] = [
      [probe('/api/projects/7/docs/1'), {}, 'no_framing_extension'],
      [probe('/api/reports/7?view=full', { method: 'POST' }), {}, 'probe_not_get'],
      [probe('/api/reports/7?view=full'), { unresolved: null }, 'premise_resolved'],
      [
        probe('/api/reports/7?view=full'),
        { unresolved: 'missing_member_active_exchange' },
        'not_read_framing_gap',
      ],
      [probe('/api/reports/7?view=full'), { ownerCredKey: null }, 'no_outranking_owner'],
      [
        probe('/api/reports/7?view=full'),
        { port: { kind: 'unavailable', reason: 'x' } },
        'seam_unavailable',
      ],
    ]
    for (const [p, over, reason] of cases) {
      const r = await armOnce(p, over)
      assert.deepEqual(r.out, { kind: 'not_armed', reason })
      assert.equal(r.sent.length, 0, reason)
      assert.deepEqual(r.counters, [`coding_prove.auto_armer.rbac_witness.${reason}`])
    }
  })

  test('a target the live ledger already witnessed is not re-brokered', async () => {
    const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
    for (const [i, credKey] of ['admin', 'member'].entries())
      ledger.recordExchange({
        exchangeId: `w_${i}`,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/reports/5',
        status: credKey === 'admin' ? 200 : 403,
        credKey,
        tenant: 'acme',
        dispatchedAfter: 0,
        ...custodyStamps({}),
        requestHeaders: { accept: 'application/json' },
        responseHeaders: JSON_HDR,
        responseBody: credKey === 'admin' ? '{"id":5}' : '{"error":"forbidden"}',
      })
    const witnesses = ledger.witnesses({ origin: ORIGIN, tenant: 'acme' })
    assert.equal(witnesses.length, 1)
    const r = await armOnce(probe('/api/reports/5?view=full'), { witnesses })
    assert.deepEqual(r.out, { kind: 'not_armed', reason: 'already_witnessed' })
    assert.equal(r.sent.length, 0)
  })
})
