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

import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { backfillRoleDenialLedgerFromPhase0 } from '../src/server/verify/coding-prove/live-role-denial-backfill.ts'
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
  ledger = new LiveRoleDenialLedger({}),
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
    const ledger = new LiveRoleDenialLedger({})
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
