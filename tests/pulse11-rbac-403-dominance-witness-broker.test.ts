/**
 * PULSE11 Rung-1 (<5s, $0, no network) pins for the host-brokered `403 -> privControl` read-only dominance pairing:
 *   (a) the probe persona's recorded read `403` replayed as the outranking peer (`2xx`) pairs in the live ledger and the
 *       resolver binds the `dynamic_sibling_denial` premise;
 *   (b) clean twin: the peer is refused too -> no pair, the premise stays unresolved (fail closed);
 *   (c) mutating-method `403`s are never replayed;
 *   (d) the probe's own target path is never replayed.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { completeRbacCausalArms } from '../src/server/verify/coding-prove/prove-rbac-arm-broker.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const TENANT = 'tenant-a'
const ENTITY = '/api/projects/prj-owner-77'
const SETTINGS = `${ENTITY}/settings`
const ME = { id: 'usr-member-7', email: 'member@example.test' }
const RECORD = { id: 'prj-owner-77', name: 'roadmap' }
const personas = [
  { id: 'owner', tenant: TENANT, role: 'admin' },
  { id: 'member', tenant: TENANT, role: 'member' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }
const outranks = (p: string, than: string): boolean => p === 'owner' && than === 'member'

function roundEx(
  exchangeId: string,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  body: unknown,
  roleTag?: string,
): RecordedProveExchange {
  return {
    exchangeId,
    seq: 1,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestBody: undefined,
    requestJson: undefined,
    requestHeaders: { accept: 'application/json' },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona,
    actorTenant: TENANT,
    actorRole: infoOf(actorPersona).role,
    credentialFingerprint: `fp-${actorPersona}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

/** The member's pre-probe read `403`s (one mutating) sit in the ledger unpaired: no elevated persona explored. */
async function scenario(
  peerStatus: number,
  extraDenials: readonly [string, string][] = [],
  order: (p: string, than: string) => boolean = outranks,
) {
  const custody: Readonly<Record<string, readonly string[]>> = {
    owner: ['owner@example.test'],
    member: ['member@example.test'],
  }
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => custody[k] ?? [] })
  const seqs = new Map<string, number>()
  let n = 0
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>): void => {
    seqs.set(id, (n += 1))
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: TENANT,
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(RECORD),
      attestedAuthHeaders: ['cookie'],
      sessionGeneration: `gen-${who}`,
      factLogSeq: n,
      ...o,
    })
  }
  const denied = JSON.stringify({ error: 'forbidden' })
  live('m-settings', 'member', { pathAndQuery: SETTINGS, status: 403, responseBody: denied })
  live('m-archive', 'member', {
    method: 'POST',
    pathAndQuery: `${ENTITY}/archive`,
    status: 403,
    requestBody: '{}',
    responseBody: denied,
  })
  for (const [method, path] of extraDenials)
    live(`m-${method}-${path}`, 'member', {
      method,
      pathAndQuery: path,
      status: 403,
      requestBody: '{}',
      responseBody: denied,
    })
  live('m-entity', 'member', { status: 403, responseBody: denied })
  live('m-me', 'member', { pathAndQuery: '/api/me', responseBody: JSON.stringify(ME) })
  const probe = roundEx('r-probe', 'member', 'PUT', SETTINGS, 200, { ok: true }, 'probe')
  const exchanges = [roundEx('r-me', 'member', 'GET', '/api/me', 200, ME), probe]
  const sent: AliveProbeRequest[] = []
  const bound = createRoleWitnessPort(ledger)
  if (bound.kind !== 'bound') throw new Error('unbound ledger port')
  const counters = new Map<string, number>()
  const out = await completeRbacCausalArms(
    {
      personas,
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { ...bound, aliveProbeTarget: () => null },
      memberAlive: {
        kind: 'bound',
        budgetMs: () => 5_000,
        send: async req => {
          sent.push(req)
          const id = `peer-${sent.length}`
          const responseBody = peerStatus === 200 ? JSON.stringify(RECORD) : denied
          live(id, req.credKey, {
            pathAndQuery: req.pathAndQuery,
            status: peerStatus,
            responseBody,
          })
          return {
            exchangeId: id,
            origin: ORIGIN,
            method: 'GET',
            pathAndQuery: req.pathAndQuery,
            persona: req.credKey,
            status: peerStatus,
            responseHeaders: { 'content-type': 'application/json' },
            responseBody,
            timestampMs: n,
          } satisfies RecordedRequestExchange
        },
      },
      // The round is judged as the re-prove round: sequenced after every ledger hop.
      factLogSeqOf: id => ({ 'r-me': 1_000_000, 'r-probe': 1_000_001 })[id] ?? seqs.get(id) ?? null,
      onCounter: (k, d = 1) => void counters.set(k, (counters.get(k) ?? 0) + d),
    },
    probe,
    exchanges,
    TENANT,
    order,
  )
  return { out, sent, counters }
}

const pathsOf = (sent: readonly AliveProbeRequest[]) =>
  sent.map(r => [r.method, r.credKey, r.pathAndQuery])

test('(a) a recorded read 403 replayed as the outranking peer pairs and resolves the live premise', async () => {
  const { out, sent, counters } = await scenario(200)
  assert.deepEqual(pathsOf(sent), [['GET', 'owner', ENTITY]])
  assert.ok(sent.every(r => r.quiesceMode === 'EXCLUSIVE_PROVE' && !r.followRedirects))
  assert.equal(counters.get('coding_prove.rbac.dominance_pair.paired'), 1)
  assert.ok(out)
  assert.equal(out.unresolved, null)
  assert.equal(out.live.kind, 'bound', JSON.stringify(out.live))
  if (out.live.kind === 'bound') assert.equal(out.live.premise.kind, 'dynamic_sibling_denial')
})

test('(b) clean twin: the peer is refused too -> no pair, the premise stays unresolved', async () => {
  const { out, sent, counters } = await scenario(403)
  assert.deepEqual(pathsOf(sent), [['GET', 'owner', ENTITY]])
  assert.equal(counters.get('coding_prove.rbac.dominance_pair.denied'), 1)
  assert.ok(out)
  assert.notEqual(out.unresolved, null)
  assert.equal(out.live.kind, 'unbound')
})

test('(c) mutating-method 403s are never replayed', async () => {
  const writes: [string, string][] = ['PUT', 'PATCH', 'DELETE'].map(m => [
    m,
    `/api/teams/${m.toLowerCase()}`,
  ])
  const { sent } = await scenario(403, writes)
  assert.ok(sent.every(r => r.method === 'GET'))
  const replayed = new Set(sent.map(r => r.pathAndQuery))
  for (const path of [`${ENTITY}/archive`, ...writes.map(([, p]) => p)])
    assert.ok(!replayed.has(path), path)
})

test("(d) the probe's own target path is never replayed", async () => {
  const { sent } = await scenario(403)
  assert.ok(!sent.some(r => r.pathAndQuery === SETTINGS))
})

test('no persona outranks the probe -> nothing is replayed, the premise stays unresolved', async () => {
  const { out, sent, counters } = await scenario(200, [], () => false)
  assert.equal(sent.length, 0)
  assert.equal(counters.get('coding_prove.rbac.dominance_pair.skipped.no_outranking_peer'), 1)
  assert.ok(out)
  assert.notEqual(out.unresolved, null)
})
