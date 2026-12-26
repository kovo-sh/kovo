/**
 * Live dynamic RBAC premise resolver + host witness plumbing (C62-W2-H3): `{ body, json }` self-identity (JSON body
 * text anchors, id-free markup fails closed like the kernel), OAuth client / service persona subject anchors, id-free
 * `memberAlive` preference, typed read-framing delegation (no opaque read catch-all), the write-ancestor DELETE tier,
 * `ensureMemberAlive` budget + request shape, and `mergeTranscriptByFactLogSeq` host order.
 */
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { describe, it } from 'node:test'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  ensureMemberAlive,
  mergeTranscriptByFactLogSeq,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import { type AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const ENTITY = '/api/projects/prj_8f3a2c91'

const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange>,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/',
  persona,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseJson: { ok: true },
  timestampMs: 1,
  ...over,
})

const probeOf = (method: string, path: string): IntraTenantRbacExchange => ({
  exchangeId: 'probe',
  origin: ORIGIN,
  method,
  path,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: '{}',
  status: 200,
  responseJson: { ok: true },
  actorPersona: 'member',
  actorTenant: 'tenant-a',
  actorRole: 'member',
  seq: 10,
})

const witness = (over: Partial<LiveDynamicDenialWitness> = {}): LiveDynamicDenialWitness => {
  const method = over.method ?? 'GET'
  return {
    kind: 'operation_denial',
    origin: ORIGIN,
    method,
    pathAndQuery: ENTITY,
    tenant: 'tenant-a',
    ownerExchange: rec('w-owner', 'owner', {
      method,
      pathAndQuery: ENTITY,
      responseJson: { name: 'settings' },
    }),
    memberExchange: rec('w-member', 'member', {
      method,
      pathAndQuery: ENTITY,
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    memberAliveExchange: rec('w-alive', 'member', {
      pathAndQuery: '/api/me',
      responseJson: { id: 'u_member_7', email: 'member@tenant-a.test' },
    }),
    memberCustody: ['member@tenant-a.test'],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
    ...over,
  }
}

const resolve = (
  probe: IntraTenantRbacExchange,
  witnesses: readonly LiveDynamicDenialWitness[],
  round: readonly IntraTenantRbacExchange[] = [],
) =>
  resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: probe.method,
      path: probe.path,
      headers: { 'content-type': 'application/json' },
      body: probe.method === 'GET' ? undefined : probe.requestBody,
    }),
    allExchanges: [...round, probe],
    witnesses,
    roleOf: p =>
      p === 'owner'
        ? { role: 'owner', roleRank: 1, tenant: 'tenant-a' }
        : p === 'member'
          ? { role: 'member', roleRank: 0, tenant: 'tenant-a' }
          : undefined,
    probeRank: 0,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'tenant-a',
  })

const archive = probeOf('POST', `${ENTITY}/archive`)

describe('self-identity over { body, json } and OAuth client subjects', () => {
  it('a JSON-bodied text self read (no decoded responseJson) anchors the actor subject', () => {
    const alive = rec('w-alive', 'member', {
      pathAndQuery: '/api/me',
      responseJson: undefined,
      responseBody: JSON.stringify({ id: 'u_member_7', email: 'member@tenant-a.test' }),
    })
    const out = resolve(archive, [witness({ memberAliveExchange: alive })])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.equal(out.premise?.kind, 'dynamic_sibling_denial')
    assert.equal(
      out.premise && 'actorSubject' in out.premise ? out.premise.actorSubject : null,
      'member@tenant-a.test',
    )
  })

  it('an id-free markup self read stays unanchored (kernel parity: markup needs an addressed record)', () => {
    const alive = rec('w-alive', 'member', {
      pathAndQuery: '/account',
      responseHeaders: { 'content-type': 'text/html' },
      responseJson: undefined,
      responseBody: '<html><body><span>member@tenant-a.test</span></body></html>',
    })
    assert.equal(
      resolve(archive, [witness({ memberAliveExchange: alive })]).unresolved,
      'missing_actor_subject',
    )
  })

  it('an OAuth client persona anchors on its client id custody (no email / user anchor)', () => {
    const alive = rec('w-alive', 'member', {
      pathAndQuery: '/api/oauth/introspect/self',
      responseJson: { id: 'cl_4471', client_id: 'svc-client-9f2e', scope: 'projects:write' },
    })
    const out = resolve(archive, [
      witness({ memberAliveExchange: alive, memberCustody: ['svc-client-9f2e'] }),
    ])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.equal(
      out.premise && 'actorSubject' in out.premise ? out.premise.actorSubject : null,
      'svc-client-9f2e',
    )
  })

  it('an id-bearing ledger alive read yields to the round id-free self read', () => {
    const idBearing = rec('w-alive', 'member', {
      pathAndQuery: '/api/users/usr_33ab91c7/profile',
      responseJson: { id: 'usr_33ab91c7', email: 'member@tenant-a.test' },
    })
    const w = witness({ memberAliveExchange: idBearing })
    assert.equal(resolve(archive, [w]).unresolved, 'missing_member_active_exchange')
    const me: IntraTenantRbacExchange = {
      ...probeOf('GET', '/api/me'),
      exchangeId: 'round-me',
      requestBody: undefined,
      responseJson: { id: 'u_member_7', email: 'member@tenant-a.test' },
      seq: 4,
    }
    const out = resolve(archive, [w], [me])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.equal(out.aliveSource, 'round')
  })
})

describe('read probes and the write-ancestor tier', () => {
  it('a read probe routes to the typed read-framing resolver (never an opaque read catch-all)', () => {
    const out = resolve(probeOf('GET', `${ENTITY}/members`), [witness()])
    assert.equal(out.premise, null)
    assert.match(String(out.unresolved), /^read_premise_/)
    assert.notEqual(String(out.unresolved), 'probe_is_read_operation')
  })

  it('a denied write on E licenses a rank-2 DELETE of one literal facet below E', () => {
    const out = resolve(probeOf('DELETE', `${ENTITY}/archive`), [witness({ method: 'PUT' })])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.ok(out.premise?.kind === 'dynamic_sibling_denial')
    assert.equal(out.premise.scope, 'same_owner_entity')
    assert.equal(out.premise.sibEffectRank, 1)
    assert.equal(out.premise.probeEffectRank, 2)
  })

  it('Cycle2-L3 PR-2: a one-digit REST serial item listed by a gated collection resolves its entity id', () => {
    const LIST = '/api/tickets'
    const listing = {
      items: [
        { id: 3, title: 'seed' },
        { id: 4, title: 'peer' },
      ],
    }
    const w = witness({
      pathAndQuery: LIST,
      ownerExchange: rec('w-owner', 'owner', { pathAndQuery: LIST, responseJson: listing }),
      memberExchange: rec('w-member', 'member', {
        pathAndQuery: LIST,
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
    })
    const out = resolve(probeOf('DELETE', `${LIST}/3`), [w])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.ok(out.premise?.kind === 'dynamic_sibling_denial')
    assert.equal(out.premise.scope, 'collection_read_gate')
    assert.equal(out.premise.probeEffectRank, 2)
    assert.equal(out.premise.entityId, '3')
  })

  it('a denied write never licenses a rank-1 write or an id facet below E', () => {
    assert.equal(resolve(archive, [witness({ method: 'PUT' })]).premise, null)
    const idFacet = probeOf('DELETE', `${ENTITY}/itm_77c1e0aa`)
    assert.equal(resolve(idFacet, [witness({ method: 'PUT' })]).premise, null)
  })
})

describe('ensureMemberAlive', () => {
  const port = (target: string | null): ProveRoleWitnessPort => ({
    kind: 'bound',
    witnesses: () => [],
    aliveProbeTarget: () => target,
    dispatchOrderOf: () => null,
    attempts: newRoleWitnessAttempts(),
    sameOriginExchanges: () => ({ kind: 'truncated' }),
  })

  it('sends one id-free GET with no re-auth / redirects inside the exclusive hold', async () => {
    const seen: AliveProbeRequest[] = []
    const out = await ensureMemberAlive({
      roleWitnessPort: port('/api/me'),
      credKey: 'cred-member',
      origin: ORIGIN,
      budget: { timeoutMs: 1_000 },
      send: async req => {
        seen.push(req)
        return rec('alive-1', 'member', { pathAndQuery: req.pathAndQuery })
      },
    })
    assert.equal(out.kind, 'alive')
    assert.equal(seen.length, 1)
    assert.deepEqual(
      [seen[0]!.method, seen[0]!.disableAutoReauth, seen[0]!.followRedirects, seen[0]!.quiesceMode],
      ['GET', true, false, 'EXCLUSIVE_PROVE'],
    )
  })

  it('respects the registered budget: a hung send aborts as budget_exhausted', async () => {
    let aborted = false
    const started = Date.now()
    const out = await ensureMemberAlive({
      roleWitnessPort: port('/api/me'),
      credKey: 'cred-member',
      origin: ORIGIN,
      budget: { timeoutMs: 30 },
      send: (_req, signal) =>
        new Promise(() => {
          signal.addEventListener('abort', () => (aborted = true))
        }),
    })
    assert.deepEqual(out, { kind: 'budget_exhausted', timeoutMs: 30 })
    assert.equal(aborted, true)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'lapsed-budget-aborts-resolver',
      ms: Date.now() - started,
      budgetMs: 2_000,
    })
  })

  it('fails closed without a target or ledger, reports non-2xx, and surfaces transport errors', async () => {
    const send = async () => rec('x', 'member', { status: 302 })
    const base = { credKey: 'c', origin: ORIGIN, budget: { timeoutMs: 100 }, send }
    assert.deepEqual(await ensureMemberAlive({ ...base, roleWitnessPort: port(null) }), {
      kind: 'unavailable',
      // The port's same-origin transcript is cut, so the principal's own self read is unknown, not absent.
      reason: 'alive_transcript_truncated',
    })
    assert.equal(
      (
        await ensureMemberAlive({
          ...base,
          roleWitnessPort: { kind: 'unavailable', reason: 'no_live_role_denial_ledger' },
        })
      ).kind,
      'unavailable',
    )
    assert.deepEqual(await ensureMemberAlive({ ...base, roleWitnessPort: port('/api/me') }), {
      kind: 'not_alive',
      status: 302,
      exchangeId: 'x',
    })
    await assert.rejects(
      ensureMemberAlive({
        ...base,
        roleWitnessPort: port('/api/me'),
        send: async () => {
          throw new Error('econnreset')
        },
      }),
      /econnreset/,
    )
  })
})

describe('mergeTranscriptByFactLogSeq', () => {
  const seqs = new Map([
    ['w-owner', 3],
    ['w-member', 5],
    ['r-1', 4],
    ['r-2', 9],
  ])
  const of = (id: string) => seqs.get(id) ?? null

  it('orders injected witnesses and round hops strictly by host fact-log seq (round copy wins)', () => {
    const out = mergeTranscriptByFactLogSeq(
      [
        { exchangeId: 'w-member', from: 'ledger' },
        { exchangeId: 'w-owner', from: 'ledger' },
      ],
      [
        { exchangeId: 'r-2', from: 'round' },
        { exchangeId: 'w-member', from: 'round' },
        { exchangeId: 'r-1', from: 'round' },
      ],
      of,
    )
    assert.ok(out.kind === 'merged')
    assert.deepEqual(
      out.transcript.map(e => `${e.exchangeId}:${e.from}`),
      ['w-owner:ledger', 'r-1:round', 'w-member:round', 'r-2:round'],
    )
  })

  it('fails closed on an unsequenced hop or a seq collision', () => {
    assert.deepEqual(mergeTranscriptByFactLogSeq([{ exchangeId: 'ghost' }], [], of), {
      kind: 'unsequenced',
      exchangeId: 'ghost',
    })
    const out = mergeTranscriptByFactLogSeq([{ exchangeId: 'a' }], [{ exchangeId: 'b' }], () => 7)
    assert.equal(out.kind, 'seq_collision')
  })
})
