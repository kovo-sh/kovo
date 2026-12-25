/**
 * C88 W0-B read-only RBAC witness completion over the existing `AliveProbeSend` seam (hermetic, <5s):
 *   - planning: `ensureMemberAlive` plans replays of ONLY the probe principal's prior ledger 403 denials to a GET / HEAD
 *     (never a 2xx exchange, a 401, a write, a page denial or another principal's denial), carrying the denial's
 *     non-credential request framing, deduplicated, from the ledger (custody-driven, no hardcoded self path);
 *   - budget: the whole completion rides one send under the registered drain budget and aborts `budget_exhausted`;
 *   - parent-entity read gate (RETIRED, R3-05 live clean-twin FP_P0): a ledger 403 on a parent route never binds a child
 *     read, so no leg (liveness, re-denial, owner read) is ever requested and the full sandwich still resolves nothing.
 */
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { describe, it } from 'node:test'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { ensureMemberAlive } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import {
  type AliveProbeRequest,
  type AliveProbeSend,
} from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4188'
const PARENT = '/api/projects/prj_4c1e9a'
const CHILD = `${PARENT}/secrets`
const SELF = '/api/account/self'
const FRAMING = { accept: 'application/json' }

const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange> = {},
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: PARENT,
  persona,
  requestHeaders: { ...FRAMING, cookie: `sid=${persona}` },
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 'prj_4c1e9a', name: 'roadmap' }),
  timestampMs: 1,
  ...over,
})

const DENIED = JSON.stringify({ error: 'forbidden' })
const witness = (
  id: string,
  over: Partial<LiveDynamicDenialWitness> = {},
  member: Partial<RecordedRequestExchange> = {},
): LiveDynamicDenialWitness => ({
  kind: 'operation_denial',
  origin: ORIGIN,
  method: member.method ?? 'GET',
  pathAndQuery: member.pathAndQuery ?? PARENT,
  tenant: 'tenant-a',
  ownerExchange: rec(`${id}-own`, 'owner', { method: member.method ?? 'GET' }),
  memberExchange: rec(`${id}-mem`, 'member', { status: 403, responseBody: DENIED, ...member }),
  memberAliveExchange: null,
  memberCustody: ['member@tenant-a.test'],
  attestedAuthHeaders: ['cookie'],
  aliveSameGeneration: false,
  ...over,
})

/** A bound ledger port that filters like the live ledger (`origin` + case-folded `memberCredKey`). */
function ledgerPort(
  all: readonly LiveDynamicDenialWitness[],
  seen: unknown[] = [],
): ProveRoleWitnessPort {
  return {
    kind: 'bound',
    witnesses: filter => {
      seen.push(filter)
      return all.filter(
        w =>
          (!filter?.origin || w.origin === filter.origin) &&
          (!filter?.memberCredKey ||
            w.memberExchange.persona?.toLowerCase() === filter.memberCredKey.toLowerCase()),
      )
    },
    aliveProbeTarget: (credKey, origin) =>
      credKey === 'member' && origin === ORIGIN ? SELF : null,
    dispatchOrderOf: () => null,
    attempts: newRoleWitnessAttempts(),
    sameOriginExchanges: () => ({ kind: 'truncated' }),
  }
}

const aliveOk = (req: AliveProbeRequest) =>
  rec('alive-1', 'member', {
    pathAndQuery: req.pathAndQuery,
    responseBody: '{"email":"member@tenant-a.test"}',
  })

describe('read-only witness completion planning', () => {
  it("plans ONLY the principal's prior GET / HEAD 403 denials, with the denial framing minus credentials", async () => {
    const filters: unknown[] = []
    const port = ledgerPort(
      [
        witness(
          'get403',
          {},
          { requestHeaders: { ...FRAMING, cookie: 'sid=m', 'user-agent': 'kovo' } },
        ),
        witness('get403-dup'),
        witness('head403', {}, { method: 'HEAD', pathAndQuery: `${PARENT}/meta` }),
        witness('get401', {}, { status: 401, pathAndQuery: '/api/a' }),
        witness('post403', {}, { method: 'POST', pathAndQuery: '/api/b', requestBody: '{}' }),
        witness('soft200', {}, { status: 200, pathAndQuery: '/api/c' }),
        witness('page403', { kind: 'page_denial' }, { pathAndQuery: '/settings' }),
        witness('peer403', {}, { persona: 'peer', pathAndQuery: '/api/d' }),
      ],
      filters,
    )
    const seen: AliveProbeRequest[] = []
    const out = await ensureMemberAlive({
      roleWitnessPort: port,
      credKey: 'member',
      origin: ORIGIN,
      budget: { timeoutMs: 1_000 },
      send: async req => {
        seen.push(req)
        return aliveOk(req)
      },
    })
    assert.equal(out.kind, 'alive')
    assert.equal(seen.length, 1, 'the completion rides the ONE alive send')
    const req = seen[0]!
    assert.deepEqual(
      [req.method, req.pathAndQuery, req.disableAutoReauth, req.followRedirects, req.quiesceMode],
      ['GET', SELF, true, false, 'EXCLUSIVE_PROVE'],
      'the self read is the ledger-observed custody target, never a hardcoded path',
    )
    assert.deepEqual(filters, [{ origin: ORIGIN, memberCredKey: 'member' }])
    assert.deepEqual(
      req.completion.map(r => [r.deniedExchangeId, r.method, r.pathAndQuery]),
      [
        ['get403-mem', 'GET', PARENT],
        ['head403-mem', 'HEAD', `${PARENT}/meta`],
      ],
    )
    assert.deepEqual(req.completion[0]!.framingHeaders, [['accept', 'application/json']])
  })

  it('no ledger 403 plans no replay; an unbound ledger sends nothing', async () => {
    const seen: AliveProbeRequest[] = []
    const send: AliveProbeSend = async req => {
      seen.push(req)
      return aliveOk(req)
    }
    const base = { credKey: 'member', origin: ORIGIN, budget: { timeoutMs: 1_000 }, send }
    await ensureMemberAlive({
      ...base,
      roleWitnessPort: ledgerPort([witness('w', {}, { status: 200 })]),
    })
    assert.deepEqual(seen[0]!.completion, [])
    const out = await ensureMemberAlive({
      ...base,
      roleWitnessPort: { kind: 'unavailable', reason: 'no_live_role_denial_ledger' },
    })
    assert.deepEqual(out, { kind: 'unavailable', reason: 'no_live_role_denial_ledger' })
    assert.equal(seen.length, 1)
  })

  it('the whole completion is bounded by the drain budget: a hung replay settles budget_exhausted', async () => {
    const started = Date.now()
    const sent: string[] = []
    let aborted = false
    const out = await ensureMemberAlive({
      roleWitnessPort: ledgerPort([
        witness('a'),
        witness('b', {}, { pathAndQuery: `${PARENT}/x` }),
      ]),
      credKey: 'member',
      origin: ORIGIN,
      budget: { timeoutMs: 40 },
      // Seam-shaped executor: alive read, then each planned replay under the shared signal.
      send: async (req, signal) => {
        sent.push(req.pathAndQuery)
        for (const r of req.completion) {
          signal.throwIfAborted()
          sent.push(r.pathAndQuery)
          await new Promise<void>(resolve =>
            signal.addEventListener('abort', () => ((aborted = true), resolve()), { once: true }),
          )
        }
        return aliveOk(req)
      },
    })
    assert.deepEqual(out, { kind: 'budget_exhausted', timeoutMs: 40 })
    assert.equal(aborted, true)
    assert.deepEqual(sent, [SELF, PARENT], 'a lapsed budget stops the completion mid-plan')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'lapsed-budget-stops-completion',
      ms: Date.now() - started,
      budgetMs: 2_000,
    })
  })
})

// ---- parent-entity read gate: the completion's resolver side ----
const kx = (
  id: string,
  seq: number,
  persona: string,
  path: string,
  status: number,
  body: unknown,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  path,
  requestHeaders: { ...FRAMING },
  status,
  responseBody: JSON.stringify(body),
  actorPersona: persona,
  actorTenant: 'tenant-a',
  actorRole: persona,
  seq,
})
const PROBE = kx('probe', 10, 'member', CHILD, 200, { items: [{ id: 'sec_77ab', value: 'x' }] })

function resolveGate(round: readonly IntraTenantRbacExchange[]) {
  return resolveLiveDynamicRolePremise({
    probe: PROBE,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: 'GET',
      path: CHILD,
      headers: FRAMING,
    }),
    allExchanges: [...round, PROBE],
    witnesses: [witness('gate')],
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
}

describe('retired parent-entity read gate: no live premise, no brokered legs', () => {
  const ownerRead = kx('own-child', 9, 'owner', CHILD, 200, { items: [] })
  const NONE = 'read_premise_no_same_handler_denial'

  it('a parent-route ledger 403 without liveness requests no alive read (no missing_member_active_exchange)', () => {
    const out = resolveGate([ownerRead])
    assert.equal(out.premise, null)
    assert.equal(out.unresolved, NONE)
  })

  it('liveness alone names no re-denial leg either (the host never brokers a parent read sandwich)', () => {
    const alive = kx('alive', 11, 'member', SELF, 200, { email: 'member@tenant-a.test' })
    assert.equal(resolveGate([ownerRead, alive]).unresolved, NONE)
  })

  it('the full former sandwich (alive + replayed parent denial) still resolves no premise', () => {
    const early = kx('re-early', 11, 'member', PARENT, 403, { error: 'forbidden' })
    const alive = kx('alive', 12, 'member', SELF, 200, { email: 'member@tenant-a.test' })
    const replay = kx('re-replay', 13, 'member', PARENT, 403, { error: 'forbidden' })
    const out = resolveGate([ownerRead, early, alive, replay])
    assert.equal(out.premise, null)
    assert.equal(out.unresolved, NONE)
  })
})
