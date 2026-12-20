/**
 * RSR-W0 (`DECISION: RSR-EXEC: a + b`, Rung-1, < 5s, loopback only): custody bugs + the auto-settle guard.
 *
 *   1. Session shield: an `authMutation` probe is never a shield opt-in. A mutated credential the target accepts still
 *      ends / rotates / tears down the shared persona, so logout, session deletion and account teardown stay denied on
 *      the shared persona (it is where `resolveIsolatedSessionKey` routes every `authMutation`), and even a minted
 *      isolated session cannot exempt a mutated credential. Clean twins: a non-destructive `authMutation` read and an
 *      explicit `allowSessionDestructive` opt-in stay admitted; an unmutated isolated self-logout stays admitted.
 *   2. Restore ordering: the restore re-probe runs after every script `afterEach` restore and BEFORE the host teardown
 *      the sandbox registered at round open (the revocation jar release). An unpinned round never verifies (fail
 *      closed: the epoch stays open).
 *   3. Auto-settle guard: a lone registry fit whose explore round wrote state no `victimSetup` created, or whose
 *      `afterEach` restore failed, reads `held_destructive` (explore + 2 proof rounds would run the write 3x) and the
 *      worker never proves it. Real-wire twin (loopback HTTP store, real kernel): a setup-created object still reads
 *      `promote` and its replay confirms with the outer `kernel_confirmed` reasonCode; an owner-scoped store bails and a
 *      forced replay never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { AuthMutation } from '../src/replay-spec.ts'
import { SHARED_IMMUTABLE_ACCOUNT } from '../src/server/boundary/transport/broker-session-generations.ts'
import {
  sessionDestructiveLogoutDenial,
  sessionGuardDecision,
  sessionGuardOutcome,
} from '../src/server/boundary/transport/session-destructive-path.ts'
import {
  mintedSessionEndCustody,
  NO_SESSION_END_BODY,
  SHARED_SESSION_END_CUSTODY,
  type SessionEndCustody,
  UNHELD_ISOLATED_REVOCATION,
} from '../src/server/boundary/transport/session-end-carriers.ts'
import { resolveIsolatedSessionKey } from '../src/server/broker-session-isolation.ts'
import type { ExploreAutoSettle } from '../src/server/core/ports/explore-auto-settle.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  AutoSettlePromotions,
  unpromotedMatchesOf,
} from '../src/server/engine/coding-swarm/kovo-run-auto-settle.ts'
import { renderAutoSettlePlan } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  type GrantRestoreProbe,
  OriginStateEpochLedger,
  pinRestoreVerificationSlot,
} from '../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { autoSettleOfExploreRound } from '../src/server/verify/coding-prove/prove-auto-settle.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

// ---- 1. session shield ----

const ALG_NONE: AuthMutation = { kind: 'alg_none' }
const OWN_SID = 'iso_sid_7d1e5b3f2a9c'
const ISOLATED: SessionEndCustody = mintedSessionEndCustody({
  personaHandle: 'member_a',
  sessionHeaders: { Cookie: `sid=${OWN_SID}` },
  hostCustody: [{ placeholder: '[redacted:own]', value: OWN_SID }],
})

const outcome = (
  method: string,
  pathAndQuery: string,
  o: { authMutation: boolean; optIn?: boolean; session?: SessionEndCustody },
) =>
  sessionGuardOutcome({
    account: SHARED_IMMUTABLE_ACCOUNT,
    request: { pathAndQuery, body: NO_SESSION_END_BODY, callerHeaders: {} },
    method,
    allowSessionDestructive: o.optIn === true,
    hasAuthMutation: o.authMutation,
    session: o.session ?? SHARED_SESSION_END_CUSTODY,
    revocation: UNHELD_ISOLATED_REVOCATION,
  }).kind

describe('session shield: authMutation is never a session-destructive opt-in', () => {
  it('an authMutation probe rides the shared persona session (never an isolated login)', () => {
    const req = { session: 'probe-1', authMutation: ALG_NONE }
    assert.equal(resolveIsolatedSessionKey(req, { personaHandle: 'member_a' }), null)
  })

  it('blocks a mutated-credential logout, session deletion and account teardown on the shared persona', () => {
    for (const [method, path] of [
      ['POST', '/logout'],
      ['DELETE', '/sessions/current'],
      ['POST', '/auth/reset-password'],
    ] as const) {
      assert.equal(outcome(method, path, { authMutation: true }), 'blocked', `${method} ${path}`)
    }
  })

  it('admission denies the authMutation logout with the structured session-guard rule', () => {
    const denial = sessionDestructiveLogoutDenial(
      { kind: 'http', method: 'POST', personaHandle: 'member_a', authMutation: ALG_NONE },
      '/logout',
      SHARED_SESSION_END_CUSTODY,
    )
    assert.equal(denial?.matchedRule, 'session_guard:authenticated_logout')
  })

  it('a minted isolated session cannot exempt a mutated credential self-logout (judged as shared)', () => {
    assert.equal(outcome('POST', '/logout', { authMutation: true, session: ISOLATED }), 'blocked')
    const exchange = sessionGuardDecision(
      { kind: 'http', method: 'POST', personaHandle: 'member_a', authMutation: ALG_NONE },
      '/logout',
      ISOLATED,
      SHARED_IMMUTABLE_ACCOUNT,
      UNHELD_ISOLATED_REVOCATION,
    )
    assert.equal(exchange.kind, 'denied')
  })

  it('clean twins: a non-destructive authMutation read, an explicit opt-in, an unmutated isolated self-logout', () => {
    assert.equal(outcome('GET', '/api/me', { authMutation: true }), 'admitted')
    assert.equal(outcome('POST', '/logout', { authMutation: true, optIn: true }), 'admitted')
    assert.equal(outcome('POST', '/logout', { authMutation: false, session: ISOLATED }), 'admitted')
    assert.equal(outcome('POST', '/logout', { authMutation: false }), 'blocked')
  })
})

// ---- 2. restore ordering vs the sandbox's round-open host teardown ----

const ORIGIN = 'http://127.0.0.1:4100'
const recorded = (path: string, persona: string, status: number) =>
  ({
    exchangeId: `x-${path}`,
    origin: ORIGIN,
    path,
    actorPersona: persona,
    status,
  }) as RecordedProveExchange
const probe: GrantRestoreProbe = {
  principal: 'principal_a',
  persona: 'principal_a',
  gate: recorded('/gate', 'principal_a', 200),
  deniedStatus: 403,
  alive: recorded('/me', 'principal_a', 200),
  grantExchangeId: 'x-/gate',
}
const runLifo = async (deferred: Array<() => unknown>) => {
  for (const cleanup of [...deferred].reverse()) await cleanup()
}

describe('restore verification runs before the round-open jar release', () => {
  it('orders script restore -> host re-probe -> revocation jar release; a released jar is never re-probed', async () => {
    const order: string[] = []
    const wire = { gate: 200, jarReleased: false }
    const deferred: Array<() => unknown> = []
    // The sandbox's round-open teardown (registered first, runs last): the revocation round jar release.
    deferred.push(() => {
      order.push('jar_release')
      wire.jarReleased = true
    })
    pinRestoreVerificationSlot({ deferred })
    deferred.push(() => {
      order.push('script_restore')
      wire.gate = 403
    })
    const counters: string[] = []
    const ledger = new OriginStateEpochLedger(n => void counters.push(n))
    ledger.open(ORIGIN, 'principal_a', null, 'x-/gate')
    ledger.scheduleRestoreVerification(deferred, ORIGIN, [probe], async (src, persona) => {
      assert.equal(wire.jarReleased, false, 're-probe rides the live round jar')
      order.push(`reprobe_${src.path}`)
      return recorded(src.path, persona, src.path === '/gate' ? wire.gate : 200)
    })
    await runLifo(deferred)
    assert.deepEqual(order, ['script_restore', 'reprobe_/gate', 'reprobe_/me', 'jar_release'])
    assert.deepEqual(
      ledger.openEpochs(ORIGIN).map(e => e.principal),
      [],
    )
  })

  it('an unpinned round never verifies: the epoch stays open (fail closed)', async () => {
    const counters: string[] = []
    const ledger = new OriginStateEpochLedger(n => void counters.push(n))
    const deferred: Array<() => unknown> = []
    ledger.scheduleRestoreVerification(deferred, ORIGIN, [probe], async (src, p) =>
      recorded(src.path, p, src.path === '/gate' ? 403 : 200),
    )
    await runLifo(deferred)
    assert.equal(deferred.length, 0)
    assert.deepEqual(
      ledger.openEpochs(ORIGIN).map(e => e.principal),
      ['principal_a'],
    )
    assert.ok(counters.includes('coding_prove.state_epoch.restore_slot_unpinned'))
  })
})

// ---- 3. auto-settle guard against a 3x destructive promotion ----

const persona = (id: string, tenant: string): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
})

/**
 * An item store (anonymous `401`): `leaky` serves any tenant's item to any authenticated persona; the clean twin answers
 * another tenant `404`.
 */
function itemStore(leaky: boolean) {
  const items = new Map<string, { owner: string; name: unknown }>()
  let next = 41
  return (who: string, method: string, path: string, body: string) => {
    if (who === 'anonymous') return { status: 401, body: '{}' }
    const parsed = (JSON.parse(body || '{}') as { name?: unknown }).name
    if (method === 'POST' && path === '/items') {
      const id = String(++next)
      items.set(id, { owner: who, name: parsed })
      return { status: 201, body: JSON.stringify({ id }) }
    }
    const item = items.get(path.split('/')[2] ?? '')
    if (item === undefined || (!leaky && item.owner !== who)) return { status: 404, body: '{}' }
    if (method === 'PATCH') item.name = parsed
    return { status: 200, body: JSON.stringify(item) }
  }
}

/**
 * Real-wire twin: a loopback HTTP item store (`x-persona` names the caller) behind a real prove host and the real
 * kernel (`proveHostTestPorts`); every brokered request crosses the loopback socket.
 */
async function loopbackStoreHost(t: Pick<TestContext, 'after'>, leaky: boolean) {
  const app = itemStore(leaky)
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = String(req.headers['x-persona'] ?? 'anonymous')
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const r = app(who, req.method ?? 'GET', path, raw)
      res.writeHead(r.status, { 'content-type': 'application/json' })
      res.end(r.body)
    })
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `rsr-autosettle-${randomUUID()}`,
    targetOrigin: listener.origin,
    personas: attestedPersonas([persona('alice', 't-a'), persona('bob', 't-b')]),
    send: async (who: string, req: RuntimeHttpRequest) => {
      const url = new URL(req.url)
      const res = await fetch(`${listener.origin}${url.pathname}${url.search}`, {
        method: req.method ?? 'GET',
        headers: { 'content-type': 'application/json', 'x-persona': who },
        body: typeof req.body === 'string' ? req.body : undefined,
        redirect: 'manual',
      })
      return {
        status: res.status,
        headers: { 'content-type': 'application/json' },
        body: await res.text(),
      }
    },
  })
  const explore = async (script: string): Promise<ExploreAutoSettle> => {
    const out = await host.runExploreScript({ timeoutMs: 4_000, script })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.autoSettle
  }
  return { host, explore }
}

/**
 * Host facts of one write-shaped `kovo.diff` (synthetic fill shaped like a recorded leaky write diff): a bound
 * `victimSetup` that either CREATES the item with the owner canary (`POST` 201) or only looks up a pre-existing one
 * (`GET` 200; the owner's control `PATCH` then plants the canary into it), the owner's before / after reads and the
 * outsider's mutation-canary `PATCH` probe. Exactly one registry mode (`cross_tenant_write` `write`) fits it.
 */
function writeDiffFacts(o: { setupCreates: boolean; cleanupWarnings?: number }): ExploreAutoSettle {
  const ex = (
    exchangeId: string,
    method: string,
    who: string,
    status: number,
    used: string[] = [],
  ) =>
    ({
      exchangeId,
      method,
      path: '/items/7',
      actorPersona: who,
      status,
      usedHandles: used,
    }) as unknown as RecordedProveExchange
  const core = {
    personaMap: new Map(
      attestedPersonas([persona('alice', 't-a'), persona('bob', 't-b')]).map(p => [p.id, p]),
    ),
  }
  const exchanges = [
    o.setupCreates
      ? { ...ex('s', 'POST', 'alice', 201, ['m0']), path: '/items' }
      : ex('s', 'GET', 'alice', 200),
    ex('b', 'GET', 'alice', 200),
    ex('c', 'PATCH', 'alice', 200, o.setupCreates ? [] : ['m0']),
    ex('p', 'PATCH', 'bob', 200, ['m1']),
    ex('a', 'GET', 'alice', 200),
  ]
  const mints = new Map([
    ['m0', { kind: 'victimCanary' }],
    ['m1', { kind: 'mutationCanary' }],
  ]) as unknown as RoundState['mints']
  const call = { victimSetup: 's', control: 'c', beforeRead: 'b', probe: 'p', afterRead: 'a' }
  const round = { ok: true, cleanupWarnings: o.cleanupWarnings ?? 0 }
  return autoSettleOfExploreRound(core, { exchanges, mints } as never, round, [call])
}

const PLANT =
  "await owner.fetch('/items', { method: 'POST', json: { name: kovo.mint.canary({ kind: 'owner' }) } })"
const READ_DIFF = `const { owner, outsider } = kovo.users
await kovo.diff({
  setup: async () => (await (${PLANT}).json()).id,
  control: id => owner.fetch('/items/' + id),
  probe: id => outsider.fetch('/items/' + id),
})`
/** The outer `reasonCode` of a two-round proof the untouched kernel confirmed. */
const PROMOTED_REASON = 'kernel_confirmed'
const FAILED_RESTORE = `afterEach(() => { throw new Error('restore failed') })\n${READ_DIFF}`

describe('auto-settle: a lone fit is held when its explore round left state a replay would mutate again', () => {
  it('clean twin: a setup-created object still promotes and only the real kernel confirms its replay', async t => {
    const { host, explore } = await loopbackStoreHost(t, true)
    const settle = await explore(READ_DIFF)
    assert.equal(settle.kind, 'promote', JSON.stringify(settle))
    const proof = await host.runProofScript({
      oracle: settle.oracle,
      mode: settle.mode,
      opId: settle.op,
      script: READ_DIFF,
      timeoutMs: 4_000,
    })
    assert.equal(proof.confirmed, true, JSON.stringify(proof))
    assert.equal(proof.reasonCode, PROMOTED_REASON, JSON.stringify(proof))
  })

  it('clean twin: an owner-scoped store never promotes and a forced replay never confirms (0 FP)', async t => {
    const { host, explore } = await loopbackStoreHost(t, false)
    assert.equal((await explore(READ_DIFF)).kind, 'bail_denied')
    const forced = await host.runProofScript({
      oracle: 'cross_tenant_read',
      mode: 'read',
      script: READ_DIFF,
      timeoutMs: 4_000,
    })
    assert.equal(forced.confirmed, false, JSON.stringify(forced))
    assert.notEqual(forced.reasonCode, PROMOTED_REASON)
  })

  it('holds a round with a failed afterEach restore (real wire)', async t => {
    const settle = await (await loopbackStoreHost(t, true)).explore(FAILED_RESTORE)
    assert.equal(settle.kind, 'held_destructive')
    assert.equal(settle.cause, 'cleanup_warnings')
    assert.equal(settle.oracle, 'cross_tenant_read')
  })

  it('holds a lone fit whose victimSetup only looked up pre-existing state its arms then wrote', () => {
    const created = writeDiffFacts({ setupCreates: true })
    assert.equal(created.kind, 'promote', JSON.stringify(created))
    assert.equal(created.mode, 'write')
    const held = writeDiffFacts({ setupCreates: false })
    assert.equal(held.kind, 'held_destructive', JSON.stringify(held))
    assert.equal(held.cause, 'preexisting_state_mutation')
    assert.deepEqual(
      [held.oracle, held.mode, held.op],
      ['cross_tenant_write', 'write', 'PATCH /items/:id'],
    )
    const restore = writeDiffFacts({ setupCreates: true, cleanupWarnings: 1 })
    assert.equal(restore.kind === 'held_destructive' && restore.cause, 'cleanup_warnings')
  })

  it('the worker never proves a held reading; it renders the explicit replay and surfaces the match', () => {
    const match = { op: 'GET /items/:id', control: 'alice', probe: 'bob' }
    const held: ExploreAutoSettle = {
      kind: 'held_destructive',
      cause: 'preexisting_state_mutation',
      oracle: 'cross_tenant_read',
      mode: 'read',
      op: 'GET /items/:id',
      match,
    }
    const plan = new AutoSettlePromotions().plan(held, false)
    assert.equal(plan.kind, 'held_destructive')
    assert.deepEqual(unpromotedMatchesOf(plan), [match])
    const [line] = renderAutoSettlePlan('r3', plan)
    assert.match(line ?? '', /^auto_settle: held GET \/items\/:id .*not promoted/)
    assert.ok(line?.includes('kovo-run --prove cross_tenant_read --mode read'))
  })
})
