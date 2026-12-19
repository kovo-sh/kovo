/**
 * Isolated-generation revocation shield. A cross-principal single-session end from a caller riding NO
 * persona is admitted (`isolated_generation_admitted`, counted as `broker.session_guard.isolated_generation_admitted`)
 * ONLY under a held `EXCLUSIVE_PROVE` lease and only when every carrier addresses exactly one isolated login generation
 * the caller's own round minted. Clean twins: a shared scan persona's credential, a sibling round's generation, no
 * lease, two generations at once and account-wide teardown all stay blocked fail-closed before the wire.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import {
  roundOwnedRotatableAccount,
  SHARED_IMMUTABLE_ACCOUNT,
  UNADDRESSED_SHARED_PRINCIPAL,
} from '../src/server/boundary/transport/broker-session-generations.ts'
import {
  ISOLATED_GENERATION_ADMITTED_EVENT,
  sessionGuardOutcome,
} from '../src/server/boundary/transport/session-destructive-path.ts'
import {
  type GenerationId,
  type IsolatedRevocationCustody,
  isolatedGenerationId,
  SHARED_SESSION_END_CUSTODY,
  UNHELD_ISOLATED_REVOCATION,
  unboundRequestAccountCustody,
} from '../src/server/boundary/transport/session-end-carriers.ts'
import {
  IsolatedSessionCache,
  resolveIsolatedSessionKey,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'

const VAULT_TOKEN = 'vault_tok_cccccccccccc'
const GEN_TOKEN = 'gen_tok_round_owned_0001'
const SIBLING_TOKEN = 'gen_tok_round_owned_0002'
const genId = (label: string): GenerationId =>
  isolatedGenerationId({ personaHandle: 'alice', entryHandle: 'h', label })

describe('sessionGuardOutcome: isolated-generation revocation custody', () => {
  const G0 = genId('G0')
  const G1 = genId('G1')
  const held: IsolatedRevocationCustody = {
    kind: 'held',
    roundOwnedGenerations: new Map([
      [G0, new Set([`Bearer ${GEN_TOKEN}`, GEN_TOKEN])],
      [G1, new Set([SIBLING_TOKEN])],
    ]),
    hostCustody: [{ placeholder: '[redacted:alice]', value: VAULT_TOKEN }],
  }
  const verdict = (path: string, body: unknown, revocation: IsolatedRevocationCustody) => {
    const request = {
      pathAndQuery: path,
      body: { kind: 'json' as const, text: JSON.stringify(body) },
      callerHeaders: {},
    }
    const custody = [
      ...(revocation.kind === 'held' ? revocation.hostCustody : []),
      { placeholder: '[redacted:g0]', value: GEN_TOKEN },
      { placeholder: '[redacted:g1]', value: SIBLING_TOKEN },
    ]
    return sessionGuardOutcome({
      account: unboundRequestAccountCustody(request, custody, UNADDRESSED_SHARED_PRINCIPAL),
      request,
      method: 'POST',
      allowSessionDestructive: false,
      hasAuthMutation: false,
      session: SHARED_SESSION_END_CUSTODY,
      revocation,
    })
  }

  test('held lease: a cross-principal logout of one round-owned generation is admitted', () => {
    assert.deepEqual(verdict('/logout', { refresh_token: GEN_TOKEN }, held), {
      kind: 'isolated_generation_admitted',
      targetGen: G0,
    })
  })

  test('clean twins: shared persona, two generations, no lease, teardown all stay blocked', () => {
    assert.equal(verdict('/logout', { refresh_token: VAULT_TOKEN }, held).kind, 'blocked')
    const both = { refresh_token: GEN_TOKEN, other: SIBLING_TOKEN }
    assert.equal(verdict('/logout', both, held).kind, 'blocked')
    const extra = { refresh_token: GEN_TOKEN, user: 'alice-user-id' }
    assert.equal(verdict('/logout', extra, held).kind, 'blocked', 'non-own body value')
    const unheld = verdict('/logout', { refresh_token: GEN_TOKEN }, UNHELD_ISOLATED_REVOCATION)
    assert.equal(unheld.kind, 'blocked')
    const teardown = verdict('/account/change-password', { token: GEN_TOKEN }, held)
    assert.equal(teardown.kind, 'blocked')
  })

  test('a generation value on an otherwise round-owned hop is never round-owned admitted', () => {
    const outcome = sessionGuardOutcome({
      account: roundOwnedRotatableAccount(UNADDRESSED_SHARED_PRINCIPAL),
      request: {
        pathAndQuery: '/account/change-password',
        body: { kind: 'json', text: JSON.stringify({ token: GEN_TOKEN }) },
        callerHeaders: {},
      },
      method: 'POST',
      allowSessionDestructive: false,
      hasAuthMutation: false,
      session: SHARED_SESSION_END_CUSTODY,
      revocation: held,
    })
    assert.equal(outcome.kind, 'blocked')
    assert.notEqual(SHARED_IMMUTABLE_ACCOUNT.kind, 'round_owned_rotatable')
  })
})

describe('broker end to end: pre-send lease + generation custody', () => {
  const ORIGIN = 'https://app.revocation.example'
  const ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }

  async function harness() {
    const runId = `run-${randomUUID()}`
    const persona: ResolvedPersona = {
      ...{ id: 'persona-alice', handle: 'alice', roleLabel: 'member', originAllowlist: [ORIGIN] },
      ...{ authKind: 'bearer', headerName: null, secret: VAULT_TOKEN, canaryMarkers: [] },
    }
    const grant: Grant = {
      ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
      ...{
        canRead: (o: string) => o === ORIGIN,
        audit: () => {},
        isStateChangeApproved: () => true,
      },
      personas: new Map([['alice', persona]]),
    }
    const wire: string[] = []
    const events: { kind: string; detail: unknown }[] = []
    const tokens = new Map([
      ['a1', GEN_TOKEN],
      ['a2', SIBLING_TOKEN],
    ])
    const broker = new RequestBroker({
      resolve: async () => [ADDR],
      storage: {
        event: (_run: string | null, kind: string, _m: string, detail: unknown) =>
          void events.push({ kind, detail }),
      } as never,
      mintIsolatedSession: async input => {
        const owner = input.sessionKey.split(':')[1] ?? ''
        return { headers: { Authorization: `Bearer ${tokens.get(owner) ?? 'unknown'}` } }
      },
      transport: async url => {
        wire.push(url.pathname)
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
      },
    })
    for (const assignmentId of ['a1', 'a2']) {
      const minted = await broker.mintRoundPersonaLogin({
        ...{ runId, personaHandle: 'alice', assignmentId, origin: ORIGIN },
        session: upstreamLoginSessionKey(`${assignmentId}:round`),
      })
      assert.equal(minted.kind, 'minted')
    }
    const leaseToken = await broker.acquireQuiesceLease(
      { runId, assignmentId: 'a1', origin: ORIGIN },
      null,
    )
    const logout = (body: unknown, extra: { leaseToken?: string } = {}) =>
      broker.executeHttp(
        {
          ...{ origin: ORIGIN, runId, assignmentId: 'a1', method: 'POST', pathAndQuery: '/logout' },
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
          ...extra,
        },
        grant,
        AbortSignal.timeout(2_000),
      )
    const dispose = () => (broker.releaseQuiesceLease(runId, leaseToken), broker.disposeRun(runId))
    return { wire, events, logout, leaseToken, dispose }
  }
  const admittedCount = (events: readonly { kind: string }[]) =>
    events.filter(e => e.kind === ISOLATED_GENERATION_ADMITTED_EVENT).length
  const shielded = (err: unknown): boolean =>
    err instanceof BrokerDenied && /logout/i.test(err.message)

  test('held lease + own round generation: cross-principal logout reaches the wire', async t => {
    const h = await harness()
    t.after(h.dispose)
    const res = await h.logout({ refresh_token: GEN_TOKEN }, { leaseToken: h.leaseToken })
    assert.equal(res.status, 200)
    assert.deepEqual(h.wire, ['/logout'])
    assert.ok(admittedCount(h.events) > 0)
    const detail = h.events.find(e => e.kind === ISOLATED_GENERATION_ADMITTED_EVENT)?.detail
    assert.match(String((detail as { targetGen: string }).targetGen), /^alice@.*#G0$/)
  })

  test('clean twins: shared persona, sibling round and lease-less probes stay blocked', async t => {
    const h = await harness()
    t.after(h.dispose)
    const lease = { leaseToken: h.leaseToken }
    await assert.rejects(h.logout({ refresh_token: VAULT_TOKEN }, lease), shielded)
    await assert.rejects(h.logout({ refresh_token: SIBLING_TOKEN }, lease), shielded)
    await assert.rejects(h.logout({ refresh_token: GEN_TOKEN }), shielded)
    await assert.rejects(
      h.logout({ refresh_token: SIBLING_TOKEN }),
      shielded,
      'no round-owned bypass',
    )
    assert.deepEqual(h.wire, [])
    assert.equal(admittedCount(h.events), 0)
  })
})

describe('IsolatedSessionCache.roundOwnedGenerations: exact assignment ownership', () => {
  test('a run-session round never owns a nested swarm worker assignment generation', async () => {
    const cache = new IsolatedSessionCache()
    let n = 0
    const mint = async () => ({ headers: { Authorization: `Bearer iso-login-${++n}-token` } })
    const runSession = 'sess-1'
    const worker = `${runSession}::w:worker-7` // workerAssignmentIdOf shape: nests the run session's id
    const keyOf = (assignmentId: string) =>
      resolveIsolatedSessionKey({ session: 'acct', assignmentId }, { personaHandle: 'alice' })
    const runKey = keyOf(runSession)
    const workerKey = keyOf(worker)
    assert.ok(runKey && workerKey)
    const base = { runId: 'run-own', personaHandle: 'alice', origin: 'https://a.test' }
    assert.equal((await cache.getOrMint({ ...base, sessionKey: workerKey }, mint)).kind, 'session')
    assert.equal(
      cache.roundOwnedGenerations('run-own', runSession).size,
      0,
      'sibling worker generation leaked',
    )
    assert.equal(cache.roundOwnedGenerations('run-own', worker).size, 1)
    assert.equal((await cache.getOrMint({ ...base, sessionKey: runKey }, mint)).kind, 'session')
    const owned = cache.roundOwnedGenerations('run-own', runSession)
    assert.equal(owned.size, 1)
    assert.deepEqual(
      [...[...owned.values()][0]!].some(v => v.includes('iso-login-2')),
      true,
    )
    assert.equal(cache.roundOwnedGenerations('run-own', worker).size, 1)
  })
})
