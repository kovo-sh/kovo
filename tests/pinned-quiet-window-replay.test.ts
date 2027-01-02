/**
 * FP-2 pinning across a Round 2 replay (Rung-1 < 5s, defensive QA).
 *
 * `runRoundInQuietWindow` replays an unconfirmed Round 2 (a transient timeout, a burst another worker disturbed, ...) under the same
 * proof scope. A rate-limit proof must keep measuring Round 1's account and vault pool user in the replay: a fresh
 * account resets the per-account quota the proof observes. Both retire once, when the proof call ends.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import { runInContext } from 'node:vm'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  DISPOSABLE_LEASED_COUNTER,
  DISPOSABLE_RETIRED_COUNTER,
  DISPOSABLE_VAULT_ALLOCATED_COUNTER,
  DISPOSABLE_VAULT_RETIRED_COUNTER,
  disposableRotationOf,
  openDisposableRunPool,
  openRoundDisposablePool,
  retirePinnedProof,
  type DisposableRunPool,
} from '../src/server/verify/coding-prove/prove-disposable-pool.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  runRoundInQuietWindow,
  type ProveRoundRunner,
} from '../src/server/verify/coding-prove/prove-round-runner.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SecretPlaceholderEntry } from '../src/server/verify/coding-prove/prove-secret-placeholders.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const POOL = ['pool-1', 'pool-2', 'pool-3'].map(id => ({
  id,
  lifecycle: 'round_owned_disposable' as const,
}))

interface Attempt {
  readonly email: string
  readonly vaultUser: string | undefined
  readonly end: () => void
}

/** One round attempt as `prove-auth-handshake-round.ts` opens it: the pool, the proof's rotation, and its round end. */
function openAttempt(run: DisposableRunPool, proof: object, counters: string[]): Attempt {
  const placeholders = new Map<string, SecretPlaceholderEntry>()
  const deferred: (() => void)[] = []
  const pool = openRoundDisposablePool({
    run,
    placeholders,
    watch: () => {},
    atRoundEnd: fn => deferred.push(fn),
    rotation: disposableRotationOf('raw_429', proof),
    round: {},
    onCounter: name => counters.push(name),
  })
  const entry = placeholders.get(pool.account().email)
  assert.ok(entry?.kind === 'ephemeral', 'the placeholder resolves to a live ephemeral lease')
  return {
    email: entry.lease.values.ephemeralEmail,
    vaultUser: pool.vaultUser(),
    end: () => deferred.forEach(fn => fn()),
  }
}

const countOf = (counters: readonly string[], name: string) =>
  counters.filter(c => c === name).length

function hostOptions(counters: string[]): CodingProveHostOptions {
  return {
    ...proveHostTestPorts(),
    runId: `fp2-replay-${randomUUID()}`,
    targetOrigin: 'http://app-a.test',
    personas: attestedPersonas(
      POOL.map(p => ({
        ...p,
        tenant: 't-a',
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
    send: async () => {
      throw new Error('synthetic rounds send nothing')
    },
    onCounter: name => void counters.push(name),
  }
}

describe('FP-2 pinned rate-limit proof: Round 2 replay', () => {
  it('the replay re-holds Round 1 account and vault user, never a fresh one', () => {
    const counters: string[] = []
    const run = openDisposableRunPool(`fp2-replay-${randomUUID()}`, POOL)
    const proof = new Set<string>() // the proof call's `usedPlaintexts` scope, shared by every attempt
    const r1 = openAttempt(run, proof, counters)
    r1.end()
    const r2 = openAttempt(run, proof, counters)
    assert.equal(r2.email, r1.email, 'Round 2 rides Round 1 account (existing FP-2 contract)')
    assert.equal(r2.vaultUser, r1.vaultUser, 'Round 2 re-holds Round 1 vault user')
    r2.end() // unconfirmed -> replayed with the same scope and round 2
    const replay = openAttempt(run, proof, counters)
    assert.equal(replay.email, r1.email, 'the Round 2 replay keeps measuring Round 1 account')
    assert.equal(replay.vaultUser, r1.vaultUser, 'the Round 2 replay re-holds Round 1 vault user')
    replay.end()

    // Another proof's end never touches this one; its own end retires both, exactly once.
    const retire = (scope: object) => retirePinnedProof(run, scope, name => counters.push(name))
    const lease = run.pinned.get(proof)
    retire({})
    assert.equal(lease?.state.kind, 'leased')
    assert.equal(run.vaultUsers.get('pool-1')?.kind, 'pinned')
    retire(proof)
    retire(proof)
    assert.equal(lease?.state.kind, 'retired')
    assert.equal(run.pinned.has(proof), false)
    assert.equal(run.vaultUsers.get('pool-1')?.kind, 'retired')
    assert.equal(countOf(counters, DISPOSABLE_RETIRED_COUNTER), 1)
    assert.equal(countOf(counters, DISPOSABLE_VAULT_RETIRED_COUNTER), 1)
    const next = openAttempt(run, new Set(), counters)
    assert.notEqual(next.email, r1.email, 'a later proof never gets the retired account')
    assert.equal(next.vaultUser, 'pool-2')
    next.end()
  })

  it('the real round runner replays Round 2 on the pinned account and vault user', async () => {
    const counters: string[] = []
    const core = buildProveHostCore(hostOptions(counters))
    const proof = new Set<string>()
    const confirmed: RoundExecutionResult = {
      confirmed: true,
      pathTemplate: '/api/items',
      reasonCode: 'kernel_confirmed:synthetic',
      receipt: { decidingExchangeId: 'x1' },
    }
    const timedOut: RoundExecutionResult = {
      confirmed: false,
      failedStage: 'sandbox_timeout',
      reasonCode: 'sandbox_timeout',
      errorClass: 'sandbox_timeout',
      hint: 'synthetic round timeout',
    }
    const seen: { round: number; email: string | undefined; user: unknown }[] = []
    const runner: ProveRoundRunner = {
      core,
      vaultAtomReads: { kind: 'whole_login' },
      scriptPhase: async (_core, round, _input, _state, vmContext) => {
        const user: unknown = runInContext(
          'kovo.users.disposable(); kovo.users.disposableUser.id',
          vmContext,
        )
        seen.push({
          round,
          email: core.disposablePool.pinned.get(proof)?.values.ephemeralEmail,
          user,
        })
        return seen.length === 2 ? timedOut : null
      },
      settle: async () => confirmed,
    }
    const input: ProofScriptInput = { oracle: 'app_stated_limits', script: '/* synthetic */' }
    const a1 = await runRoundInQuietWindow(runner, { round: 1 }, input, proof, 1_000, null)
    const turn = { round: 2, priorRound1: a1 } as const
    await runRoundInQuietWindow(runner, turn, input, proof, 1_000, null)
    assert.deepEqual(
      seen.map(s => s.round),
      [1, 2, 2],
      'Round 2 was replayed once',
    )
    assert.ok(seen[0]!.email !== undefined)
    assert.deepEqual(new Set(seen.map(s => s.email)).size, 1, 'one account for the whole proof')
    assert.deepEqual(
      seen.map(s => s.user),
      ['pool-1', 'pool-1', 'pool-1'],
    )
    assert.equal(countOf(counters, DISPOSABLE_LEASED_COUNTER), 1)
    assert.equal(countOf(counters, DISPOSABLE_VAULT_ALLOCATED_COUNTER), 1)
  })

  it('the proof call retires its pinned account and vault user even when Round 1 fails', async () => {
    const counters: string[] = []
    const host = createCodingProveHost(hostOptions(counters))
    const out = await host.runProofScript({
      oracle: 'app_stated_limits',
      script: `
        kovo.users.disposable()
        const user = kovo.users.disposableUser
        await kovo.probe(() => user.fetch('/api/items'))
      `,
      timeoutMs: 2_000,
    })
    assert.equal(out.confirmed, false)
    assert.equal(countOf(counters, DISPOSABLE_LEASED_COUNTER), 1, JSON.stringify(out))
    assert.equal(countOf(counters, DISPOSABLE_RETIRED_COUNTER), 1)
    assert.equal(countOf(counters, DISPOSABLE_VAULT_ALLOCATED_COUNTER), 1)
    assert.equal(countOf(counters, DISPOSABLE_VAULT_RETIRED_COUNTER), 1)
  })
})
