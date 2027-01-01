/**
 * Origin state-epoch restore ledger: `afterEach` LIFO restore verification, sticky `(origin, principal)` quarantine on
 * a failed restore, fail-closed epochs whose verification never ran, and a 4-worker concurrent soak sharing one ledger.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  type GrantRestoreProbe,
  type GrantRestoreReprobe,
  holdQuietWindowUntilRestored,
  OriginStateEpochLedger,
  originStateEpochLedgerOf,
  pinRestoreVerificationSlot,
  principalEpochLedgerOf,
  priorRunGrantEpochFacts,
} from '../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const ANCHOR = { kind: 'principal_self_identity' as const, path: ['id'], value: 'u-7' }
/** The confirmed grant `M` a settlement cites when it opens the principal's epoch. */
const GRANT_M = 'x-m'
/** The open epochs' principals on `origin`, in host open order. */
const openOn = (core: ProveHostCore, origin: string): string[] =>
  priorRunGrantEpochFacts(originStateEpochLedgerOf(core), origin).map(e => e.principal)

function exchange(path: string, persona: string, status: number): RecordedProveExchange {
  return {
    exchangeId: `x-${path}`,
    origin: ORIGIN,
    path,
    actorPersona: persona,
    status,
  } as RecordedProveExchange
}

function probe(persona: string): GrantRestoreProbe {
  return {
    principal: persona,
    persona,
    gate: exchange('/gate', persona, 200),
    deniedStatus: 403,
    alive: exchange('/me', persona, 200),
    grantExchangeId: `x-/gate-${persona}`,
  }
}

/** Wire stub: `G` answers `gateStatus` and the self read `aliveStatus`, as the persona asked for. */
function wire(state: { gateStatus: number; aliveStatus: number }): GrantRestoreReprobe {
  return async (src, persona) =>
    exchange(src.path, persona, src.path === '/gate' ? state.gateStatus : state.aliveStatus)
}

function hostCore(): { core: ProveHostCore; counters: Map<string, number> } {
  const counters = new Map<string, number>()
  const onCounter = (n: string) => void counters.set(n, (counters.get(n) ?? 0) + 1)
  return { core: testProveHostCore({ onCounter }), counters }
}

/** A round's `deferred` cleanups with its restore slot pinned at round open (no host teardown registered yet). */
function roundDeferred(): Array<() => unknown> {
  const deferred: Array<() => unknown> = []
  pinRestoreVerificationSlot({ deferred })
  return deferred
}

/** The round lifecycle's cleanup order: `afterEach` entries run LIFO (reverse registration order). */
async function runDeferred(deferred: Array<() => unknown>): Promise<void> {
  for (const cleanup of [...deferred].reverse()) await cleanup()
}

describe('OriginStateEpochLedger restore custody', () => {
  test('the host re-probe runs after every script afterEach restore and closes a verified epoch', async () => {
    const { core, counters } = hostCore()
    const state = { gateStatus: 200, aliveStatus: 200 }
    const order: string[] = []
    const deferred = roundDeferred()
    principalEpochLedgerOf(originStateEpochLedgerOf(core), 'principal_a').invalidatePrincipalEpoch(
      ANCHOR,
      ORIGIN,
      GRANT_M,
    )
    // The script registered its restore first; the host hold is queued after settlement.
    deferred.push(() => {
      order.push('script_restore')
      state.gateStatus = 403
    })
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred },
      ORIGIN,
      [probe('principal_a')],
      async (src, p) => {
        order.push(`host_${src.path}`)
        return wire(state)(src, p)
      },
    )
    assert.deepEqual(openOn(core, ORIGIN), ['principal_a'])
    await runDeferred(deferred)
    assert.deepEqual(order, ['script_restore', 'host_/gate', 'host_/me'])
    assert.deepEqual(openOn(core, ORIGIN), [])
    assert.equal(counters.get('coding_prove.self_grant.restore_verified'), 1)
    assert.equal(counters.get('coding_prove.state_epoch.restore_verified'), 1)
  })

  test('an unrestored grant quarantines the (origin, principal) key by its custody anchor', async () => {
    const { core, counters } = hostCore()
    const deferred = roundDeferred()
    principalEpochLedgerOf(originStateEpochLedgerOf(core), 'principal_a').invalidatePrincipalEpoch(
      ANCHOR,
      ORIGIN,
      GRANT_M,
    )
    const reprobe = wire({ gateStatus: 200, aliveStatus: 200 })
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred },
      ORIGIN,
      [probe('principal_a')],
      reprobe,
    )
    await runDeferred(deferred)
    assert.deepEqual(openOn(core, ORIGIN), ['principal_a'])
    assert.deepEqual(openOn(core, 'http://127.0.0.1:4200'), [])
    assert.equal(counters.get('coding_prove.state_epoch.quarantined.gate_still_served'), 1)
    assert.equal(counters.get('coding_prove.self_grant.principal_quarantined.custody_anchor'), 1)
  })

  test('a restore that bricks the principal is quarantined, never verified', async () => {
    const { core, counters } = hostCore()
    const deferred = roundDeferred()
    const reprobe = wire({ gateStatus: 403, aliveStatus: 401 })
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred },
      ORIGIN,
      [probe('principal_a')],
      reprobe,
    )
    await runDeferred(deferred)
    assert.deepEqual(openOn(core, ORIGIN), ['principal_a'])
    assert.equal(counters.get('coding_prove.self_grant.restore_verified'), undefined)
    assert.equal(counters.get('coding_prove.self_grant.restore_principal_not_alive'), 1)
    assert.equal(counters.get('coding_prove.state_epoch.quarantined.principal_not_alive'), 1)
    assert.equal(counters.get('coding_prove.self_grant.principal_quarantined.persona'), 1)
  })

  test('no self read, or a failed re-probe send, quarantines (liveness unverifiable)', async () => {
    const { core, counters } = hostCore()
    const deferred = roundDeferred()
    const noSelfRead = { ...probe('principal_a'), alive: null }
    const failing: GrantRestoreReprobe = async () => {
      throw Object.assign(new Error('socket reset'), { code: 'ECONNRESET' })
    }
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred },
      ORIGIN,
      [noSelfRead],
      wire({ gateStatus: 403, aliveStatus: 200 }),
    )
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred },
      ORIGIN,
      [probe('principal_b')],
      failing,
    )
    await runDeferred(deferred)
    assert.deepEqual([...openOn(core, ORIGIN)].sort(), ['principal_a', 'principal_b'])
    assert.equal(counters.get('coding_prove.state_epoch.quarantined.liveness_unverifiable'), 1)
    assert.equal(counters.get('coding_prove.state_epoch.quarantined.gate_reprobe_failed'), 1)
    assert.equal(counters.get('coding_prove.self_grant.restore_reprobe_failed.ECONNRESET'), 1)
  })

  test('quarantine is sticky: a later verified restore never re-admits the principal', async () => {
    const { core, counters } = hostCore()
    const state = { gateStatus: 200, aliveStatus: 200 }
    const round1 = roundDeferred()
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred: round1 },
      ORIGIN,
      [probe('principal_a')],
      wire(state),
    )
    await runDeferred(round1)
    state.gateStatus = 403
    const round2 = roundDeferred()
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred: round2 },
      ORIGIN,
      [probe('principal_a')],
      wire(state),
    )
    await runDeferred(round2)
    assert.deepEqual(openOn(core, ORIGIN), ['principal_a'])
    assert.equal(counters.get('coding_prove.self_grant.restore_verified'), 1)
    assert.equal(counters.get('coding_prove.state_epoch.quarantine_held'), 1)
  })

  test('an epoch whose restore verification never ran stays open (fail closed)', () => {
    const { core } = hostCore()
    const deferred = roundDeferred()
    principalEpochLedgerOf(originStateEpochLedgerOf(core), 'principal_a').invalidatePrincipalEpoch(
      ANCHOR,
      ORIGIN,
      GRANT_M,
    )
    holdQuietWindowUntilRestored(
      originStateEpochLedgerOf(core),
      { deferred },
      ORIGIN,
      [probe('principal_a')],
      wire({ gateStatus: 403, aliveStatus: 200 }),
    )
    assert.equal(deferred.length, 1)
    assert.deepEqual(openOn(core, ORIGIN), ['principal_a'])
  })

  test('a verified restore never closes an epoch a concurrent round re-opened after it was scheduled', async () => {
    const counters: string[] = []
    const ledger = new OriginStateEpochLedger(n => void counters.push(n))
    const roundA = roundDeferred()
    ledger.scheduleRestoreVerification(
      roundA,
      ORIGIN,
      [probe('principal_a')],
      wire({ gateStatus: 403, aliveStatus: 200 }),
    )
    // Round B (another worker) observes a fresh served grant before A's cleanup verifies.
    ledger.open(ORIGIN, 'principal_a', ANCHOR, GRANT_M)
    await runDeferred(roundA)
    assert.deepEqual(
      ledger.openEpochs(ORIGIN).map(e => e.principal),
      ['principal_a'],
    )
    assert.ok(counters.includes('coding_prove.state_epoch.held_open'))
    assert.ok(!counters.includes('coding_prove.state_epoch.restore_verified'))
  })
})

/** Deterministic PRNG (mulberry32) for the interleaving soak. */
function prng(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const tick = (n: number) => new Promise<void>(r => setTimeout(r, n))

describe('OriginStateEpochLedger 4-worker concurrency soak', () => {
  for (const seed of [1, 7, 42, 1337]) {
    test(`seed ${seed}: 4 workers x 12 rounds settle every key to its wire outcome`, async () => {
      const rand = prng(seed)
      const { core, counters } = hostCore()
      const origins = [ORIGIN, 'http://127.0.0.1:4200']
      const personas = ['principal_a', 'principal_b', 'principal_c']
      const failedKeys = new Set<string>()
      const touchedKeys = new Set<string>()
      const workerCount = 4
      const roundsPerWorker = 12
      const worker = async () => {
        for (let r = 0; r < roundsPerWorker; r++) {
          const origin = origins[Math.floor(rand() * origins.length)]!
          const persona = personas[Math.floor(rand() * personas.length)]!
          const restores = rand() > 0.15
          const key = `${origin} ${persona}`
          touchedKeys.add(key)
          if (!restores) failedKeys.add(key)
          const deferred = roundDeferred()
          principalEpochLedgerOf(originStateEpochLedgerOf(core), persona).invalidatePrincipalEpoch(
            { ...ANCHOR, value: `u-${persona}` },
            origin,
            `x-m-${persona}`,
          )
          await tick(Math.floor(rand() * 3))
          const reprobe: GrantRestoreReprobe = async (src, p) => {
            await tick(Math.floor(rand() * 3))
            return exchange(src.path, p, src.path === '/gate' ? (restores ? 403 : 200) : 200)
          }
          holdQuietWindowUntilRestored(
            originStateEpochLedgerOf(core),
            { deferred },
            origin,
            [probe(persona)],
            reprobe,
          )
          await tick(Math.floor(rand() * 3))
          await runDeferred(deferred)
        }
      }
      await Promise.all(Array.from({ length: workerCount }, worker))
      for (const origin of origins) {
        const open = new Set(openOn(core, origin))
        for (const persona of personas) {
          const key = `${origin} ${persona}`
          // Every round settled: a key stays open iff any of its restores failed (sticky quarantine).
          assert.equal(open.has(persona), failedKeys.has(key), `seed ${seed} ${key}`)
          if (!touchedKeys.has(key)) assert.equal(open.has(persona), false)
        }
      }
      // A key can record multiple closes before its first failed restore makes quarantine sticky.
      const closedKeys = [...touchedKeys].filter(k => !failedKeys.has(k)).length
      const closedEpochs = counters.get('coding_prove.state_epoch.restore_verified') ?? 0
      const heldOpen = counters.get('coding_prove.state_epoch.held_open') ?? 0
      const quarantined =
        counters.get('coding_prove.state_epoch.quarantined.gate_still_served') ?? 0
      const quarantineHeld = counters.get('coding_prove.state_epoch.quarantine_held') ?? 0
      assert.ok(
        closedEpochs >= closedKeys,
        `seed ${seed}: every key ending closed recorded a close`,
      )
      assert.equal(quarantined, failedKeys.size, `seed ${seed}: one quarantine per failed key`)
      assert.equal(
        closedEpochs + heldOpen + quarantined + quarantineHeld,
        workerCount * roundsPerWorker,
        `seed ${seed}: one settlement reported per round`,
      )
    })
  }
})
