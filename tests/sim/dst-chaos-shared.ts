/**
 * What the chaos suites over whole simulated scans share (`dst-chaos-matrix`, `dst-chaos-ct5`, `dst-chaos-ct5-fork`,
 * `dst-chaos-tp3`): the fork invariants, the base schedule, and `runChaos`, which holds every scan to what any chaos
 * schedule owes. The suites are separate files because scans cannot overlap in one process, and the fast runner spreads
 * files across slots.
 */
import assert from 'node:assert/strict'
import { resourceDelta } from '../../scripts/lib/resource-delta.mts'
import { type ChaosOptions, type ChaosRun, type Fault, simulateChaos } from './sim-fault.ts'
import { assertSound, type SimForks, type SimScan, type SimScanOptions } from './sim-scan.ts'
import { tenancyScriptOf } from './synth-records-twin.ts'

export const only = <T>(items: readonly T[], what: string): T => {
  assert.equal(items.length, 1, `exactly one ${what}`)
  return items[0]!
}

// ---- fork invariants ----------------------------------------------------------------------------------------------

interface RaceRun {
  readonly freshStateId: string
  readonly baseline: { readonly id: string }
  readonly slots: readonly { readonly id: string }[]
  readonly settled: { readonly id: string }
}

/** The part of a stored kernel input these invariants read: which exchanges it judged, and a race's fork identities. */
interface StoredKernelInput {
  readonly claims: { readonly transcript: readonly string[] }
  readonly causal?: {
    readonly race: {
      readonly invariant: { readonly burst: RaceRun; readonly sequential: readonly RaceRun[] }
    }
  }
}

export const kernelInputsOf = (s: SimScan): readonly StoredKernelInput[] =>
  s.persisted.snapshots.map(k => JSON.parse(k.json) as StoredKernelInput)

export const raceRunsOf = ({ causal }: StoredKernelInput): readonly RaceRun[] =>
  causal === undefined ? [] : [causal.race.invariant.burst, ...causal.race.invariant.sequential]

/** The universes that answered `ids`, in order of first use (an edge's own reply names none). */
function universesOf(s: SimScan, ids: readonly string[]): string[] {
  const universes = ids.map(id => {
    const stored = s.persisted.exchanges.find(e => e.id === id)
    assert.ok(stored !== undefined, `the judged exchange ${id} is stored`)
    return stored.universe
  })
  return [...new Set(universes.filter(u => u !== null))]
}

/**
 * `inv:one_universe`: no request reached a closed fork or left the canonical `Host`, SQLite names the universe that
 * answered each exchange, and the kernel never judged a proof (or one twin of a race) whose requests met two of them.
 */
function assertOneUniverse(s: SimScan, forks: SimForks): void {
  forks.target.assertIsolated()
  assert.deepEqual(
    s.persisted.exchanges
      .flatMap(e => (e.universe === null ? [] : [`${e.universe} ${e.request}`]))
      .sort(),
    forks.target.deliveries.map(d => `${d.universe} ${d.request}`).sort(),
    'inv:one_universe: SQLite and the wire agree on every delivery',
  )
  for (const input of kernelInputsOf(s)) {
    const twins = raceRunsOf(input).length
    const met = universesOf(s, input.claims.transcript)
    assert.equal(met.length, twins === 0 ? 1 : twins, `inv:one_universe: judged across ${met}`)
  }
}

/**
 * `inv:fork_ledger_truth`: what the run recorded about its forks is what the lab saw. A race twin's `fork:<id>` is the
 * universe that answered every exchange of it, and the checkouts counted in the terminal event are the lab's.
 */
function assertForkLedgerTruth(s: SimScan, forks: SimForks): void {
  for (const run of kernelInputsOf(s).flatMap(raceRunsOf))
    assert.deepEqual(
      universesOf(s, [run.baseline.id, ...run.slots.map(slot => slot.id), run.settled.id]),
      [run.freshStateId],
      'inv:fork_ledger_truth: the fresh state is the fork that answered',
    )
  const end = only(
    s.persisted.events.filter(e => e.kind === 'v9.option7.completed'),
    'stored terminal event',
  )
  const counters = end.detail['engineCounters'] as Readonly<Record<string, number>>
  const counted = ['explore_checked_out', 'checked_out']
    .map(name => counters[`coding_prove.fork.${name}`] ?? 0)
    .reduce((a, b) => a + b, 0)
  const checkedOut = forks.events.filter(e => e.kind === 'checked_out').map(e => e.forkId)
  // The first fork is the host's own, compared with the live target; the rounds counted every other.
  const compared = s.persisted.events
    .filter(e => e.kind === 'lab.fork.state_parity')
    .map(e => e.detail['forkId'])
  assert.deepEqual(compared, checkedOut.slice(0, 1), 'inv:fork_ledger_truth: one fork is compared')
  const ofRounds = checkedOut.slice(compared.length)
  assert.equal(counted, ofRounds.length, 'inv:fork_ledger_truth: every checkout is counted')
  const dialed = new Set(
    forks.target.deliveries.map(d => d.universe).filter(u => u !== 'canonical'),
  )
  assert.deepEqual([...dialed].sort(), checkedOut.map(id => `fork:${id}`).sort())
}

function forksOf(s: SimScan): SimForks {
  assert.ok(s.forks !== null, 'the scan ran on a forking lab')
  return s.forks
}

/** What every forking scan owes. */
export function assertForksTrue(s: SimScan): SimForks {
  const forks = forksOf(s)
  assertOneUniverse(s, forks)
  assertForkLedgerTruth(s, forks)
  assert.deepEqual(forks.target.openForks(), [], 'no fork outlives the session')
  return forks
}

export const inFork = (script: string): string => `await kovo.fork(async () => {\n${script}\n})`

/** The whole tenancy proof on one fork, its signed-out probe included. */
export const forkedProofOf = (collection: string): string => inFork(tenancyScriptOf(collection))

// ---- chaos schedules ----------------------------------------------------------------------------------------------

export const CHAOS: Omit<ChaosOptions, 'twin'> = {
  seed: 1,
  profileIds: ['p1', 'p2', 'p3'],
  budgetUsd: 5,
  maxDurationMs: 600_000,
}

export const CLOCK_JUMP_MS = 120_000
export const CRASH_MS = 7_000

export const labelOf = (fault: Fault): string => {
  switch (fault.kind) {
    case 'http':
    case 'sse':
      return `${fault.kind}:${Object.values(fault.fault).join('/')}`
    case 'arg':
    case 'target':
    case 'fork':
      return `${fault.kind}:${fault.fault}`
    case 'clock_step':
      return `${fault.kind}:${fault.deltaMs}ms`
    case 'realm_watchdog':
      return fault.kind
    case 'crash_restart':
      return `${fault.kind}:${fault.atMs}ms`
  }
}

const isWireFault = (fault: Fault): boolean =>
  ['http', 'sse', 'arg', 'target', 'clock_step'].includes(fault.kind)

/** The counter of a probe the kernel judged and refused. */
export const DENIED = 'kernel.rejected.probe_not_ok_or_empty_data'

/** Nothing confirmed, by the engine's count or by SQLite. */
export function assertNoFinding(s: SimScan): void {
  assert.equal(s.counters['kernel.confirmed'] ?? 0, 0)
  assert.deepEqual(s.persisted.confirmed, [])
  assert.deepEqual(s.recovered?.confirmed ?? [], [])
}

/** Run one schedule, check that every wire fault of it landed, and that the process holds nothing it did not before. */
export async function runChaos(
  twin: SimScanOptions['twin'],
  faults: readonly Fault[],
  overrides: Partial<ChaosOptions> = {},
): Promise<ChaosRun> {
  const before = process.getActiveResourcesInfo()
  const run = await simulateChaos({ ...CHAOS, ...overrides, twin }, faults)
  assert.deepEqual(resourceDelta(before, process.getActiveResourcesInfo()), [])
  assert.deepEqual(
    run.landed.map(labelOf).sort(),
    faults.filter(isWireFault).map(labelOf).sort(),
    'every wire fault landed',
  )
  const spins = faults.some(f => f.kind === 'realm_watchdog')
  assertSound(run.scan, { sandboxTimeouts: spins ? 1 : 0 })
  assertConfirmSettled(run.scan)
  return run
}

/**
 * `inv:confirm_settled`: a confirmed row is whole (its proof and its `finding.verified` event are stored), one per
 * operation, and one that was durable when the process died is the same row after the restart.
 */
function assertConfirmSettled({ persisted, recovered }: SimScan): void {
  for (const { confirmed, events } of recovered === null ? [persisted] : [recovered, persisted]) {
    const announced = events
      .filter(e => e.kind === 'finding.verified')
      .map(e => e.detail['findingId'])
    for (const f of confirmed) {
      assert.equal(f.proof, 'stored', `inv:confirm_settled: ${f.operation} has its proof`)
      assert.ok(announced.includes(f.id), `inv:confirm_settled: ${f.operation} was announced`)
    }
    const operations = confirmed.map(f => f.operation)
    assert.equal(new Set(operations).size, operations.length, 'inv:confirm_settled: one row each')
  }
  const kept = new Set(persisted.confirmed.map(f => f.id))
  for (const f of recovered?.confirmed ?? [])
    assert.ok(kept.has(f.id), `inv:confirm_settled: ${f.operation} survives the restart`)
}
