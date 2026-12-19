/**
 * Timing-dose round-budget falsifier (council c80 S-A) (<5s, $0, no sleeps): the host replays a `timing_dose` carrier over the mint's interleaved
 * 0 / u / 2u schedule (6 samples per level, 18 sequential trials, total dose `18u` seconds). The registry recipe the
 * model copies must fit that dosed replay time inside the default 30 s prove round clock: `unitSeconds: 2` costs 36 s
 * (over the round), `unitSeconds: 1` costs 18 s. The schedule is read from the REAL host mint, never recomputed here.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  nonAuthzMintLedgerOf,
  roundMintApi,
} from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const core = {
  runId: 'run-timing-dose-round-budget',
  catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
  fsSentinels: { kind: 'unavailable', reason: 'c80_test' },
} as unknown as ProveHostCore

/** Total host-replayed dose (ms) of one real `timingDose` mint at `unitSeconds`. */
function dosedReplayMs(unitSeconds: number, mechanism: string): number {
  const state = {
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [], seq: 1 },
  } as unknown as RoundState
  roundMintApi(core, state, new Set(), mechanism)('timingDose', { unitSeconds, mechanism })
  const schedule = nonAuthzMintLedgerOf(state).timingDoses.at(-1)!.schedule
  for (const d of state.deferred.splice(0)) d()
  return schedule.reduce((sum, s) => sum + s * 1000, 0)
}

const timingModes = ORACLE_SPEC_REGISTRY.flatMap(spec =>
  spec.kind === 'route' && spec.canonicalName === 'timing_dose' ? spec.modes : [],
)

describe('timing_dose recipe fits the prove round clock', () => {
  it('the falsifier: unitSeconds 2 doses 36 s (over the 30 s round), unitSeconds 1 doses 18 s', () => {
    assert.equal(DEFAULT_PROVE_ROUND_TIMEOUT_MS, 30_000)
    assert.equal(dosedReplayMs(2, 'mysql_sleep'), 36_000)
    assert.ok(dosedReplayMs(2, 'mysql_sleep') > DEFAULT_PROVE_ROUND_TIMEOUT_MS)
    assert.equal(dosedReplayMs(1, 'mysql_sleep'), 18_000)
  })

  it('every timing_dose registry example mints a schedule inside the round clock', () => {
    assert.ok(timingModes.length >= 5, 'every delay mechanism carries a recipe')
    for (const m of timingModes) {
      const unit = /unitSeconds:\s*([0-9.]+)/.exec(m.exampleScript)?.[1]
      assert.ok(unit, `${m.dialectId} recipe names unitSeconds`)
      assert.equal(Number(unit), 1, `${m.dialectId} recipe uses unitSeconds: 1`)
      const ms = dosedReplayMs(Number(unit), m.mode)
      assert.ok(ms < DEFAULT_PROVE_ROUND_TIMEOUT_MS, `${m.dialectId}: ${ms} ms dosed replay`)
    }
  })
})
