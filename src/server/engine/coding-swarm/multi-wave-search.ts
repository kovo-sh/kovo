/**
 * KOVO-NEXT-P3 uncaged outer multi-wave search. A Root wave ends on its accepted `finish_scan` (never refused, never
 * held by this module); when the run still has budget and window, the residual frontier is non-empty and the wave
 * just finished resolved something, the host opens the next outer wave `coordinator.w<n+1>`: a fresh Root session
 * (byte-identical run-constant system prompt, its own workspace) over the SAME run objects — the one `SwarmBoard`,
 * the one `SwarmRouteLedger`, the sealed receipt capsules under `/kovo-shared/receipts` and the `RootOrchestrator`.
 *
 * The wave's opening turn carries ONE raw-fact reflection (`renderWaveHandoff`): the accepted disposition, the
 * residual frontier and the proof-proximity radar facts. It is informational only: the next wave may `finish_scan`
 * on its first turn.
 *
 * No wave count, turn or phase cap: the search ends only on the run's own stop (budget / window / abort), an empty
 * residual frontier, a Root exit without an accepted finish, or the progress invariant (`waveProgressed`): wave 1's
 * non-empty residual frontier is work it discovered or left open for wave 2; a later wave gets a successor only when
 * it added a confirmation, shrank the residual frontier or surfaced new unproved live-2xx ops (a rejected prove is
 * activity, not progress: counting it would relaunch waves until the run's own stop).
 */
import type { TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProofProximityFacts } from './proof-proximity.ts'
import { unprobedWriteRoutesOf, type RouteCoverageFacts } from './root-finish-telemetry.ts'
import { assertNever } from './seam-contracts.ts'
import type { MinimalWorkerStopReason } from './worker-loop.ts'

/** The residual frontier at a wave boundary (complete counts over the host ledgers). */
export interface ResidualFrontier {
  readonly tier0Open: number
  readonly unprovedLive2xxOps: number
  readonly unprobedWriteRoutes: number
}

const residualTotal = (r: ResidualFrontier): number =>
  r.tier0Open + r.unprovedLive2xxOps + r.unprobedWriteRoutes

/** The residual frontier over the route ledger's coverage and the tier-0 obligations still open. */
export function residualFrontierOf(
  routes: RouteCoverageFacts,
  tier0Open: number,
): ResidualFrontier {
  return {
    tier0Open,
    unprovedLive2xxOps: routes.unprovedLive2xxOps.length,
    unprobedWriteRoutes: unprobedWriteRoutesOf(routes).length,
  }
}

/** Run state at a wave boundary, read from the shared orchestrator. */
export interface WaveSnapshot {
  readonly residual: ResidualFrontier
  /** Board confirmations so far (distinct receipts). */
  readonly confirmed: number
  /** USD budget left (`null`: unbounded budget). */
  readonly budgetLeftUsd: number | null
  /** Seconds to the deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
  readonly proximity: ProofProximityFacts
}

/** Why the outer search stops after a wave. */
export type WaveSettleReason =
  | 'not_finished'
  | 'run_stopped'
  | 'budget_spent'
  | 'window_spent'
  | 'frontier_empty'
  | 'no_progress'

export type WaveDecision =
  | { readonly kind: 'launch'; readonly wave: number; readonly workerId: string }
  | { readonly kind: 'settle'; readonly reason: WaveSettleReason }

/** The outer wave's worker / conversation id: wave 1 is the Root itself, later waves `<root>.w<n>`. */
export const waveWorkerId = (rootId: string, wave: number): string =>
  wave === 1 ? rootId : `${rootId}.w${wave}`

/**
 * Did wave `finishedWave` progress? Wave 1 opens before any exploration, so its non-empty residual frontier (checked
 * by the caller) is progress. A later wave progressed iff it added a confirmation, shrank the residual frontier, or
 * surfaced new unproved live-2xx ops.
 */
function waveProgressed(finishedWave: number, start: WaveSnapshot, end: WaveSnapshot): boolean {
  if (finishedWave === 1) return residualTotal(end.residual) > 0
  return (
    end.confirmed > start.confirmed ||
    residualTotal(end.residual) < residualTotal(start.residual) ||
    end.residual.unprovedLive2xxOps > start.residual.unprovedLive2xxOps
  )
}

/** Pure next-wave decision at the end of wave `finishedWave` (its `start` and `end` snapshots). */
export function nextWaveDecision(i: {
  readonly rootId: string
  readonly finishedWave: number
  readonly accepted: boolean
  readonly runOpen: boolean
  readonly start: WaveSnapshot
  readonly end: WaveSnapshot
}): WaveDecision {
  const { end, start } = i
  const settle = (reason: WaveSettleReason): WaveDecision => ({ kind: 'settle', reason })
  if (!i.accepted) return settle('not_finished')
  if (!i.runOpen) return settle('run_stopped')
  if (end.budgetLeftUsd !== null && !(end.budgetLeftUsd > 0)) return settle('budget_spent')
  if (end.secondsLeft !== null && !(end.secondsLeft > 0)) return settle('window_spent')
  if (residualTotal(end.residual) === 0) return settle('frontier_empty')
  if (!waveProgressed(i.finishedWave, start, end)) return settle('no_progress')
  const wave = i.finishedWave + 1
  return { kind: 'launch', wave, workerId: waveWorkerId(i.rootId, wave) }
}

/** The previous wave's accepted finish (the reflection names it verbatim). */
export interface AcceptedFinish {
  readonly disposition: TerminalDisposition
  readonly summary: string
}

/** The single-turn raw-fact reflection opening wave `wave` (appended after the run-constant Root brief). */
export function renderWaveHandoff(i: {
  readonly wave: number
  readonly workerId: string
  readonly finish: AcceptedFinish
  readonly end: WaveSnapshot
  readonly finishFactsFile: string | null
}): string {
  const { residual, proximity } = i.end
  const top = proximity.topUcb
  const footholds = proximity.footholds.filter(r => r.kind === 'unproved_2xx').map(r => r.op)
  return [
    `[host facts] outer wave ${i.wave} (${i.workerId}): wave ${i.wave - 1} finish_scan accepted ` +
      `(disposition=${i.finish.disposition}) with runway left; the board, route ledger and receipt capsules ` +
      '(/kovo-shared/receipts) carry over unchanged.',
    `[host facts] residual frontier: tier0_open=${residual.tier0Open} unproved_2xx_ops=${residual.unprovedLive2xxOps} ` +
      `unprobed_write_routes=${residual.unprobedWriteRoutes} confirmed=${i.end.confirmed} ${proximity.facts}` +
      (top === null ? '' : ` top_ucb=${top.op} v_qed=${top.vQed} ucb=${top.ucb.toFixed(2)}`),
    footholds.length === 0 ? '' : `[host facts] unescalated footholds: ${footholds.join(', ')}`,
    i.finishFactsFile === null ? '' : `[host facts] finish_facts=${i.finishFactsFile}`,
    `Previous wave summary: ${i.finish.summary}`,
  ]
    .filter(Boolean)
    .join('\n')
}

/** The run objects the outer search reads and re-arms (the `RootOrchestrator` implements it). */
export interface OuterWaveHost {
  /** The accepted finish of the current wave (`null`: the wave's Root exited without one). */
  acceptedFinish(): AcceptedFinish | null
  waveSnapshot(): WaveSnapshot
  /** Path of the latest `finish-facts.json` spill (`null`: none). */
  finishFactsFile(): string | null
  /** Re-arm `finish_scan` for the next wave (the previous accepted finish stays the run's fallback disposition). */
  openNextWave(): void
}

export interface OuterWaveOptions {
  readonly rootId: string
  /** The run-constant Root brief (every wave's opening turn carries it verbatim). */
  readonly brief: string
  readonly host: OuterWaveHost
  /** The run stop gate still admits work (no budget / deadline / abort stop). */
  readonly runOpen: () => boolean
  /** Run ONE Root session to its exit. */
  readonly runWave: (w: {
    readonly wave: number
    readonly workerId: string
    readonly brief: string
  }) => Promise<MinimalWorkerStopReason>
  readonly counter: (name: string, delta?: number) => void
}

/** How the outer search ended: the last wave's Root exit, the waves run and the settle reason. */
export interface OuterWaveOutcome {
  readonly rootExit: MinimalWorkerStopReason
  readonly waves: number
  readonly settled: WaveSettleReason
}

/** Run wave 1, then every outer wave `nextWaveDecision` launches (sequential: one Root session at a time). */
export async function runOuterWaves(o: OuterWaveOptions): Promise<OuterWaveOutcome> {
  let wave = 1
  let workerId = waveWorkerId(o.rootId, wave)
  let brief = o.brief
  for (;;) {
    const start = o.host.waveSnapshot()
    const rootExit = await o.runWave({ wave, workerId, brief })
    const finish = o.host.acceptedFinish()
    const end = o.host.waveSnapshot()
    const decision = nextWaveDecision({
      rootId: o.rootId,
      finishedWave: wave,
      accepted: finish !== null,
      runOpen: o.runOpen(),
      start,
      end,
    })
    switch (decision.kind) {
      case 'settle':
        o.counter(`root.wave.settled_${decision.reason}`)
        return { rootExit, waves: wave, settled: decision.reason }
      case 'launch': {
        if (finish === null)
          throw new Error('runOuterWaves: launch decided without an accepted finish')
        o.counter('root.wave.launched')
        const handoff = renderWaveHandoff({
          wave: decision.wave,
          workerId: decision.workerId,
          finish,
          end,
          finishFactsFile: o.host.finishFactsFile(),
        })
        o.host.openNextWave()
        wave = decision.wave
        workerId = decision.workerId
        brief = `${o.brief}\n\n${handoff}`
        break
      }
      default:
        return assertNever(decision, 'WaveDecision')
    }
  }
}
