/**
 * Settlement tallies + the reconciled settlement census of `scripts/bench-trajectory-digest.mts` (pure).
 *
 * `agentProve.commandSettlementGap` tracks REAL unsettled proof attempts: transcript `kovo-run --prove` commands
 * minus those that can never reach a host settlement (`--dry-run` static preflights and CLI usage refusals, the
 * classifier's `settles: false`) minus host `agent_prove` settlements.
 */
import {
  VERIFY_SETTLEMENT_SOURCES,
  type VerifySettlementSource,
} from '../../src/server/engine/coding-swarm/swarm-floor.ts'

/** Host verdict counts over `v9.option7.verify_result` rows. */
export interface SettlementTally {
  readonly total: number
  readonly confirmed: number
  readonly rejected: number
}
export type SettlementSourceKey = VerifySettlementSource | 'untagged'
export const SETTLEMENT_SOURCE_KEYS: readonly SettlementSourceKey[] = [
  ...VERIFY_SETTLEMENT_SOURCES,
  'untagged',
]
export type MutableTally = { -readonly [K in keyof SettlementTally]: number }
export const tallies = (): Record<SettlementSourceKey, MutableTally> =>
  Object.fromEntries(
    SETTLEMENT_SOURCE_KEYS.map(k => [k, { total: 0, confirmed: 0, rejected: 0 }]),
  ) as Record<SettlementSourceKey, MutableTally>

export interface HostSettlements extends SettlementTally {
  /** Per settlement `source` tag; `untagged` = rows written before the tag (never inferred). */
  readonly bySource: Readonly<Record<SettlementSourceKey, SettlementTally>>
  /** Rows carrying the host's sealed target route (`targetMethod` + `targetPath`, `seam-verdict-target-route.ts`). */
  readonly routed: number
}

/** Whether a `v9.option7.verify_result` detail carries its target-route attribution. */
export const isRoutedSettlement = (detail: Readonly<Record<string, unknown>>): boolean =>
  typeof detail.targetMethod === 'string' && typeof detail.targetPath === 'string'

/** The digest fields the census reads (a `RunTrajectoryDigest` satisfies it). */
export interface SettlementCensusInput {
  readonly hostSettlements: HostSettlements | null
  readonly transcript: { readonly status: string }
  readonly trajectory: {
    readonly proveCalls: number
    readonly proveConfirmed: number
    readonly proveNonSettling: number
  } | null
}

/**
 * Reconciled settlement denominators. `host` sums every run with readable host settlements per `source`: agent
 * proof scripts and `untagged` rows (written before the tag, or by a retired source such as the pre-LLM floor). `agentProve` compares
 * transcript `kovo-run --prove` commands with host `agent_prove` settlements over the reconciled runs only (readable
 * transcript + host settlements + zero untagged rows), so a retired source's rejections never enter the agent's denominator.
 */
export interface SettlementCensus {
  readonly host: { readonly runs: number } & Readonly<Record<SettlementSourceKey, SettlementTally>>
  readonly agentProve: {
    readonly runs: number
    readonly commands: number
    readonly commandsConfirmed: number
    /** `--dry-run` + CLI usage refusals among `commands`: never a host settlement by construction. */
    readonly nonSettlingCommands: number
    readonly settled: SettlementTally
    /** `commands - nonSettlingCommands - settled.total`: >0 = attempts with no host verdict; <0 = untranscribed. */
    readonly commandSettlementGap: number
  }
}

export function buildSettlementCensus(digests: readonly SettlementCensusInput[]): SettlementCensus {
  const host = tallies()
  const agent = {
    runs: 0,
    commands: 0,
    commandsConfirmed: 0,
    nonSettlingCommands: 0,
    settled: { total: 0, confirmed: 0, rejected: 0 },
  }
  const add = (into: MutableTally, t: SettlementTally): void => {
    into.total += t.total
    into.confirmed += t.confirmed
    into.rejected += t.rejected
  }
  let hostRuns = 0
  for (const d of digests) {
    const s = d.hostSettlements
    if (!s) continue
    hostRuns += 1
    for (const k of SETTLEMENT_SOURCE_KEYS) add(host[k], s.bySource[k])
    if (!d.trajectory || d.transcript.status !== 'ok' || s.bySource.untagged.total > 0) continue
    agent.runs += 1
    agent.commands += d.trajectory.proveCalls
    agent.commandsConfirmed += d.trajectory.proveConfirmed
    agent.nonSettlingCommands += d.trajectory.proveNonSettling
    add(agent.settled, s.bySource.agent_prove)
  }
  const gap = agent.commands - agent.nonSettlingCommands - agent.settled.total
  return { host: { runs: hostRuns, ...host }, agentProve: { ...agent, commandSettlementGap: gap } }
}
