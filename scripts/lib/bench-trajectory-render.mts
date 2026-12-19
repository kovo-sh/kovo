import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from '../../src/server/core/scratch/shared-plane-files.ts'
import type { RootWorkerMode } from '../../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { PAIR_ROLES, type PairRole } from './arena-pair-eligibility.mts'
import type { OutcomeFields, ReportKind } from './bench-trajectory-classify.mts'
import { renderDispatchLine, type DispatchSummary } from './bench-trajectory-dispatch.mts'
import {
  bucketOf,
  mergeSdkFriction,
  renderSdkFriction,
  type FrictionBucket,
  type SdkFrictionSummary,
} from './bench-trajectory-friction.mts'
import type { StoredLeadRejections } from './bench-trajectory-kernel-gaps.mts'
import {
  renderProveTransitionsLine,
  type ProveTransitionsDigest,
} from './bench-trajectory-prove-runs.mts'
import {
  buildSettlementCensus,
  SETTLEMENT_SOURCE_KEYS,
  type HostSettlements,
  type SettlementCensus,
  type SettlementTally,
} from './bench-trajectory-settlement.mts'

export const SCHEMA = 'kovo.bench-trajectory-digest/v1'

export type MilestoneKind =
  | 'spawn'
  | 'spawn_refused'
  | 'prove'
  | 'board'
  | 'builtin_refused'
  | 'finish_scan'
  | 'stop'
  | 'failed'

export interface Milestone {
  readonly ts: number | null
  readonly atSec: number | null
  readonly actor: string
  readonly turn: number | null
  readonly kind: MilestoneKind
  readonly code: string | null
  readonly exit: number | null
  readonly worker?: string
  readonly mode?: RootWorkerMode
  readonly oracle?: string | null
  readonly confirmed?: boolean
}

export interface BoardCommandCount {
  readonly subcommand: string
  readonly count: number
  readonly errors: number
}

export interface TrajectoryCounts {
  readonly rootTurns: number
  readonly workerTurns: number
  readonly workers: { readonly total: number; readonly verify: number; readonly audit: number }
  readonly spawnRefused: number
  readonly kovoRunCalls: number
  readonly kovoRunErrors: number
  readonly proveCalls: number
  readonly proveConfirmed: number
  /** `--dry-run` + CLI usage refusals among `proveCalls` (never a host settlement). */
  readonly proveNonSettling: number
  readonly builtinRefused: number
  readonly finishScanCalls: number
  readonly boardCommands: {
    readonly total: number
    readonly errors: number
    readonly bySubcommand: readonly BoardCommandCount[]
  }
}

export interface RunTrajectoryDigest extends OutcomeFields {
  readonly app: string
  readonly runDir: string
  readonly runId: string | null
  readonly runsInDb: number
  readonly pairRole: PairRole
  readonly readError: string | null
  readonly status: string | null
  readonly report: ReportKind | null
  readonly terminalDisposition: string | null
  readonly spentUsd: number | null
  readonly durationSec: number | null
  readonly hostSettlements: HostSettlements | null
  readonly confirmedCount: number | null
  readonly findingsStatus: 'ok' | 'unavailable'
  readonly findingsUnavailableReason: string | null
  readonly topRejectReasons: readonly { readonly reasonCode: string; readonly count: number }[]
  readonly storedLeadRejections: StoredLeadRejections | null
  readonly transcript: {
    readonly status: 'ok' | 'missing' | 'unreadable'
    readonly sessions: number
    readonly rows: number
  }
  /** `null` when the run has no readable durable transcript (unknown, never `0`). */
  readonly trajectory: TrajectoryCounts | null
  /** SDK / builtin friction classes with sample turn ids (`bench-trajectory-friction.mts`); `null` = no transcript. */
  readonly sdkFriction: SdkFrictionSummary | null
  /** Typed builtin dispatch outcomes (`bench-trajectory-dispatch.mts`). */
  readonly dispatch: DispatchSummary
  /** Consecutive same-`(oracle, mode, opKey)` proves from staged `exchanges/p<N>.json` (`bench-trajectory-prove-runs.mts`). */
  readonly proveTransitions: ProveTransitionsDigest
  readonly milestones: readonly Milestone[]
}

export interface TrajectoryOverview {
  readonly schema: typeof SCHEMA
  readonly truncated: boolean
  readonly runCount: number
  readonly pairRoles: Readonly<Record<PairRole, number>>
  readonly findingsUnavailable: number
  readonly hostSummaryMissing: number
  readonly transcriptsMissing: number
  readonly settlementCensus: SettlementCensus
  /** Friction classes over every run with a transcript, plus `failedRuns` (`v9.option7.failed` stop reasons). */
  readonly sdkFriction: SdkFrictionSummary & { readonly failedRuns: FrictionBucket }
  readonly runs: readonly (Omit<RunTrajectoryDigest, 'milestones'> & {
    readonly milestoneCount: number
  })[]
}

export function buildTrajectoryOverview(
  digests: readonly RunTrajectoryDigest[],
  opts: { readonly truncated?: boolean } = {},
): TrajectoryOverview {
  const pairRoles = { [PAIR_ROLES.target]: 0, [PAIR_ROLES.cleanTwin]: 0, [PAIR_ROLES.unknown]: 0 }
  for (const d of digests) pairRoles[d.pairRole] += 1
  return {
    schema: SCHEMA,
    truncated: opts.truncated ?? false,
    runCount: digests.length,
    pairRoles,
    findingsUnavailable: digests.filter(d => d.findingsStatus === 'unavailable').length,
    hostSummaryMissing: digests.filter(d => d.hostSummary === 'missing').length,
    transcriptsMissing: digests.filter(d => d.transcript.status !== 'ok').length,
    settlementCensus: buildSettlementCensus(digests),
    sdkFriction: {
      ...mergeSdkFriction(digests),
      failedRuns: bucketOf(
        digests.flatMap(d =>
          d.outcome === 'failed' ? [{ reason: d.stopReason ?? 'uncoded', sample: d.runDir }] : [],
        ),
      ),
    },
    runs: digests.map(({ milestones, ...rest }) => ({
      ...rest,
      milestoneCount: milestones.length,
    })),
  }
}

const fmt = (v: unknown): string => (v === null || v === undefined ? '-' : String(v))

function milestoneLine(m: Milestone): string {
  const when = `${fmt(m.atSec)}s`
  const who = `${m.actor}${m.turn !== null ? `#${m.turn}` : ''}`
  const exit = m.exit !== null && m.exit !== 0 ? ` exit=${m.exit}` : ''
  switch (m.kind) {
    case 'spawn':
      return `- ${when} ${who} spawn ${m.worker} mode=${m.mode}`
    case 'prove':
      return `- ${when} ${who} prove ${fmt(m.oracle)} -> ${m.confirmed ? 'CONFIRMED' : `rejected:${fmt(m.code)}`}${exit}`
    case 'board':
      return `- ${when} ${who} board ${fmt(m.code)}${exit}`
    case 'finish_scan':
      return `- ${when} ${who} finish_scan ${fmt(m.code)}${exit}`
    case 'stop':
    case 'failed':
      return `- ${when} host ${m.kind} ${fmt(m.code)}`
    case 'spawn_refused':
    case 'builtin_refused':
      return `- ${when} ${who} ${m.kind}${exit}`
  }
}

const tallyLine = (t: SettlementTally): string => `${t.total}/${t.confirmed}c`

function settlementsLine(s: HostSettlements | null): string {
  if (!s) return '-'
  const parts = SETTLEMENT_SOURCE_KEYS.map(k => `${k} ${tallyLine(s.bySource[k])}`)
  return `${s.total} (confirmed ${s.confirmed}; ${parts.join(', ')}) routed ${s.routed}/${s.total}`
}

function runSection(d: RunTrajectoryDigest): string[] {
  const t = d.trajectory
  const lines = [
    `## ${d.runDir} (${d.pairRole})`,
    '',
    `- outcome=${d.outcome} status=${fmt(d.status)} stop=${fmt(d.stopReason)} ` +
      `disposition=${fmt(d.terminalDisposition)} report=${fmt(d.report)} hostSummary=${d.hostSummary} ` +
      `spent=$${fmt(d.spentUsd)} duration=${fmt(d.durationSec)}s` +
      (d.failure
        ? ` error=${fmt(d.failure.errorName)} settlement=${fmt(d.failure.settlement)}`
        : ''),
    `- confirmed=${fmt(d.confirmedCount)} findings=${d.findingsStatus}` +
      `${d.findingsUnavailableReason ? `(${d.findingsUnavailableReason})` : ''} ` +
      `settlements=${settlementsLine(d.hostSettlements)}`,
    `- transcript=${d.transcript.status} sessions=${d.transcript.sessions} rows=${d.transcript.rows}` +
      (d.readError ? ` readError=${d.readError}` : ''),
  ]
  if (t)
    lines.push(
      `- rootTurns=${t.rootTurns} workerTurns=${t.workerTurns} workers=${t.workers.total} ` +
        `(verify ${t.workers.verify} / audit ${t.workers.audit}, refused ${t.spawnRefused})`,
      `- kovo-run=${t.kovoRunCalls} (errors ${t.kovoRunErrors}) prove=${t.proveCalls} ` +
        `(confirmed ${t.proveConfirmed}) builtinRefused=${t.builtinRefused} finish_scan=${t.finishScanCalls}`,
      `- board=${t.boardCommands.total} (errors ${t.boardCommands.errors}): ` +
        (t.boardCommands.bySubcommand
          .map(s => `${s.subcommand}:${s.count}/${s.errors}err`)
          .join(' ') || '-'),
    )
  lines.push(
    renderDispatchLine(d.dispatch),
    renderProveTransitionsLine(d.proveTransitions),
    `- topRejectReasons: ${d.topRejectReasons.map(r => `${r.reasonCode}:${r.count}`).join(' ') || '-'}`,
  )
  if (d.storedLeadRejections)
    lines.push(
      `- Stored rejected leads by status: ${
        Object.entries(d.storedLeadRejections)
          .map(([bucket, count]) => `${bucket}=${count}`)
          .join(' ') || '0'
      }`,
    )
  lines.push(
    '',
    '### Milestones',
    '',
    ...(d.milestones.length ? d.milestones.map(milestoneLine) : ['- none']),
    '',
    ...renderSdkFriction(d.sdkFriction),
  )
  return lines
}

export function renderAppTimeline(app: string, digests: readonly RunTrajectoryDigest[]): string {
  return [
    `# Trajectory timeline: ${app} (${digests.length} run(s), $0 LLM)`,
    '',
    ...digests.flatMap(runSection),
  ].join('\n')
}

export function renderOverviewMarkdown(o: TrajectoryOverview): string {
  const lines = [
    `### Trajectory digest (${o.runCount} runs, $0 LLM)`,
    '',
    '| app | run | role | status | stop | conf | root turns | workers v/a | prove | board err | top reject |',
    '|---|---|---|---|---|---|---|---|---|---|---|',
  ]
  for (const r of o.runs) {
    const t = r.trajectory
    const stop = `${fmt(r.stopReason)}${r.hostSummary === 'missing' ? ' (no host summary)' : ''}`
    const status = r.outcome === 'failed' ? `failed (${fmt(r.status)})` : fmt(r.status)
    const workers = t ? `${t.workers.verify}/${t.workers.audit}` : '-'
    const top = r.topRejectReasons[0]
    lines.push(
      `| ${r.app} | ${r.runDir} | ${r.pairRole} | ${status} | ${stop} | ` +
        `${fmt(r.confirmedCount)} | ${fmt(t?.rootTurns)} | ${workers} | ${fmt(t?.proveCalls)} | ` +
        `${fmt(t?.boardCommands.errors)} | ${top ? `${top.reasonCode}:${top.count}` : '-'} |`,
    )
  }
  const { host, agentProve: a } = o.settlementCensus
  lines.push(
    '',
    `- host settlements (${host.runs} runs): ` +
      SETTLEMENT_SOURCE_KEYS.map(k => `${k} ${tallyLine(host[k])}`).join(', '),
    `- agent --prove (${a.runs} reconciled runs): commands ${a.commands} (confirmed ${a.commandsConfirmed}, ` +
      `non-settling ${a.nonSettlingCommands}) vs ` +
      `agent_prove settlements ${tallyLine(a.settled)}, gap ${a.commandSettlementGap}`,
  )
  const { failedRuns, ...friction } = o.sdkFriction
  lines.push('', ...renderSdkFriction(friction, { failedRuns }))
  if (o.truncated) lines.push('', '- note: discovery truncated (walk depth hit)')
  return lines.join('\n')
}

/** Write `overview.json` + one `<app>-timeline.md` per app label; returns the written file names. */
export function writeDigestOutputs(
  outDir: string,
  overview: TrajectoryOverview,
  digests: readonly RunTrajectoryDigest[],
): string[] {
  mkdirSync(outDir, { recursive: true })
  writeFileAtomic(join(outDir, 'overview.json'), `${JSON.stringify(overview, null, 2)}\n`, 0o600)
  const byApp = new Map<string, RunTrajectoryDigest[]>()
  for (const d of digests) {
    const runs = byApp.get(d.app)
    if (runs) runs.push(d)
    else byApp.set(d.app, [d])
  }
  const written = ['overview.json']
  for (const [app, runs] of [...byApp.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const name = `${app}-timeline.md`
    writeFileAtomic(join(outDir, name), `${renderAppTimeline(app, runs)}\n`, 0o600)
    written.push(name)
  }
  return written
}
