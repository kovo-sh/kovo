/**
 * Authoritative worker-gate phase parsing + classification for kovo-dispatch merge-failure auto-repair.
 *
 * `parseFailedPhases` is the ONE `worker-gate: FAILED_PHASES=` parser (greening's `parseGateFailures`
 * builds on it): the last FAILED_PHASES line names the FAIL phases, and the first `ABORTED_PHASES=` /
 * `INFRA_PHASES=` lines after it the collateral ones; `-- <STATUS> <label> (last N log lines)` headers carry their
 * tails; `== phase summary` rows / tail headers carry FAIL / ABORTED / KILLED.
 * `classifyGatePhases` decides the bounce reason from those phases only, so a PASSING check that merely
 * prints a tool name (`oxfmt-changed: ...: OK`) never classifies the failure. Phases the gate's fail-fast
 * only ABORTED / KILLED (and INFRA lane faults) are collateral: never the reason while a real FAIL phase exists.
 * `kernel-review` is only ever returned for a branch whose own diff touches a kernel-manifest file
 * (`KernelScope`); a pre-enqueue bounce is classified from its structured reason (`preEnqueueVerdict`).
 *
 * CLI `static-rc <rc>...` is worker-gate.sh's static-lane rc classifier (one status per line), graded through the
 * static checks' declared exit contract (`STATIC_CHECK_EXITS` via `gateVerdict`): PASS (0) / FAIL (1, a branch
 * verdict), INFRA (every exit outside the contract: 2 usage / a top-level catch, 75, 126 / 127 spawn, 124 timeout,
 * > 128 signal, or `CRASHED`: the lane died without any rc), ABORTED (killed by fail-fast after another failure;
 * secondary).
 *
 * CLI `phase-rc <rc>...` is worker-gate.sh's `phase_status` classifier for its phase commands (typecheck, unwired,
 * fast tests, slice, full), graded through `GATE_PHASE_EXITS`: there 2 is a FAIL on the tree (tsc --noEmit exits 2 on
 * diagnostics; run_typecheck_incremental fails closed with 2), never the static checks' usage INFRA.
 */
import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  STATIC_CHECK_EXITS,
  type VerdictExits,
  foldInfraVerdict,
  gateVerdict,
  verdictExits,
} from './merge-infra-verdict.mts'

export type GatePhaseStatus = 'FAIL' | 'ABORTED' | 'KILLED' | 'INFRA'
export interface GatePhase {
  label: string
  status: GatePhaseStatus
  tail: string[]
}
export interface GateVerdict {
  repairable: boolean
  reason: string
}
/** Whether the bounced branch's own diff touches a kernel-manifest file (unknown => true, fail closed). */
export interface KernelScope {
  touchesKernel: boolean
}

const FAILED_PHASES_RE = /^worker-gate: FAILED_PHASES=(.*)$/gm
/** worker-gate.sh `phase_summary`: the collateral phase lines printed right after FAILED_PHASES=. */
const COLLATERAL_PHASES_RE = /^worker-gate: (ABORTED|INFRA)_PHASES=(.*)$/gm
const TAIL_HEAD_RE = /^-- (FAIL|ABORTED|KILLED|INFRA) (.+) \(last \d+ log lines\)\s*$/
/** `== phase summary` row (`  <STATUS> <secs>s  <label>`): the status of a phase that printed no tail. */
const STATUS_ROW_RE = /^ {2}(FAIL|ABORTED|KILLED|INFRA) +(?:[\d.]+|-)s {2}(.+)$/
const TAIL_LINE_RE = /^ {3}\| ?(.*)$/

const INVENTORY_ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g

/**
 * The log minus whole-run inventory lines (`GATE_FILE_MS` / `GATE_FILE_CPU_MS` / `GATE_TIMING`, and the per-file
 * manifest `GATE_FILE_PLAN` / `GATE_FILE_VERDICT`): they name every test that was planned or RAN (so they match any test
 * file) and a single line can run to hundreds of KB, so excerpts and briefs drop them.
 */
export function withoutInventoryLines(text: string): string {
  return text
    .split('\n')
    .filter(
      l =>
        !/^\s*(?:GATE_FILE_(?:CPU_MS|MS|PLAN|VERDICT)|GATE_TIMING)\b/.test(
          l.replace(INVENTORY_ANSI_RE, ''),
        ),
    )
    .join('\n')
}

const splitLabels = (list: string) =>
  list
    .split(';')
    .map(l => l.trim())
    .filter(Boolean)

/**
 * worker-gate output -> failing phases: the last FAILED_PHASES line (status FAIL when unknown) plus the first
 * ABORTED_PHASES / INFRA_PHASES line after it (status ABORTED / INFRA when unknown).
 */
export function parseFailedPhases(text: unknown): GatePhase[] {
  const s = String(text ?? '')
  const last = [...s.matchAll(FAILED_PHASES_RE)].at(-1)
  if (!last) return []
  const defaults = new Map<string, GatePhaseStatus>(splitLabels(last[1]).map(l => [l, 'FAIL']))
  const after = s.slice((last.index ?? 0) + last[0].length)
  for (const kind of ['ABORTED', 'INFRA'] as const) {
    const line = [...after.matchAll(COLLATERAL_PHASES_RE)].find(m => m[1] === kind)
    for (const l of splitLabels(line?.[2] ?? '')) if (!defaults.has(l)) defaults.set(l, kind)
  }
  const tails = new Map<string, string[]>()
  const statuses = new Map<string, GatePhaseStatus>()
  let current: string | null = null
  for (const line of s.split('\n')) {
    const head = TAIL_HEAD_RE.exec(line)
    const body = TAIL_LINE_RE.exec(line)
    const row = STATUS_ROW_RE.exec(line)
    if (row) statuses.set(row[2].trim(), row[1] as GatePhaseStatus)
    if (head) statuses.set((current = head[2].trim()), head[1] as GatePhaseStatus)
    else if (current && body) tails.set(current, [...(tails.get(current) ?? []), body[1]])
    else current = null
  }
  return [...defaults].map(([label, fallback]) => ({
    label,
    status: statuses.get(label) ?? fallback,
    tail: tails.get(label) ?? [],
  }))
}

/** Reason of a formatting-only bounce: the one reason auto-repair fixes deterministically ($0, no LLM). */
export const FORMAT_REASON = 'oxfmt'
const STATIC_OTHER = 'static-other'
export const KERNEL_REVIEW = 'kernel-review'

/** worker-gate.sh `phase_record` labels -> reason; any other phase is `static-other`. */
const PHASE_REASONS: ReadonlyArray<readonly [string, RegExp]> = [
  [KERNEL_REVIEW, /^static: confirmation-kernel review$/],
  [FORMAT_REASON, /^static: (?:oxfmt changed-files format gate|Markdown formatting)$/],
  ['tsc', /^typecheck$/],
  ['unwired', /^unwired-export ratchet$/],
  ['architecture-ratchets', /^static: architecture anti-entropy ratchets\b/],
  ['fast-test', /^fast behavioral suites\b/],
]
/** Most actionable first; formatting last, so a mixed bounce never takes the format-only path. */
const REASON_ORDER = [
  KERNEL_REVIEW,
  'tsc',
  'unwired',
  'fast-test',
  'architecture-ratchets',
  STATIC_OTHER,
  FORMAT_REASON,
]
const COLLATERAL: ReadonlySet<GatePhaseStatus> = new Set(['ABORTED', 'KILLED', 'INFRA'])

/** Root-cause failing phases with their reason (every phase when all of them are collateral). */
function rootCausePhases(text: unknown, scope: KernelScope): Array<GatePhase & { reason: string }> {
  const all = parseFailedPhases(text).map(p => {
    const reason = PHASE_REASONS.find(([, re]) => re.test(p.label))?.[0] ?? STATIC_OTHER
    // A non-kernel branch cannot owe R3-05 review: that phase is a generic static failure for it.
    return {
      ...p,
      reason: reason === KERNEL_REVIEW && !scope.touchesKernel ? STATIC_OTHER : reason,
    }
  })
  const root = all.filter(p => !COLLATERAL.has(p.status))
  return root.length ? root : all
}

/**
 * `{ repairable, reason }` from the FAILED_PHASES line, or `null` when the log has none (no gate ran).
 * `reason === FORMAT_REASON` iff every root-cause phase is `static: oxfmt` / `static: Markdown formatting`.
 */
export function classifyGatePhases(text: unknown, scope: KernelScope): GateVerdict | null {
  const reasons = new Set(rootCausePhases(text, scope).map(p => p.reason))
  const reason = REASON_ORDER.find(r => reasons.has(r))
  return reason ? { repairable: reason !== KERNEL_REVIEW, reason } : null
}

/** Repair-prompt section: each root-cause phase (`<STATUS> <label>`) followed by its captured log tail. */
export function formatGatePhaseTails(text: unknown): string {
  return rootCausePhases(text, { touchesKernel: true })
    .flatMap(p => [`${p.status} ${p.label}`, ...p.tail.map(l => `  | ${l}`)])
    .join('\n')
}

/** Structured pre-enqueue reasons (`PreEnqueueResult.reason`) -> their repair reason; each is mechanical. */
const PRE_ENQUEUE_REASONS: ReadonlyMap<string, string> = new Map([
  ['tsc', 'tsc'],
  ['fast-test', 'fast-test'],
  ['conflict', 'conflict'],
  // The gate's commit-message static phases: a `static-other` gate bounce (a message rewrite).
  ['contract-change', STATIC_OTHER],
  ['verdict-flip', STATIC_OTHER],
  // worker-gate.sh's static ratchets on the merged tree (scripts/lib/pre-enqueue-static-ratchets.mts).
  ['unwired', 'unwired'],
  ['static', STATIC_OTHER],
])

/**
 * Verdict of a pre-enqueue bounce from its structured `PreEnqueueResult.reason`, never from its text (a
 * failing test's tail may print any gate-shaped line). An off-contract reason is not repairable.
 */
export function preEnqueueVerdict(reason: unknown): GateVerdict {
  const r = typeof reason === 'string' ? PRE_ENQUEUE_REASONS.get(reason) : undefined
  return r ? { repairable: true, reason: r } : { repairable: false, reason: 'unknown' }
}

type LaneStatus = 'PASS' | 'FAIL' | 'INFRA' | 'ABORTED'

/**
 * A worker-gate phase command's exit contract (`phase_status`): 0 PASS; 1 and 2 FAIL on the tree. tsc --noEmit
 * --incremental exits 2 (DiagnosticsPresent_OutputsGenerated) on type errors and incremental-tsc.mts passes it through;
 * run_typecheck_incremental's fail-closed missing-helper path returns 2. Faults (75, 124, 126 / 127, > 128) stay INFRA.
 */
export const GATE_PHASE_EXITS = verdictExits({ 0: 'pass', 1: 'fail', 2: 'fail' })

/** One worker-gate rc token (`<n>` | `ABORTED` | `CRASHED`) -> its status under `exits`. */
function laneStatus(
  token: string,
  label: string,
  exits: VerdictExits<'pass' | 'fail'>,
): LaneStatus {
  if (token === 'ABORTED') return 'ABORTED'
  if (token === 'CRASHED') return 'INFRA'
  if (!/^\d+$/.test(token))
    throw new Error(`merge-gate-phases ${label}: not an rc token: ${JSON.stringify(token)}`)
  const verdict = gateVerdict(Number(token), label, exits)
  return foldInfraVerdict<'pass' | 'fail', LaneStatus>(verdict, {
    conclusive: v => (v === 'pass' ? 'PASS' : 'FAIL'),
    inconclusive: () => 'INFRA',
  })
}

/** CLI subcommand -> the exit contract it grades (static lanes: 2 is a usage INFRA; phases: 2 is a FAIL). */
const RC_CONTRACTS: ReadonlyMap<string, VerdictExits<'pass' | 'fail'>> = new Map([
  ['static-rc', STATIC_CHECK_EXITS],
  ['phase-rc', GATE_PHASE_EXITS],
])

/** realpath: fixture checkouts symlink this file, and import.meta.url is always the resolved path. */
function invokedAsCli(argv1: string | undefined): boolean {
  if (!argv1) return false
  try {
    return import.meta.url === pathToFileURL(realpathSync(resolve(argv1))).href
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false // `node -e ... <arg>` importers
    throw err
  }
}

if (invokedAsCli(process.argv[1])) {
  const [cmd, ...tokens] = process.argv.slice(2)
  const exits = cmd === undefined ? undefined : RC_CONTRACTS.get(cmd)
  if (cmd === undefined || exits === undefined) {
    process.stderr.write(
      'usage: merge-gate-phases.mts static-rc|phase-rc <rc|ABORTED|CRASHED>...\n',
    )
    process.exitCode = 2
  } else {
    process.stdout.write(tokens.map(t => `${laneStatus(t, cmd, exits)}\n`).join(''))
  }
}
