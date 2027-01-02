#!/usr/bin/env node
/**
 * recall-cliff-autopsy-to-backlog (SPEED-PROCESS-NEXT: d, `$0`, deterministic): turns the latest recall-flywheel
 * cycle's top non-kernel recall cliffs into lint-clean, lease-checked `priority=p0` worker briefs on coord-backlog
 * (`track=recall` Lane 0, drained by scripts/coord-backlog-drainer.mts).
 *
 * One path: scripts/recall-cliff-detector.mts stays the only cliff -> backlog-row producer (`--enqueue-cliffs` files
 * one row per cliff, `ref: recall-cliff:<mode>`, leased to the stage's owning shared primitive). This script reads
 * the detector's blind snapshot (`<state>/recall-funnel-latest.json`, the detector's own decoder), joins each ranked
 * cliff to that row for its lease, and upserts the same coord-backlog dedup key (track, files, ref) with a generated
 * brief: the row converges (escalated to p0, `briefPath` attached), never duplicated.
 *
 * Per cliff, in snapshot rank order (first refusal wins):
 *   unblind_mode          mode is not `<stage>` / `<stage>:<lattice-registered snake_case code>` (never echoed)
 *   no_detector_row       no open/claimed `recall-cliff:<mode>` row (the detector ran without --enqueue-cliffs)
 *   ambiguous_lease       more than one live row names the cliff
 *   kernel_or_human_gate  lease touches src/server/kernel/**, src/server/proof-kernel/**, a scripts/kernel-manifest.json
 *                         file, or a human-only-decisions.md #2/#3 boundary (.agents/**, run-safety budgets): those
 *                         stay with coordinator / human review
 *   duplicate_signature   the cliff signature is in `<state>/cliff-to-pr-state.json` or its row already has a brief
 *   in_flight             the row is claimed by a running stream
 *   cycle_cap             `--max-briefs-per-cycle` (operator budget, default 2) already spent this cycle
 *   brief_lint_failed     the brief fails scripts/check-worker-brief.mjs (fail closed: nothing written; exit 1)
 *
 * Blindness: the snapshot carries aggregate counts and blind modes only; output, briefs and state carry modes,
 * stages, counts, backlog ids and lease paths, never a target label, route, run id or fixture bug id.
 * Writes (briefs under `~/.cache/kovo/auto-cliff-briefs/`, state, backlog) are 0600 and happen under the backlog lock.
 *
 *   node scripts/recall-cliff-autopsy-to-backlog.mts [--snapshot <path>] [--max-briefs-per-cycle <n>] [--dry-run] [--json]
 *
 * Exit: 0 ok (including refusals), 1 brief lint failure / unreadable snapshot or state, 2 usage.
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { isClassifiedRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { RECALL_TRACK } from './coord-backlog.mts'
import {
  addItem,
  defaultBacklogPath,
  mutateBacklog,
  readBacklog,
  validateInput,
  writeFileAtomic,
} from './lib/coord-backlog.mts'
import type { AddAction, BacklogItem } from './lib/coord-backlog.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { generatedRawFactsLine } from './lib/raw-facts-justification.mts'
import { RECALL_FUNNEL_SNAPSHOT, readRecallFunnelSnapshot } from './recall-cliff-detector.mts'
import type { RecallFunnelSnapshot } from './recall-cliff-detector.mts'
import { WORKER_SELF_CHECK_VERIFICATION_LINE } from './lib/worker-self-check-contract.mts'

const { lintDispatchJobs } = (await import(
  new URL('./check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: { isClaudeJob: () => boolean; readFile: (path: string) => string },
  ): {
    jobs: {
      status: 'pass' | 'allowed' | 'fail' | 'unreadable'
      findings?: { id: string; line: number }[]
    }[]
  }
}
const { loadKernelManifest } = (await import(
  new URL('./lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as { loadKernelManifest(root: string): Set<string> }

const REPO_DIR = dirname(import.meta.dirname)
const STATE_FILE = 'cliff-to-pr-state.json'
const STATE_SCHEMA = 'kovo.cliff-to-pr-state/v1'
const OUTPUT_SCHEMA = 'kovo.cliff-to-pr/v1'
const SOURCE = 'recall-flywheel'
const REF_PREFIX = 'recall-cliff:'
const EXIT_LINT = 1
const EXIT_USAGE = 2
const KERNEL_DIRS: readonly string[] = ['src/server/kernel/', 'src/server/proof-kernel/']
/** human-only-decisions.md #2 (Harness Design Laws / agent docs) and #3 (registered budget ceilings). */
const HUMAN_GATED: readonly string[] = [
  '.agents/',
  'src/server/run-safety-budgets.ts',
  'src/server/core/budgets/',
]
const CODED_STAGES: ReadonlySet<string> = new Set(['wrong_oracle', 'right_oracle_rejected'])
const SNAKE_CODE = /^[a-z0-9]+(?:_[a-z0-9]+)*$/

type Cliff = RecallFunnelSnapshot['cliffs'][number]
type SkipReason =
  | 'unblind_mode'
  | 'no_detector_row'
  | 'ambiguous_lease'
  | 'kernel_or_human_gate'
  | 'duplicate_signature'
  | 'in_flight'
  | 'cycle_cap'
  | 'brief_lint_failed'
type Outcome =
  | {
      kind: 'queued'
      rank: number
      signature: string
      mode: string
      itemId: string
      action: AddAction | 'would_queue'
      briefPath: string
      files: string[]
    }
  | {
      kind: 'skipped'
      rank: number
      reason: SkipReason
      /** null for unblind_mode: a mode that failed the blind grammar is never echoed (nor its hash). */
      signature: string | null
      mode: string | null
      files: string[]
      detail: string | null
    }
type CycleStatus = 'ok' | 'absent' | 'truncated'
interface QueuedRecord {
  itemId: string
  briefPath: string
  queuedAt: string
}
interface CliffToPrState {
  schema: typeof STATE_SCHEMA
  queued: Record<string, QueuedRecord>
}
interface PlannedBrief {
  item: BacklogItem
  cliff: Cliff
  path: string
  text: string
  signature: string
}
interface Options {
  snapshot: string
  maxBriefs: number
  dryRun: boolean
  json: boolean
}

class UsageError extends Error {}
const usage = (msg: string): never => {
  throw new UsageError(msg)
}
function assertNever(x: never): never {
  throw new Error(`recall-cliff-autopsy-to-backlog: unhandled variant ${JSON.stringify(x)}`)
}
const sha16 = (text: string) => createHash('sha256').update(text).digest('hex').slice(0, 16)
const pct = (share: number) => `${(share * 100).toFixed(1)}%`
const under = (file: string, prefix: string) =>
  prefix.endsWith('/') ? file.startsWith(prefix) : file === prefix

const USAGE = `usage: node scripts/recall-cliff-autopsy-to-backlog.mts [--snapshot <path>] [--max-briefs-per-cycle <n>] [--dry-run] [--json]
  Reads <state>/${RECALL_FUNNEL_SNAPSHOT} (scripts/recall-cliff-detector.mts) and upserts lint-clean p0 briefs for at most
  <n> (default 2) non-kernel recall cliffs onto the detector's coord-backlog rows. --dry-run writes nothing.`

function parseOptions(argv: readonly string[], env: NodeJS.ProcessEnv): Options | 'help' {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      snapshot: { type: 'string' },
      // Operator per-cycle budget approved in SPEED-PROCESS-NEXT: d (default 2); overflow is reported as cycle_cap.
      'max-briefs-per-cycle': { type: 'string', default: '2' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) return 'help'
  const max = Number(values['max-briefs-per-cycle'])
  if (!Number.isInteger(max) || max < 1) usage('--max-briefs-per-cycle must be a positive integer')
  return {
    snapshot: resolve(values.snapshot ?? join(resolveKovoStateDir(env), RECALL_FUNNEL_SNAPSHOT)),
    maxBriefs: max,
    dryRun: values['dry-run'] === true,
    json: values.json === true,
  }
}

/** The detector's blind vocabulary: `<stage>` or `<coded stage>:<lattice-registered snake_case code>`. */
function isBlindMode(c: Cliff): boolean {
  if (c.stage === 'sealed_oracle_withheld') return false
  const [stage, code, ...rest] = c.mode.split(':')
  if (stage !== c.stage || rest.length > 0) return false
  if (code === undefined) return true
  return (
    CODED_STAGES.has(stage) &&
    SNAKE_CODE.test(code) &&
    (code === 'unregistered' || isClassifiedRejectCode(code))
  )
}

function gatedFiles(files: readonly string[], kernelManifest: ReadonlySet<string>): string[] {
  return files.filter(
    f =>
      kernelManifest.has(f) ||
      KERNEL_DIRS.some(d => under(f, d)) ||
      HUMAN_GATED.some(d => under(f, d)),
  )
}

function readState(file: string): CliffToPrState {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT')
      return { schema: STATE_SCHEMA, queued: {} }
    throw err
  }
  const raw: unknown = JSON.parse(text)
  const bad = (why: string): never => {
    throw new Error(`${file}: ${why}`)
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return bad('not an object')
  const o = raw as Record<string, unknown>
  if (o.schema !== STATE_SCHEMA) return bad(`not a ${STATE_SCHEMA} state file`)
  const q = o.queued
  if (typeof q !== 'object' || q === null || Array.isArray(q))
    return bad('queued must be an object')
  const queued: Record<string, QueuedRecord> = {}
  for (const [sig, rec] of Object.entries(q)) {
    const r = typeof rec === 'object' && rec !== null ? (rec as Record<string, unknown>) : {}
    const { itemId, briefPath, queuedAt } = r
    if (typeof itemId !== 'string' || typeof briefPath !== 'string' || typeof queuedAt !== 'string')
      bad(`queued.${sig} must carry string itemId, briefPath and queuedAt`)
    queued[sig] = {
      itemId: String(itemId),
      briefPath: String(briefPath),
      queuedAt: String(queuedAt),
    }
  }
  return { schema: STATE_SCHEMA, queued }
}

function stageGuidance(stage: Exclude<Cliff['stage'], 'sealed_oracle_withheld'>): string {
  switch (stage) {
    case 'seeder_refused':
      return 'Stage 0: fixture seeding refused the cell, so no bug in it was ever scorable.'
    case 'unreachable':
      return 'Stage 1 (hop 1/2): no 2xx exchange reached the app; fix surface/protocol capture and host coverage.'
    case 'never_requested':
      return 'Stage 2 (hop 3): the app answered but no lead, prove call or verdict was ever requested; fix route/obligation selection.'
    case 'requested_never_proved':
      return 'Stage 3 (hop 4): leads were requested but never reached a kernel-judged verdict; fix prove-host choreography.'
    case 'wrong_oracle':
      return 'Stage 4 (hop 5): the dominant judged verdict was taxonomy_unclassified; fix oracle selection in the registry.'
    case 'right_oracle_rejected':
      return 'Stage 5 (hop 5): the right oracle judged and rejected; fix the earliest host-side premise behind the dominant reject code.'
    default:
      return assertNever(stage)
  }
}

function renderBrief(item: BacklogItem, cliff: Cliff, rank: number): string {
  if (cliff.stage === 'sealed_oracle_withheld')
    throw new Error('sealed stage reached the brief renderer')
  return [
    `# Stream \`${item.id}\`: recall cliff autopsy #${rank} (\`${cliff.mode}\`)`,
    '',
    '## Goal',
    `The latest recall-flywheel cycle ranks \`${cliff.mode}\` as recall cliff #${rank}: ${cliff.bugsLost} fixture ` +
      `bug(s) lost, ${pct(cliff.share)} of missed. Strengthen the owning universal primitive in the lease so this ` +
      'funnel hop stops losing bugs on every framework: no app-specific patch, wordlist or heuristic table.',
    '',
    generatedRawFactsLine('backlog'),
    '',
    '## Context',
    `- ${stageGuidance(cliff.stage)}`,
    `- coord-backlog item \`${item.id}\` (track \`${RECALL_TRACK}\`, p0), brief generated by ` +
      '`scripts/recall-cliff-autopsy-to-backlog.mts` from the blind recall funnel snapshot (aggregate counts only).',
    '- Blind safety: the snapshot names no target label, route or fixture bug id; never pull them from held-out ' +
      'data. Diagnose on dev cells with the 5-hop funnel check in `.agents/rules/test-ladder.md`.',
    '- The 0.0% clean-twin false-positive bar holds: never trade a negative control for recall.',
    '',
    '## Strictly Scoped File Lease',
    ...item.files.map(f => `- \`${f}\``),
    '',
    '## Verification',
    '- Rung 1 first: add a `<5s` real-process guard for the failure class before any live cycle.',
    WORKER_SELF_CHECK_VERIFICATION_LINE,
    `- On landing, the coordinator closes this item: \`node scripts/coord-backlog.mts done ${item.id} --sha <sha>\`.`,
    '',
  ].join('\n')
}

/** check-worker-brief's dispatcher lint (Claude rules, as the drainer applies them to remote Opus jobs). */
function lintBrief(stream: string, text: string): string | null {
  const [verdict] = lintDispatchJobs([{ stream, promptFile: `<${stream}.md>` }], {
    isClaudeJob: () => true,
    readFile: () => text,
  }).jobs
  if (verdict?.status === 'pass') return null
  const findings = (verdict?.findings ?? []).map(f => `${f.id}@L${f.line}`)
  return `${verdict?.status ?? 'missing'}: ${findings.join(', ')}`
}

function planCycle(
  snapshot: RecallFunnelSnapshot,
  items: readonly BacklogItem[],
  state: CliffToPrState,
  o: { maxBriefs: number; briefDir: string; kernelManifest: ReadonlySet<string> },
): { outcomes: Outcome[]; briefs: PlannedBrief[] } {
  const outcomes: Outcome[] = []
  const briefs: PlannedBrief[] = []
  for (const [i, cliff] of snapshot.cliffs.entries()) {
    const rank = i + 1
    const skip = (reason: SkipReason, files: string[], detail: string | null = null) =>
      outcomes.push({
        kind: 'skipped',
        rank,
        reason,
        signature: reason === 'unblind_mode' ? null : sha16(cliff.mode),
        mode: reason === 'unblind_mode' ? null : cliff.mode,
        files,
        detail,
      })
    if (!isBlindMode(cliff)) {
      skip('unblind_mode', [])
      continue
    }
    const signature = sha16(cliff.mode)
    const rows = items.filter(
      r =>
        r.track === RECALL_TRACK && r.ref === `${REF_PREFIX}${cliff.mode}` && r.status !== 'done',
    )
    const row = rows[0]
    if (row === undefined) {
      skip('no_detector_row', [])
      continue
    }
    if (rows.length > 1) {
      skip(
        'ambiguous_lease',
        [...new Set(rows.flatMap(r => r.files))].sort(),
        rows.map(r => r.id).join(','),
      )
      continue
    }
    const gated = gatedFiles(row.files, o.kernelManifest)
    if (gated.length > 0) {
      skip('kernel_or_human_gate', row.files, `gated: ${gated.join(',')}`)
      continue
    }
    const prior = state.queued[signature]
    if (prior !== undefined || row.briefPath !== undefined) {
      skip(
        'duplicate_signature',
        row.files,
        prior ? `queued ${prior.queuedAt} as ${prior.itemId}` : 'row has a brief',
      )
      continue
    }
    if (row.status === 'claimed') {
      skip('in_flight', row.files, row.id)
      continue
    }
    if (briefs.length >= o.maxBriefs) {
      skip('cycle_cap', row.files, `max ${o.maxBriefs} per cycle`)
      continue
    }
    const text = renderBrief(row, cliff, rank)
    const lint = lintBrief(row.id, text)
    if (lint !== null) {
      skip('brief_lint_failed', row.files, lint)
      continue
    }
    const path = join(o.briefDir, `recall-cliff-${signature}.md`)
    briefs.push({ item: row, cliff, path, text, signature })
    outcomes.push({
      kind: 'queued',
      rank,
      signature,
      mode: cliff.mode,
      itemId: row.id,
      action: 'would_queue',
      briefPath: path,
      files: row.files,
    })
  }
  return { outcomes, briefs }
}

function runCycle(
  o: Options,
  env: NodeJS.ProcessEnv,
  now: Date,
): { status: CycleStatus; outcomes: Outcome[] } {
  const read = readRecallFunnelSnapshot(o.snapshot)
  switch (read.kind) {
    case 'absent':
      return { status: 'absent', outcomes: [] }
    case 'invalid':
      throw new Error(`recall funnel snapshot unreadable: ${read.reason}`)
    case 'ok':
      break
    default:
      return assertNever(read)
  }
  // A truncated death map ranks an incomplete funnel: fail closed for the whole cycle.
  if (read.snapshot.inputTruncated) return { status: 'truncated', outcomes: [] }
  const stateDir = resolveKovoStateDir(env)
  const stateFile = join(stateDir, STATE_FILE)
  const backlog = defaultBacklogPath(env)
  const plan = {
    maxBriefs: o.maxBriefs,
    briefDir: join(env.HOME?.trim() || homedir(), '.cache', 'kovo', 'auto-cliff-briefs'),
    kernelManifest: loadKernelManifest(REPO_DIR),
  }
  if (o.dryRun) {
    const { outcomes } = planCycle(read.snapshot, readBacklog(backlog), readState(stateFile), plan)
    return { status: 'ok', outcomes }
  }
  const at = now.toISOString()
  const outcomes = mutateBacklog(backlog, items => {
    const state = readState(stateFile)
    const { outcomes, briefs } = planCycle(read.snapshot, items, state, plan)
    let next = items
    for (const b of briefs) {
      writeGeneratedBrief(b.path, b.text)
      const input = validateInput(
        {
          source: SOURCE,
          track: RECALL_TRACK,
          priority: 'p0',
          urgency: 'pull',
          defect: 'missed_finding',
          files: b.item.files,
          summary: `Recall cliff autopsy \`${b.cliff.mode}\`: strengthen the owning universal primitive.`,
          ref: `${REF_PREFIX}${b.cliff.mode}`,
          briefPath: b.path,
        },
        REPO_DIR,
      )
      const added = addItem(next, input, at)
      if (added.item.id !== b.item.id || added.item.briefPath !== b.path)
        throw new Error(`coord-backlog did not converge cliff ${b.signature} onto row ${b.item.id}`)
      next = added.items
      state.queued[b.signature] = { itemId: b.item.id, briefPath: b.path, queuedAt: at }
      const out = outcomes.find(x => x.kind === 'queued' && x.signature === b.signature)
      if (out?.kind === 'queued') out.action = added.action
    }
    if (briefs.length > 0) writeFileAtomic(stateFile, `${JSON.stringify(state, null, 2)}\n`)
    return { items: briefs.length > 0 ? next : null, result: outcomes }
  })
  return { status: 'ok', outcomes }
}

function textReport(status: CycleStatus, outcomes: readonly Outcome[], dryRun: boolean): string {
  const head = `recall-cliff-autopsy: snapshot=${status}${dryRun ? ' (dry-run)' : ''}`
  const lines = outcomes.map(x => {
    switch (x.kind) {
      case 'queued':
        return `  #${x.rank} ${x.action} ${x.itemId} \`${x.mode}\` p0 brief=${x.briefPath}`
      case 'skipped':
        return `  #${x.rank} skipped ${x.reason}${x.mode ? ` \`${x.mode}\`` : ''}${x.detail ? ` (${x.detail})` : ''}`
      default:
        return assertNever(x)
    }
  })
  return `${[head, ...lines].join('\n')}\n`
}

async function main(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  let o: Options | 'help'
  try {
    o = parseOptions(argv, env)
  } catch (err) {
    const parseErr =
      err instanceof UsageError ||
      (typeof err === 'object' &&
        err !== null &&
        String((err as { code?: unknown }).code).startsWith('ERR_PARSE_ARGS'))
    if (!parseErr) throw err
    process.stderr.write(
      `recall-cliff-autopsy: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`,
    )
    return EXIT_USAGE
  }
  if (o === 'help') {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  let cycle: { status: CycleStatus; outcomes: Outcome[] }
  try {
    cycle = runCycle(o, env, new Date())
  } catch (err) {
    // Unreadable snapshot / state / kernel manifest, or a backlog IO fault: surfaced, nothing queued (exit 1).
    process.stderr.write(
      `recall-cliff-autopsy: ${err instanceof Error ? err.message : String(err)}\n`,
    )
    return 1
  }
  const { status, outcomes } = cycle
  const report = {
    schema: OUTPUT_SCHEMA,
    dryRun: o.dryRun,
    snapshot: status,
    maxBriefsPerCycle: o.maxBriefs,
    queued: outcomes.filter(x => x.kind === 'queued').length,
    outcomes,
  }
  process.stdout.write(
    o.json ? `${JSON.stringify(report, null, 2)}\n` : textReport(status, outcomes, o.dryRun),
  )
  return outcomes.some(x => x.kind === 'skipped' && x.reason === 'brief_lint_failed')
    ? EXIT_LINT
    : 0
}

if (import.meta.main) process.exitCode = await main()
