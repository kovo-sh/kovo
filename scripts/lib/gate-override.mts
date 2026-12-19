/**
 * gate-override.mts — the auditable `handoff_override` escape hatch of the worker deliverable gate.
 *
 * A worker whose brief rule or premise is stale / non-repro runs `node scripts/kovo-gate-override.mts --rule-id <id>
 * --reason <reason> --evidence "<proof>"`, which writes the gitignored receipt `.kovo/gate-override.json`. The
 * receipt never merges anything: kovo-dispatch job-done (kovo-dispatch-results.mjs) preserves the branch + commits,
 * skips every pre-merge gate and the merge train, and settles the job `state=handoff_override` (exit 0, detail
 * `handoff_override`) for coordinator review. Fail closed: a malformed receipt, a `rule_id` the brief's
 * `## Deliverable Check` does not declare, or a receipt committed to the branch fails the job (exit 1).
 *
 * Remote nodes relay the receipt in the job log (`GATE_OVERRIDE_MARKER` + base64 of the raw file text) before the
 * remote worktree is torn down; local jobs also leave it in `<localWorktree>/.kovo/gate-override.json`.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { type DeliverableManifest, parseDeliverableCheck } from './cutover-manifest-check.mts'

export const GATE_OVERRIDE_REL = '.kovo/gate-override.json'
export const GATE_OVERRIDE_SCHEMA = 'kovo.gate-override/v1' as const
export const HANDOFF_OVERRIDE_DETAIL = 'handoff_override' as const
export const GATE_OVERRIDE_MARKER = '[kovo-dispatch] GATE_OVERRIDE b64=' as const
export const GATE_OVERRIDE_REASONS = [
  'stale_path',
  'wrong_premise',
  'non_repro',
  'env_unavailable',
] as const
export type GateOverrideReason = (typeof GATE_OVERRIDE_REASONS)[number]

export interface GateOverrideReceipt {
  readonly schema: typeof GATE_OVERRIDE_SCHEMA
  readonly rule_id: string
  readonly reason: GateOverrideReason
  readonly evidence: string
  readonly created_at: string
}

export type GateOverrideParse =
  | { readonly kind: 'valid'; readonly receipt: GateOverrideReceipt }
  | { readonly kind: 'invalid'; readonly errors: readonly string[] }

/** The settled override a JobDoneResultV1 carries (`sha` = the preserved branch tip, null when unresolvable). */
export interface JobDoneGateOverride {
  readonly ruleId: string
  readonly reason: GateOverrideReason
  readonly evidence: string
  readonly sha: string | null
}

const RULE_ID = /^[a-z0-9][a-z0-9._:-]*$/
const RECEIPT_KEYS = ['schema', 'rule_id', 'reason', 'evidence', 'created_at'] as const
const ISO_8601 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/

export function isGateOverrideReason(v: unknown): v is GateOverrideReason {
  return (GATE_OVERRIDE_REASONS as readonly unknown[]).includes(v)
}

/** Every `rule_id` a manifest admits: `exit_commands[].id`, `must_exist:<i>`, `must_not_exist:<i>`, `brief`. */
function manifestRuleIds(m: DeliverableManifest): Set<string> {
  return new Set([
    'brief',
    ...m.exit_commands.map(r => r.id),
    ...m.must_exist.map((_, i) => `must_exist:${i}`),
    ...m.must_not_exist.map((_, i) => `must_not_exist:${i}`),
  ])
}

/** Strictly parse a receipt's raw text; with a manifest, `rule_id` must name one of its rules (or `brief`). */
export function parseGateOverrideReceipt(
  raw: string,
  manifest: DeliverableManifest | null,
): GateOverrideParse {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return { kind: 'invalid', errors: [`malformed JSON: ${err.message}`] }
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return { kind: 'invalid', errors: ['receipt must be a JSON object'] }
  const r = value as Record<string, unknown>
  const errors: string[] = []
  for (const key of Object.keys(r))
    if (!(RECEIPT_KEYS as readonly string[]).includes(key)) errors.push(`unknown key "${key}"`)
  for (const key of RECEIPT_KEYS) if (!(key in r)) errors.push(`missing key "${key}"`)
  if ('schema' in r && r.schema !== GATE_OVERRIDE_SCHEMA)
    errors.push(`"schema" must be ${GATE_OVERRIDE_SCHEMA}`)
  if ('rule_id' in r && (typeof r.rule_id !== 'string' || !RULE_ID.test(r.rule_id)))
    errors.push(`"rule_id" must match ${RULE_ID.source}`)
  else if (manifest !== null && typeof r.rule_id === 'string') {
    const ids = manifestRuleIds(manifest)
    if (!ids.has(r.rule_id))
      errors.push(`"rule_id" ${r.rule_id} names no Deliverable Check rule (${[...ids].join('|')})`)
  }
  if ('reason' in r && !isGateOverrideReason(r.reason))
    errors.push(`"reason" must be one of ${GATE_OVERRIDE_REASONS.join('|')}`)
  if ('evidence' in r && (typeof r.evidence !== 'string' || !r.evidence.trim()))
    errors.push('"evidence" must be a non-empty string')
  const at = r.created_at
  if (
    'created_at' in r &&
    !(typeof at === 'string' && ISO_8601.test(at) && !Number.isNaN(Date.parse(at)))
  )
    errors.push('"created_at" must be an ISO-8601 timestamp')
  if (errors.length) return { kind: 'invalid', errors }
  return {
    kind: 'valid',
    receipt: {
      schema: GATE_OVERRIDE_SCHEMA,
      rule_id: r.rule_id as string,
      reason: r.reason as GateOverrideReason,
      evidence: (r.evidence as string).trim(),
      created_at: at as string,
    },
  }
}

type Git = (cwd: string, args: string[]) => { readonly code: number; readonly stdout: string }

/**
 * True when any commit of `refs/heads/<branch>` since `baseSha` touched `.kovo/gate-override.json`, or the tip tracks
 * it. A missing branch has nothing committed (false); a git error on an existing branch fails closed (true).
 */
export function hasCommittedGateOverride(
  repoRoot: string,
  baseSha: string | null,
  branch: string,
  git: Git,
): boolean {
  const ref = `refs/heads/${branch}`
  if (git(repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]).code !== 0)
    return false
  const tree = git(repoRoot, ['ls-tree', '-r', '--name-only', ref, '--', GATE_OVERRIDE_REL])
  if (tree.code !== 0 || tree.stdout.trim() !== '') return true
  if (!baseSha) return false
  const diff = git(repoRoot, ['diff', '--name-only', baseSha, ref, '--', GATE_OVERRIDE_REL])
  if (diff.code !== 0 || diff.stdout.trim() !== '') return true
  const log = git(repoRoot, ['log', '--format=%H', `${baseSha}..${ref}`, '--', GATE_OVERRIDE_REL])
  return log.code !== 0 || log.stdout.trim() !== ''
}

/** The worker-exec relay line for a worktree's receipt, or null when the worker wrote none. */
export function gateOverrideMarkerLine(worktree: string): string | null {
  const path = join(worktree, GATE_OVERRIDE_REL)
  if (!existsSync(path)) return null
  return `${GATE_OVERRIDE_MARKER}${Buffer.from(readFileSync(path, 'utf8'), 'utf8').toString('base64')}`
}

/** The manifest a receipt's `rule_id` is checked against: `none` = no brief / no or invalid manifest block. */
export type BriefManifest =
  | { readonly kind: 'manifest'; readonly manifest: DeliverableManifest }
  | { readonly kind: 'none' }
  | { readonly kind: 'unreadable'; readonly why: string }

export function readBriefManifest(briefPath: string | null): BriefManifest {
  if (!briefPath) return { kind: 'none' }
  let text: string
  try {
    text = readFileSync(briefPath, 'utf8')
  } catch (err) {
    return {
      kind: 'unreadable',
      why: `brief ${briefPath} unreadable: ${(err as NodeJS.ErrnoException)?.code ?? err}`,
    }
  }
  const parsed = parseDeliverableCheck(text)
  return parsed.kind === 'present'
    ? { kind: 'manifest', manifest: parsed.manifest }
    : { kind: 'none' }
}

/** Parse a receipt against a brief (an unreadable brief fails the receipt closed). */
export function parseGateOverrideForBrief(raw: string, brief: BriefManifest): GateOverrideParse {
  if (brief.kind === 'unreadable') return { kind: 'invalid', errors: [brief.why] }
  return parseGateOverrideReceipt(raw, brief.kind === 'manifest' ? brief.manifest : null)
}

export interface GateOverrideJob {
  readonly stream: string
  readonly mode: string
  readonly branch: string | null
  readonly baseSha?: string | null
  readonly localWorktree?: string | null
  readonly promptFile?: string | null
}

/** The job-done patch of an override check: null = no override in play (the normal gates run). */
export type GateOverrideSettlement =
  | { readonly exit: 1; readonly detail: 'gate-override-committed' | 'gate-override-invalid' }
  | {
      readonly exit: 0
      readonly detail: typeof HANDOFF_OVERRIDE_DETAIL
      readonly gateOverride: JobDoneGateOverride
    }

/**
 * job-done's override check on an implement branch, run BEFORE the empty-branch check and every gate: a committed
 * receipt fails closed; when `exitOk`, a relayed (`markerRaw`) or local receipt settles `handoff_override` (valid,
 * never enqueued) or fails closed (invalid). Logs one structured line per verdict.
 */
export function settleGateOverride(
  job: GateOverrideJob,
  markerRaw: string | null,
  exitOk: boolean,
  deps: { readonly repoRoot: string; readonly git: Git; readonly say: (line: string) => void },
): GateOverrideSettlement | null {
  if (job.mode !== 'implement' || !job.branch) return null
  const { repoRoot, git, say } = deps
  if (hasCommittedGateOverride(repoRoot, job.baseSha ?? null, job.branch, git)) {
    say(
      `[kovo-dispatch] GATE_OVERRIDE_COMMITTED job=${job.stream} branch=${job.branch} ` +
        `(${GATE_OVERRIDE_REL} must never be committed; never enqueued)`,
    )
    return { exit: 1, detail: 'gate-override-committed' }
  }
  if (!exitOk) return null
  const localPath = job.localWorktree ? join(job.localWorktree, GATE_OVERRIDE_REL) : null
  const raw =
    markerRaw ?? (localPath && existsSync(localPath) ? readFileSync(localPath, 'utf8') : null)
  if (raw === null) return null
  const parsed = parseGateOverrideForBrief(raw, readBriefManifest(job.promptFile ?? null))
  if (parsed.kind === 'invalid') {
    say(
      `[kovo-dispatch] GATE_OVERRIDE_INVALID job=${job.stream} branch=${job.branch} ` +
        `errors=${JSON.stringify(parsed.errors)} (never enqueued)`,
    )
    return { exit: 1, detail: 'gate-override-invalid' }
  }
  const tip = git(repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    `refs/heads/${job.branch}^{commit}`,
  ])
  const sha = tip.code === 0 && tip.stdout.trim() ? tip.stdout.trim() : null
  const { rule_id: ruleId, reason, evidence } = parsed.receipt
  say(
    `[kovo-dispatch] HANDOFF_OVERRIDE job=${job.stream} state=${HANDOFF_OVERRIDE_DETAIL} rule_id=${ruleId} ` +
      `reason=${reason} sha=${sha ?? '-'} branch=${job.branch} evidence=${JSON.stringify(evidence)}`,
  )
  return {
    exit: 0,
    detail: HANDOFF_OVERRIDE_DETAIL,
    gateOverride: { ruleId, reason, evidence, sha },
  }
}

/** The worker-facing `## Deliverable Check` + override contract (appended to every implement worker's checklist). */
export function formatGateOverrideChecklist(): string {
  return [
    '- `## Deliverable Check`: its must_exist / must_not_exist / argv-only `exit_commands` rules run in ' +
      '`bash scripts/worker-self-check.sh` and again fail-closed on the host before enqueue.',
    '- Stale rule or false premise (committed work, but a brief rule cannot hold): run ' +
      `\`node scripts/kovo-gate-override.mts --rule-id <id> --reason <${GATE_OVERRIDE_REASONS.join('|')}> ` +
      '--evidence "<proof>"`' +
      ` (rule ids: an exit_commands id, \`must_exist:<i>\`, \`must_not_exist:<i>\`, \`brief\`).`,
    `  Never commit \`${GATE_OVERRIDE_REL}\`: the job exits cleanly as \`state=${HANDOFF_OVERRIDE_DETAIL}\` with the ` +
      'branch preserved and auto-merge bypassed for coordinator review.',
  ].join('\n')
}
