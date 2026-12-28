/**
 * kovo-dispatch job fields: validation + normalization of ONE pure-data job (`normalizeJob`), its merge lane, and the
 * model resolver (`resolveModel`).
 */

import { resolve } from 'node:path'
import {
  AGY_BACKEND,
  AGY_MODEL_ALIASES,
  GEMINI_OPT_IN_KEYS,
  isLocalCliModel,
  localCliModeError,
  pickGeminiOptIns,
  resolveAgyModel,
} from './dispatch-agy.mts'
import { normalizeAttachments } from './dispatch-attachments.mts'
import {
  CODEX_BACKEND,
  CODEX_MODEL_ALIASES,
  isCodexModel,
  resolveCodexModel,
} from './dispatch-codex.mjs'
import { isDispatchModel } from './dispatch-model-choices.mts'
import { ALLOW_PROACTIVE_CYBER_KEY } from './dispatch-proactive-cyber.mts'
import { normalizeLabels } from './dispatch-title-why.mjs'
import { effortChoiceError } from './dispatch-velocity-preamble.mts'
import { parseDagDrum, parseMergePriority } from './kovo-dispatch-auto-merge.mts'
import {
  OPENCODE_TIER,
  OPENCODE_WORKER_TIER_ARGS,
  opencodeModeError,
} from './kovo-dispatch-escalation.mts'
import { REVIEW_MODEL_CHOICES } from './kovo-dispatch-kernel-review-brief.mts'
import { CRITICAL_REASON_FLAG } from './kovo-dispatch-pressure.mts'
import { KovoDispatchUsageError } from './kovo-dispatch-results.mjs'
import { parentPostReviewsProblem } from './kovo-dispatch-review-commit.mts'
import { signoffOriginFields } from './kovo-dispatch-signoff.mts'
import { normalizeSniperVerify } from './kovo-dispatch-sniper-verify.mts'
import {
  SYNC_KERNEL_REVIEW_REASON_KEY,
  syncKernelReviewReasonTypeProblem,
} from './kovo-dispatch-sync-kernel-review.mts'
import { AUDIT_BRANCH_MODES, auditBranchProblem } from './kovo-dispatch-target-branch.mts'
import {
  BRANCH_PREFIX,
  DEFAULT_MODE,
  DEFAULT_MODEL,
  DISPATCH_JOB_KINDS,
  DISPATCH_MODES,
  MODEL_MAP,
  READ_ONLY_MODES,
  SHA_RE,
  STREAM_RE,
} from './kovo-dispatch-usage.mts'
import { effectiveMergeLane, parseDrumId } from './merge-train-drum.mts'
import { normalizeTicketPriority, parseCriticalReason } from './merge-train-priority.mts'
import { MirrorSpecError, resolveTargetMirror } from './oss-mirror-cache.mjs'
import { QUOTA_LANES } from './pool-disk-quota.mjs'
import { normalizeExtraRefs, validateBranchName } from './pool-remote-script.mts'
import { normalizeProofGtJobFields, PROOF_GT_JOB_KEYS } from './proof-gt-enqueue-gates.mts'
import { REPEAT_PATCH_FLAG_KEYS, repeatPatchExemptionFields } from './repeat-patch-tripwire.mts'
import type { RunMode } from './merge-train-pressure-ledger.mts'
import type { ModelEntry } from './kovo-dispatch-usage.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import type { DispatchJob } from './kovo-dispatch-types.mts'

type Raw = Readonly<Record<string, unknown>>
type MergeLanes = { readonly mergePriority?: TicketPriority; readonly priority?: TicketPriority }
/** Where a job's model runs: a Claude alias, or a local-CLI backend's resolved model. */
export interface ResolvedModel extends ModelEntry {
  readonly backend?: 'codex' | 'agy'
  readonly serviceTier?: string | null
  readonly workerTierArgs?: readonly string[]
}
/** The message of anything thrown. */
const errText = (err: unknown): string => String((err as Error | null)?.message ?? err)

const JOB_KEYS = new Set<string>([
  'stream',
  'promptFile',
  'model',
  'mode',
  'out',
  'kernelReview',
  'allowKernel',
  'targetMirror',
  'jobKind',
  'lane',
])
JOB_KEYS.add('syncKernelReview') // R305-POST-MERGE-POLICY a: opt back into the pre-merge Opus reviewer turn
JOB_KEYS.add(SYNC_KERNEL_REVIEW_REASON_KEY) // ENCODE-ASYNC-R305-DEFAULT: the sync opt-in's required justification
JOB_KEYS.add('closesPostReviews') // parent post-review ids the sync R3-05 host commit closes (kernel P0 fix-forward)
JOB_KEYS.add('allowRawSecurityTerms')
  .add('serviceTier')
  .add('title')
  .add('why')
  .add('effort')
  .add('reviewEffort')
  .add('mergePriority')
  .add('autoEscalate')
JOB_KEYS.add('priority').add('reviewModel').add('extraRef').add('resliceOf').add('drum') // resliceOf: merge-train-reslice.mts lineage
JOB_KEYS.add('criticalReason') // p0|merge-infra|main-red: named, never defaulted, on the merge ticket (namedCriticalReason)
JOB_KEYS.add('alreadyFixedAfterSha') // CI heal: an ALREADY_ON_MAIN claim counts from this failed head
JOB_KEYS.add('sniperVerify') // warm-farm pre-merge live check (kovo-dispatch-sniper-verify.mts)
JOB_KEYS.add('attach') // read-only input files shipped to the worker (dispatch-attachments.mts)
JOB_KEYS.add('originRoom').add('milestoneId') // design-jam sign-off ledger key (kovo-dispatch-signoff.mts)
for (const key of Object.values(REPEAT_PATCH_FLAG_KEYS)) JOB_KEYS.add(key) // repeat-patch-tripwire.mts exemptions
/** Fleet lane: `critical|high|normal|low` or a case-insensitive `p0..p3` alias, normalized to the canonical lane. */
export const parseLane = (raw: unknown, where: string) =>
  parseMergePriority(normalizeTicketPriority(raw), where, KovoDispatchUsageError)
export const criticalReasonOf = (raw: unknown) => {
  try {
    return parseCriticalReason(raw)
  } catch (err) {
    throw new KovoDispatchUsageError(`${CRITICAL_REASON_FLAG}: ${errText(err)}`)
  }
}
export const drumIdOf = (raw: unknown, where: string) => {
  try {
    return parseDrumId(raw, where)
  } catch (err) {
    throw new KovoDispatchUsageError(errText(err))
  }
}
/** The lane a job's ticket is enqueued in (CLI overrides applied); its drum must be valid for exactly that lane. */
export function jobMergeLane(job: MergeLanes & { stream: string; drum?: string }, cli: MergeLanes) {
  const lane = effectiveMergeLane(job, cli)
  if (job.drum !== undefined)
    parseDagDrum(job.drum, lane, `${job.stream} drum`, KovoDispatchUsageError)
  return lane
}
JOB_KEYS.add(ALLOW_PROACTIVE_CYBER_KEY).add('auditBranch')
for (const key of PROOF_GT_JOB_KEYS) JOB_KEYS.add(key) // proveFlip / allowPlanDoc (proof-gt-enqueue-gates.mts)
for (const key of Object.values(GEMINI_OPT_IN_KEYS)) JOB_KEYS.add(key)

export function choice<T extends string>(flag: string, value: unknown, choices: readonly T[]): T {
  const known = (v: unknown): v is T => (choices as readonly unknown[]).includes(v)
  if ((choices as readonly string[]) === REVIEW_MODEL_CHOICES && !known(value))
    throw new KovoDispatchUsageError(
      `${flag} must be opus (got ${JSON.stringify(value)}): kernel reviews are Opus-only`,
    )
  if (!known(value))
    throw new KovoDispatchUsageError(
      `${flag} must be one of ${choices.join('|')} (got ${JSON.stringify(value)})`,
    )
  return value
}

/** Validate + normalize one pure-data job. `baseDir` resolves relative paths. */
export function normalizeJob(
  input: unknown,
  { baseDir = process.cwd(), where = 'job' }: { baseDir?: string; where?: string } = {},
): DispatchJob {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new KovoDispatchUsageError(`${where} must be an object`)
  const raw = input as Raw
  const unknown = Object.keys(raw).filter(k => !JOB_KEYS.has(k))
  if (unknown.length)
    throw new KovoDispatchUsageError(
      `${where} has unknown key(s): ${unknown.join(', ')} (allowed: ${[...JOB_KEYS].join(', ')})`,
    )
  const { stream, promptFile } = raw
  if (typeof stream !== 'string' || !STREAM_RE.test(stream)) {
    throw new KovoDispatchUsageError(
      `${where}: invalid stream ${JSON.stringify(stream)} (use [A-Za-z0-9._-], max 64)`,
    )
  }
  try {
    validateBranchName(`${BRANCH_PREFIX}${stream}`)
  } catch (err) {
    throw new KovoDispatchUsageError(`${where}: ${errText(err)}`)
  }
  if (typeof promptFile !== 'string' || !promptFile.trim())
    throw new KovoDispatchUsageError(`${where} (${stream}): promptFile is required`)
  const model = modelChoice(`${where} (${stream}) model`, raw.model ?? DEFAULT_MODEL)
  const mode = choice(`${where} (${stream}) mode`, raw.mode ?? DEFAULT_MODE, DISPATCH_MODES)
  if (localCliModeError(model, mode))
    throw new KovoDispatchUsageError(`${where} (${stream}): ${localCliModeError(model, mode)}`)
  if (opencodeModeError(model, mode))
    throw new KovoDispatchUsageError(`${where} (${stream}): ${opencodeModeError(model, mode)}`)
  if (raw.serviceTier !== undefined) {
    if (!isCodexModel(model))
      throw new KovoDispatchUsageError(
        `${where} (${stream}): serviceTier only applies to codex models`,
      )
    resolveModel(model, raw.serviceTier as string | null) // refuses a malformed tier
  }
  if (raw.out !== undefined) {
    if (typeof raw.out !== 'string' || !raw.out.trim())
      throw new KovoDispatchUsageError(`${where} (${stream}): out must be a non-empty path`)
    if (!READ_ONLY_MODES.includes(mode))
      throw new KovoDispatchUsageError(
        `${where} (${stream}): out only applies to research/review/ops (implement results land on agents/${stream})`,
      )
  }
  const boolKeys = [
    'kernelReview',
    'syncKernelReview',
    'allowKernel',
    ...Object.values(GEMINI_OPT_IN_KEYS),
    'autoEscalate',
  ]
  for (const key of [...boolKeys, ALLOW_PROACTIVE_CYBER_KEY]) {
    if (raw[key] === undefined || typeof raw[key] === 'boolean') continue
    throw new KovoDispatchUsageError(`${where} (${stream}): ${key} must be a boolean`)
  }
  const allowRaw = raw.allowRawSecurityTerms
  if (allowRaw !== undefined && typeof allowRaw !== 'boolean') {
    throw new KovoDispatchUsageError(
      `${where} (${stream}): allowRawSecurityTerms must be a boolean`,
    )
  }
  if (raw.effort !== undefined) {
    if (isLocalCliModel(model))
      throw new KovoDispatchUsageError(`${where} (${stream}): effort only applies to Claude models`)
    const bad = effortChoiceError(`${where} (${stream}) effort`, raw.effort)
    if (bad) throw new KovoDispatchUsageError(bad)
  }
  const badReviewEffort =
    raw.reviewEffort === undefined
      ? null
      : effortChoiceError(`${where} (${stream}) reviewEffort`, raw.reviewEffort)
  if (badReviewEffort) throw new KovoDispatchUsageError(badReviewEffort)
  if (raw.reviewModel !== undefined)
    choice(`${where} (${stream}) reviewModel`, raw.reviewModel, REVIEW_MODEL_CHOICES)
  const reasonTypeProblem = syncKernelReviewReasonTypeProblem(raw.syncKernelReviewReason)
  if (reasonTypeProblem)
    throw new KovoDispatchUsageError(`${where} (${stream}): ${reasonTypeProblem}`)
  const closesProblem =
    raw.closesPostReviews === undefined ? null : parentPostReviewsProblem(raw.closesPostReviews)
  if (closesProblem) throw new KovoDispatchUsageError(`${where} (${stream}): ${closesProblem}`)
  const mergePriority =
    raw.mergePriority === undefined
      ? undefined
      : parseLane(raw.mergePriority, `${where} (${stream}) mergePriority`)
  const priority =
    raw.priority === undefined
      ? undefined
      : parseLane(raw.priority, `${where} (${stream}) priority`)
  const criticalReason =
    raw.criticalReason === undefined ? undefined : criticalReasonOf(raw.criticalReason)
  const drum = raw.drum === undefined ? undefined : drumIdOf(raw.drum, `${where} (${stream}) drum`) // lane: buildJobPlan
  if (
    raw.resliceOf !== undefined &&
    (typeof raw.resliceOf !== 'string' || !STREAM_RE.test(raw.resliceOf))
  )
    throw new KovoDispatchUsageError(`${where} (${stream}) resliceOf must be a stream name`)
  const fixedAfter = raw.alreadyFixedAfterSha
  if (fixedAfter !== undefined) {
    if (typeof fixedAfter !== 'string' || !SHA_RE.test(fixedAfter))
      throw new KovoDispatchUsageError(
        `${where} (${stream}): alreadyFixedAfterSha must be a full 40-hex commit sha`,
      )
    if (mode !== 'implement')
      throw new KovoDispatchUsageError(
        `${where} (${stream}): alreadyFixedAfterSha only applies to implement jobs`,
      )
  }
  if (raw.jobKind !== undefined)
    choice(`${where} (${stream}) jobKind`, raw.jobKind, DISPATCH_JOB_KINDS)
  if (raw.lane !== undefined)
    choice(`${where} (${stream}) lane`, raw.lane, Object.keys(QUOTA_LANES))
  const mirrorAt = { baseDir, where, stream }
  const targetMirror =
    raw.targetMirror === undefined
      ? undefined
      : normalizeTargetMirror(raw.targetMirror, mode, mirrorAt)
  const extraRef =
    raw.extraRef === undefined ? undefined : extraRefsOf(raw.extraRef, `${where} (${stream})`)
  const attachAt = { baseDir, where: `${where} (${stream})`, UsageError: KovoDispatchUsageError }
  const attach = raw.attach === undefined ? undefined : normalizeAttachments(raw.attach, attachAt)
  if (raw.auditBranch !== undefined) normalizeAuditBranch(raw, mode, `${where} (${stream})`)
  if (raw.sniperVerify !== undefined && READ_ONLY_MODES.includes(mode))
    throw new KovoDispatchUsageError(
      `${where} (${stream}): sniperVerify only applies to implement jobs`,
    )
  const sniperAt = `${where} (${stream})`
  const sniper =
    raw.sniperVerify === undefined
      ? undefined
      : normalizeSniperVerify(raw.sniperVerify, sniperAt, KovoDispatchUsageError)
  // Every raw field spread below passed its own check above (or is validated by the plan that reads it).
  const checked = raw as Partial<DispatchJob>
  return {
    ...(targetMirror ? { targetMirror } : {}),
    ...(checked.auditBranch !== undefined ? { auditBranch: checked.auditBranch } : {}),
    ...(checked.jobKind !== undefined ? { jobKind: checked.jobKind } : {}),
    ...(checked.lane !== undefined ? { lane: checked.lane } : {}),
    stream,
    promptFile: resolve(baseDir, promptFile),
    model,
    mode,
    ...(checked.out !== undefined ? { out: resolve(baseDir, checked.out) } : {}),
    ...(checked.kernelReview !== undefined ? { kernelReview: checked.kernelReview } : {}),
    ...(checked.syncKernelReview !== undefined
      ? { syncKernelReview: checked.syncKernelReview }
      : {}),
    ...(checked.syncKernelReviewReason !== undefined
      ? { syncKernelReviewReason: checked.syncKernelReviewReason }
      : {}),
    ...(checked.closesPostReviews !== undefined
      ? { closesPostReviews: [...checked.closesPostReviews] }
      : {}),
    ...(checked.allowKernel !== undefined ? { allowKernel: checked.allowKernel } : {}),
    ...(pickGeminiOptIns(raw) as Partial<DispatchJob>),
    ...(checked.autoEscalate !== undefined ? { autoEscalate: checked.autoEscalate } : {}),
    ...(checked.allowProactiveCyber !== undefined
      ? { allowProactiveCyber: checked.allowProactiveCyber }
      : {}),
    ...(allowRaw !== undefined ? { allowRawSecurityTerms: allowRaw } : {}),
    ...(checked.serviceTier !== undefined ? { serviceTier: checked.serviceTier } : {}),
    ...(checked.effort !== undefined ? { effort: checked.effort } : {}),
    ...(checked.reviewEffort !== undefined ? { reviewEffort: checked.reviewEffort } : {}), // R3-05 Opus reviewer effort only
    ...(checked.reviewModel !== undefined ? { reviewModel: checked.reviewModel } : {}), // R3-05 reviewer (Opus-only)
    ...(mergePriority !== undefined ? { mergePriority } : {}),
    ...(drum !== undefined ? { drum } : {}), // value-stream drum a high ticket feeds (merge-train-drum.mts)
    ...(priority !== undefined ? { priority } : {}),
    ...(criticalReason !== undefined ? { criticalReason } : {}),
    ...(checked.resliceOf !== undefined ? { resliceOf: checked.resliceOf } : {}),
    ...(fixedAfter !== undefined ? { alreadyFixedAfterSha: fixedAfter } : {}),
    ...(extraRef ? { extraRef } : {}),
    ...(attach ? { attach } : {}),
    ...(sniper ? { sniperVerify: sniper } : {}),
    ...normalizeLabels(raw, `${where} (${stream})`, KovoDispatchUsageError),
    ...normalizeProofGtJobFields(raw, `${where} (${stream})`, KovoDispatchUsageError),
    ...signoffOriginFields(raw, `${where} (${stream})`, KovoDispatchUsageError),
    ...repeatPatchExemptionFields(raw, {
      mode,
      baseDir,
      where: `${where} (${stream})`,
      UsageError: KovoDispatchUsageError,
    }),
  }
}

/** `--extra-ref` / "extraRef": pool-scheduler's ref grammar (the remote-exec bundle re-validates it). */
function extraRefsOf(value: unknown, where: string) {
  try {
    return normalizeExtraRefs(value, KovoDispatchUsageError)
  } catch (err) {
    throw new KovoDispatchUsageError(`${where}: extraRef: ${errText(err)}`)
  }
}

/** Claude alias (MODEL_MAP), a codex alias / gpt-6.* id, or an agy alias / gemini-* id (scripts/lib/dispatch-agy.mts). */
export function modelChoice(flag: string, value: unknown): string {
  if (isDispatchModel(value)) return value // the canonical set wave-ledger plans share (dispatch-model-choices.mts)
  return choice(flag, value, [
    ...Object.keys(MODEL_MAP),
    ...CODEX_MODEL_ALIASES,
    ...AGY_MODEL_ALIASES,
    OPENCODE_TIER,
  ])
}

/** `--target-mirror`: read-only modes only; an existing local directory (resolved against `baseDir`). */
export function normalizeTargetMirror(
  dir: unknown,
  mode: RunMode,
  { baseDir, where, stream }: { baseDir: string; where: string; stream: string },
): string {
  if (!READ_ONLY_MODES.includes(mode))
    throw new KovoDispatchUsageError(
      `${where} (${stream}): targetMirror only applies to research/review`,
    )
  try {
    return resolveTargetMirror(dir, { cwd: baseDir })
  } catch (err) {
    if (!(err instanceof MirrorSpecError)) throw err
    throw new KovoDispatchUsageError(`${where} (${stream}): ${err.message}`)
  }
}

/** `--audit-branch` / "auditBranch": research/review only, a valid ref, never with a target mirror. */
export function normalizeAuditBranch(
  raw: { readonly auditBranch?: unknown; readonly targetMirror?: unknown },
  mode: string,
  where: string,
) {
  const problem = auditBranchProblem(raw.auditBranch)
  if (problem) throw new KovoDispatchUsageError(`${where}: auditBranch: ${problem}`)
  if (!AUDIT_BRANCH_MODES.includes(mode))
    throw new KovoDispatchUsageError(`${where}: auditBranch only applies to research/review`)
  if (raw.targetMirror !== undefined)
    throw new KovoDispatchUsageError(`${where}: auditBranch cannot be combined with targetMirror`)
}

export function resolveModel(model: string, serviceTier?: string | null): ResolvedModel {
  const codex = resolveCodexModel(model, serviceTier, { UsageError: KovoDispatchUsageError })
  if (codex)
    return {
      alias: model,
      expectedModel: codex.model,
      backend: CODEX_BACKEND,
      serviceTier: codex.serviceTier,
    }
  const agy = resolveAgyModel(model)
  if (agy) return { alias: model, expectedModel: agy.model, backend: AGY_BACKEND }
  // Tier 5: dispatch-worker runs opencode directly (claude never spawns, so the Opus spawn seam stays a no-op).
  if (model === OPENCODE_TIER)
    return { ...MODEL_MAP.opus, workerTierArgs: OPENCODE_WORKER_TIER_ARGS }
  const m = MODEL_MAP[model]
  if (!m)
    throw new KovoDispatchUsageError(
      `unknown model ${JSON.stringify(model)} (use ${Object.keys(MODEL_MAP).join('|')})`,
    )
  return m
}
