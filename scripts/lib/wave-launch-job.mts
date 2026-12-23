/**
 * One approved wave-ledger stream (`WaveLaunchJob`): its brief, file lease, dispatch model, kernel permission,
 * and the optional per-job dispatch fields a multi-wave council needs inside ONE ledger entry (integration-branch
 * target + promotion, external-branch waits, kernel review, effort). Validation is fail-closed (unknown keys
 * reject) and mirrors `kovo-dispatch` job / DAG-node rules, so an approved plan never launches a rejected DAG.
 */
import { isClaudeDispatchModel, isDispatchModel } from './dispatch-model-choices.mts'
import { isLocalCliModel } from './dispatch-agy.mts'
import { CLAUDE_EFFORT_LEVELS } from './dispatch-velocity-preamble.mts'
import { NO_CLI_KERNEL_LANE, opus56LaneProblem } from './kovo-dispatch-job-validate.mts'

export interface WaveLaunchJob {
  brief: string
  lease: string[]
  /** Any canonical dispatch model (dispatch-model-choices.mts); kernel files need a Claude model. */
  model: string
  allowKernel: boolean
  /** Integration branch this stream lands on instead of main (DAG node "targetBranch"). */
  targetBranch?: string
  /** Promote `targetBranch` onto main once this stream lands green (needs targetBranch). */
  promoteMain?: boolean
  /** External branches that must land on main before this stream starts (DAG node "afterBranches"). */
  afterBranches?: string[]
  kernelReview?: boolean
  allowRawSecurityTerms?: boolean
  /** Claude reasoning effort (never on a codex / agy model). */
  effort?: string
}

const REQUIRED = ['brief', 'lease', 'model', 'allowKernel'] as const
const BOOL_KEYS = ['promoteMain', 'kernelReview', 'allowRawSecurityTerms'] as const
const KNOWN = new Set<string>([
  ...REQUIRED,
  ...BOOL_KEYS,
  'targetBranch',
  'afterBranches',
  'effort',
])

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const isTextList = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length > 0 && v.every(isText)

/** The R3-05 lane keys a wave job dispatches with (kernelReview defaults to allowKernel, as in waveJobDagFields). */
const laneKeys = (j: Record<string, unknown>) => ({
  allowKernel: j.allowKernel === true,
  kernelReview: (j.kernelReview ?? j.allowKernel) === true,
})

/** Why `j` is not a valid WaveLaunchJob (null when valid). */
export function waveLaunchJobProblem(j: unknown): string | null {
  if (!isRecord(j)) return 'job must be an object'
  const unknown = Object.keys(j).filter(k => !KNOWN.has(k))
  if (unknown.length) return `unknown key(s) ${unknown.join(', ')}`
  if (!isText(j.brief)) return 'brief must be a non-empty path'
  if (!isTextList(j.lease)) return 'lease must be a non-empty array of path globs'
  if (!isDispatchModel(j.model))
    return `model ${JSON.stringify(j.model)} is not a kovo-dispatch model`
  if (typeof j.allowKernel !== 'boolean') return 'allowKernel must be a boolean'
  if (j.allowKernel && !isClaudeDispatchModel(j.model))
    return `a ${j.model} job may never allow kernel files (Claude models only)`
  for (const k of BOOL_KEYS)
    if (j[k] !== undefined && typeof j[k] !== 'boolean') return `${k} must be a boolean`
  if (j.kernelReview === true && !isClaudeDispatchModel(j.model))
    return `kernelReview needs a Claude model (got ${j.model})`
  // The dispatcher's own lane predicate (OPUS56_LANE_REFUSED), so a validated wave never fails at dispatch.
  const lane = opus56LaneProblem(
    [{ stream: 'wave job', mode: 'implement', model: j.model, ...laneKeys(j) }],
    NO_CLI_KERNEL_LANE,
  )
  if (lane) return lane
  if (j.targetBranch !== undefined && !isText(j.targetBranch))
    return 'targetBranch must be a non-empty branch name'
  if (j.targetBranch === undefined && j.promoteMain) return 'promoteMain needs a targetBranch'
  if (j.afterBranches !== undefined && !isTextList(j.afterBranches))
    return 'afterBranches must be a non-empty array of branch names'
  if (j.effort !== undefined) {
    if (isLocalCliModel(j.model)) return `effort only applies to Claude models (got ${j.model})`
    if (typeof j.effort !== 'string' || !CLAUDE_EFFORT_LEVELS.includes(j.effort))
      return `effort must be one of ${CLAUDE_EFFORT_LEVELS.join('|')}`
  }
  return null
}

export const isWaveLaunchJob = (j: unknown): j is WaveLaunchJob => waveLaunchJobProblem(j) === null

/**
 * The `kovo-dispatch --dag` entry fields an approved wave job dictates (model, kernel permission + review, and
 * every optional dispatch field it set), for the backlog drainer's launch manifest.
 */
export function waveJobDagFields(job: WaveLaunchJob): {
  model: string
  allowKernel: boolean
  kernelReview: boolean
} & Omit<WaveLaunchJob, 'brief' | 'lease' | 'model' | 'allowKernel' | 'kernelReview'> {
  const { brief: _brief, lease: _lease, model, allowKernel, kernelReview, ...rest } = job
  return { ...rest, model, allowKernel, kernelReview: kernelReview ?? allowKernel }
}
