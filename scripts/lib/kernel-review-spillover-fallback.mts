/**
 * The R3-05 reviewer model: ONE setting (`KERNEL_REVIEWER_SETTING`, KERNEL-REVIEWER a), and what happens when the
 * reviewer it names cannot run. One review runs one reviewer; the two models never both review by default.
 *
 * `opus`: the fresh Opus session. `neon`: Gemini Neon High on whichever AgY node of `neonNodes` has room first
 * (post-job-placement `runSessionOnNodes`). A full pool is a wait, exactly as long as an Opus session would wait; Opus
 * stands in only for one of these (`StandInReason`):
 *   - `no_qualified_node`: no node is online, signed in to AgY and has Gemini quota (at selection or during the wait);
 *   - `wait_spent`: no such node had room within the wait bound;
 *   - `session_exit_<n>`: the Neon session ran and died with neither a verdict nor a commit;
 *   - `session_oom`: the same, and memory is what ended it (`sessionMemoryKill`).
 * Each logs `KERNEL_REVIEW_SPILLOVER_FALLBACK reason=<it>`. The stand-in is a fresh independent session whose prompt and
 * `Author-model:` attestation name its own reviewer ID.
 *
 * An Opus session that memory ended without a verdict or a commit judged nothing either: it is run again once
 * (`KERNEL_REVIEW_OOM_RERUN`). A chain reruns for memory once, whichever model was killed first; the next kill fails closed.
 */
import { geminiQualifiedNodes, openAgyNodeStore, type AgyNodeRecord } from './agy-node-registry.mts'
import type { NodesUnavailable } from './post-job-placement.mts'
import { OOM_EXIT_CODE } from './worker-memcap.mjs'

/** The R3-05 Opus reviewer ID (the pre-merge chain and the post-merge lane). */
export const KERNEL_REVIEW_MODEL = 'claude-opus-5-6'
/** Concrete versioned reviewer ID of an AgY `--model neon` review (`gemini-4-neon` at effort `high`). */
export const KERNEL_REVIEW_NEON_MODEL = 'gemini-4-neon-high'
export type KernelReviewerSetting = 'opus' | 'neon'
/** THE kernel reviewer (KERNEL-REVIEWER a, 2026-12-29): Neon High, Opus only when Neon cannot run. Nothing else names one. */
export const KERNEL_REVIEWER_SETTING: KernelReviewerSetting = 'neon'

/** The `reason` of a reviewer that runs because memory ended the session before it. */
const SESSION_OOM = 'session_oom'
/** Why Opus reviews in Neon's place. */
type StandInReason =
  | NodesUnavailable['cause']
  | `session_exit_${number | 'signal'}`
  | typeof SESSION_OOM
export interface KernelReviewer {
  readonly kind: 'opus' | 'neon'
  readonly model: string
  /** `setting_neon`, `default_opus`, `explicit_opus`, or the `StandInReason` of an Opus stand-in or rerun. */
  readonly reason: string
  readonly sumPct: number | null
  /** The best Neon node at selection; its session runs on whichever qualified node has room (`POST_JOB_PLACEMENT`). */
  readonly node: string | null
}
interface StandIn {
  readonly reviewer: KernelReviewer
  readonly line: string
}
interface SessionResult {
  readonly status: number | null
  readonly signal?: unknown
  readonly stderr?: unknown
}

const opus = (reason: string, model = KERNEL_REVIEW_MODEL): KernelReviewer => ({
  kind: 'opus',
  model,
  reason,
  sumPct: null,
  node: null,
})

/** Opus in Neon's place, and its telemetry line. */
export function opusStandIn(
  stream: string,
  reason: StandInReason,
  detail: string,
  opusModel = KERNEL_REVIEW_MODEL,
): StandIn {
  return {
    reviewer: opus(reason, opusModel),
    line: `[kovo-dispatch] KERNEL_REVIEW_SPILLOVER_FALLBACK job=${stream} from=${KERNEL_REVIEW_NEON_MODEL} to=${opusModel} reason=${reason} detail=${JSON.stringify(detail)}`,
  }
}

/** The one reviewer `setting` names: Opus, or Neon while an AgY node is qualified to run it (else Opus). */
export function settingReviewer(
  setting: KernelReviewerSetting,
  records: () => readonly AgyNodeRecord[],
): KernelReviewer {
  if (setting === 'opus') return opus('default_opus')
  const [node] = geminiQualifiedNodes(records())
  if (node === undefined) return opus('no_qualified_node')
  const model = KERNEL_REVIEW_NEON_MODEL
  return { kind: 'neon', model, reason: 'setting_neon', sumPct: null, node }
}

/** The kill that dispatch-agy's DONE line reports, also on an exit 0 (the cap killed a child of the session). */
const AGY_OOM_RE = /^\[dispatch-agy\] DONE .* reason=agy-(oom:\S+)/m

/** What says that memory ended this session (the cap's evidence, exit 137 or SIGKILL), else null. */
export function sessionMemoryKill(rev: SessionResult): string | null {
  const said = AGY_OOM_RE.exec(String(rev.stderr ?? ''))?.[1]
  if (said !== undefined) return said
  if (rev.status === OOM_EXIT_CODE) return `exit-${OOM_EXIT_CODE}`
  return rev.status === null && rev.signal === 'SIGKILL' ? 'SIGKILL' : null
}

/**
 * The reviewer that runs the review again after a session that judged nothing: Opus for a Neon session that failed
 * (non-zero exit: sign-in, quota, a crash) or that memory ended, and the same Opus once more after its own memory kill.
 * The caller asks only when the session left no verdict and no commit, so nothing it decided is ever overruled;
 * null = not such a session, or the one rerun for memory is spent.
 */
export function sessionRerun(
  stream: string,
  reviewer: KernelReviewer,
  rev: SessionResult,
  opusModel: string,
): StandIn | null {
  const detail = 'the session left no verdict and no commit'
  const oom = sessionMemoryKill(rev)
  if (reviewer.kind === 'opus') {
    if (oom === null || reviewer.reason === SESSION_OOM) return null
    return {
      reviewer: { ...reviewer, reason: SESSION_OOM },
      line: `[kovo-dispatch] KERNEL_REVIEW_OOM_RERUN job=${stream} model=${reviewer.model} reason=${SESSION_OOM} detail=${JSON.stringify(`${oom}; ${detail}`)}`,
    }
  }
  if (oom !== null) return opusStandIn(stream, SESSION_OOM, `${oom}; ${detail}`, opusModel)
  if (rev.status === 0) return null
  return opusStandIn(stream, `session_exit_${rev.status ?? 'signal'}`, detail, opusModel)
}

/** The AgY registry's records under `env` (hermetic: a test runner without its own KOVO_STATE_DIR reads no host state). */
export function agyRecords(env: NodeJS.ProcessEnv): readonly AgyNodeRecord[] {
  const test = env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT
  return test && !env.KOVO_STATE_DIR ? [] : openAgyNodeStore({ env }).nodes()
}

/** The nodes that can run a Neon review now, most Gemini quota first. */
export const neonNodes = (env: NodeJS.ProcessEnv): readonly string[] =>
  geminiQualifiedNodes(agyRecords(env))
