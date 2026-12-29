/**
 * The R3-05 reviewer model: ONE setting (`KERNEL_REVIEWER_SETTING`, KERNEL-REVIEWER a), and what happens when the
 * reviewer it names cannot run. One review runs one reviewer; the two models never both review by default.
 *
 * `opus`: the fresh Opus session. `neon`: Gemini Neon High on the AgY node with the most quota (`settingReviewer`), and
 * Opus only when Neon is unavailable:
 *   - no qualified AgY node has quota: Opus reviews at once;
 *   - post-job placement cannot run the session on its node (`POST_JOB_NODE_PIN_UNAVAILABLE`, e.g. `pick: pool_saturated`;
 *     emitted only before the session ran): the pass hops to the next AgY node of `geminiSpilloverLadder` (other qualified
 *     remote nodes by quota, then the dispatcher host `local` when the pool admits a kernel-review session there,
 *     `KERNEL_REVIEW_SPILLOVER_NODE_FALLBACK`), and to an unpinned Opus reviewer once none admits it
 *     (`KERNEL_REVIEW_SPILLOVER_FALLBACK`);
 *   - the Neon session died with neither a verdict nor a commit (`neonSessionFallback`): Opus reviews.
 * A replacement is a fresh independent session whose prompt and `Author-model:` attestation name its own reviewer ID.
 */
import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  LOCAL_NODE,
  geminiSpilloverLadder,
  openAgyNodeStore,
  type AgyNodeRecord,
} from './agy-node-registry.mts'

/** The R3-05 Opus reviewer ID (the pre-merge chain and the post-merge lane). */
export const KERNEL_REVIEW_MODEL = 'claude-opus-5-6'
/** Concrete versioned reviewer ID of an AgY `--model neon` review (`gemini-4-neon` at effort `high`). */
export const KERNEL_REVIEW_NEON_MODEL = 'gemini-4-neon-high'
export type KernelReviewerSetting = 'opus' | 'neon'
/** THE kernel reviewer (KERNEL-REVIEWER a, 2026-12-29): Neon High, Opus only when Neon cannot run. Nothing else names one. */
export const KERNEL_REVIEWER_SETTING: KernelReviewerSetting = 'neon'
/** `reason` of the Neon reviewer the setting selected. */
const NEON_SETTING_REASON = 'setting_neon'
/** `reason` of the Opus reviewer that stands in because no AgY node can run Neon. */
const NEON_UNAVAILABLE_REASON = 'neon_unavailable_fallback'
/** The replacement reviewer's `reason` (KERNEL_REVIEW_MODEL_SELECTED vocabulary). */
const FALLBACK_REASON = 'spillover_node_saturated_fallback'
/** A ladder hop's reviewer `reason`: still the setting's Neon reviewer, carrying the AgY nodes left to try. */
const LADDER_REASON = 'spillover_node_saturated_agy_ladder'
/** post-job-placement.mts POST_JOB_KIND.session: the pool job kind a reviewer session is placed as. */
const SESSION_JOB_KIND = 'kernel-review'
const POOL_SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))
/** post-job-placement.mts NODE_PIN_UNAVAILABLE: the first stderr line of a node-pinned session that never ran. */
const NODE_PIN_UNAVAILABLE = 'POST_JOB_NODE_PIN_UNAVAILABLE'

interface SelectedReviewer {
  readonly kind: 'opus' | 'neon'
  readonly model: string
  readonly reason: string
  readonly sumPct: number | null
  readonly node: string | null
}
/** A neon reviewer re-pinned by the ladder: `remaining` = the AgY nodes still to try, in order. */
interface LadderReviewer extends SelectedReviewer {
  readonly kind: 'neon'
  readonly reason: typeof LADDER_REASON
  readonly node: string
  readonly remaining: readonly string[]
}
export type KernelReviewer = SelectedReviewer | LadderReviewer
/** The ladder's host reads: the AgY registry and the pool's refusal of a local session (null = admitted). */
export interface SpilloverLadderDeps {
  readonly nodes: () => readonly AgyNodeRecord[]
  readonly localRefusal: () => string | null
}
type Spawn = (
  cmd: string,
  args: readonly string[],
  opts: { cwd: string; env: NodeJS.ProcessEnv; encoding: 'utf8' },
) => Pick<SpawnSyncReturns<string>, 'status' | 'stdout' | 'stderr'>
interface SessionResult {
  readonly status: number | null
  readonly stderr?: unknown
}

const opusStandIn = (reason: string, sumPct: number | null = null): KernelReviewer => ({
  kind: 'opus',
  model: KERNEL_REVIEW_MODEL,
  reason,
  sumPct,
  node: null,
})

/** The one reviewer `setting` names: Opus, or Neon on the best AgY node (Opus when no node can take it). */
export function settingReviewer(
  setting: KernelReviewerSetting,
  nodes: () => readonly AgyNodeRecord[],
): KernelReviewer {
  if (setting === 'opus') return opusStandIn('default_opus')
  const [node] = geminiSpilloverLadder(nodes(), '')
  if (node === undefined) return opusStandIn(NEON_UNAVAILABLE_REASON)
  const model = KERNEL_REVIEW_NEON_MODEL
  return { kind: 'neon', model, reason: NEON_SETTING_REASON, sumPct: null, node }
}

/**
 * Opus for a Neon session that ran but failed (non-zero exit: sign-in, quota, a crash). The caller asks only when the
 * session left no verdict and no commit, so nothing Neon decided is ever overruled; null = not such a session.
 */
export function neonSessionFallback(
  stream: string,
  reviewer: KernelReviewer,
  rev: SessionResult,
  opusModel: string,
): { readonly reviewer: KernelReviewer; readonly line: string } | null {
  if (reviewer.kind !== 'neon' || rev.status === 0) return null
  const why = `session_exit_${rev.status ?? 'signal'}`
  return {
    reviewer: { ...opusStandIn(NEON_UNAVAILABLE_REASON), model: opusModel },
    line: `[kovo-dispatch] KERNEL_REVIEW_SPILLOVER_FALLBACK job=${stream} from=${reviewer.node ?? '-'} to=${opusModel} reason=${why}`,
  }
}

/** The placement reason of a node-pin-unavailable session result (`pick: ` prefix dropped), else null. */
function nodePinUnavailableReason(rev: SessionResult): string | null {
  if (rev.status === 0) return null
  const first = String(rev.stderr ?? '').split('\n', 1)[0] ?? ''
  if (!first.startsWith(`${NODE_PIN_UNAVAILABLE} `)) return null
  const why = / reason=(.+?)(?: \([^()]*\))?$/.exec(first)?.[1] ?? 'unknown'
  return why.replace(/^pick: /, '')
}

/**
 * Production ladder reads: the AgY registry under `env` (hermetic: a test runner without
 * its own KOVO_STATE_DIR reads no host state) and a lease-free `pool-scheduler pick --node-name local --dry-run`.
 */
export function spilloverLadderDeps(o: {
  env: NodeJS.ProcessEnv
  repoRoot: string
  spawnSync?: Spawn
}): SpilloverLadderDeps {
  const hermetic = Boolean(
    (o.env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) && !o.env.KOVO_STATE_DIR,
  )
  const spawn: Spawn = o.spawnSync ?? nodeSpawnSync
  return {
    nodes: () => (hermetic ? [] : openAgyNodeStore({ env: o.env }).nodes()),
    localRefusal: () => {
      const args = [
        'pick',
        '--job',
        SESSION_JOB_KIND,
        '--node-name',
        LOCAL_NODE,
        '--dry-run',
        '--json',
      ]
      const r = spawn(process.execPath, [POOL_SCHEDULER, ...args], {
        cwd: o.repoRoot,
        env: o.env,
        encoding: 'utf8',
      })
      const last =
        String(r.stdout ?? '')
          .trim()
          .split('\n')
          .at(-1) ?? ''
      let d: PickAnswer | null
      try {
        d = last ? (JSON.parse(last) as PickAnswer) : null
      } catch (err) {
        return `pick_unparseable (${err instanceof Error ? err.message : String(err)})`
      }
      if (d?.action === 'place' && d.local === true) return null
      if (typeof d?.reason === 'string') return d.reason
      const err = String(r.stderr ?? '')
        .trim()
        .split('\n', 1)[0]
      return `pick_exit_${r.status ?? 'signal'}${err ? ` (${err})` : ''}`
    },
  }
}

type PickAnswer = { action?: unknown; local?: unknown; reason?: unknown }
const token = (why: string) => (/^[\w.:-]+$/.test(why) ? why : JSON.stringify(why))

/**
 * The replacement for the setting's Neon `reviewer` whose pinned session `rev` could not be placed: the next AgY
 * node of the ladder that can admit it (neon, `KERNEL_REVIEW_SPILLOVER_NODE_FALLBACK`), else the unpinned Opus
 * reviewer `opusModel` (`KERNEL_REVIEW_SPILLOVER_FALLBACK`), plus its telemetry line; null = no fallback (fail closed).
 */
export function spilloverNodeFallback(
  stream: string,
  reviewer: KernelReviewer,
  rev: SessionResult,
  opusModel: string,
  deps: SpilloverLadderDeps,
): { readonly reviewer: KernelReviewer; readonly line: string } | null {
  const laddered = 'remaining' in reviewer
  if (reviewer.kind !== 'neon' || !reviewer.node) return null
  if (!laddered && reviewer.reason !== NEON_SETTING_REASON) return null
  const why = nodePinUnavailableReason(rev)
  if (why === null) return null
  const from = reviewer.node
  const ladder = laddered ? reviewer.remaining : geminiSpilloverLadder(deps.nodes(), from)
  const skipped: string[] = []
  for (const [i, node] of ladder.entries()) {
    const refused = node === LOCAL_NODE ? deps.localRefusal() : null
    if (refused !== null) {
      skipped.push(`${node}:${token(refused)}`)
      continue
    }
    const next: LadderReviewer = {
      kind: 'neon',
      model: reviewer.model,
      reason: LADDER_REASON,
      sumPct: reviewer.sumPct,
      node,
      remaining: ladder.slice(i + 1),
    }
    return {
      reviewer: next,
      line: `[kovo-dispatch] KERNEL_REVIEW_SPILLOVER_NODE_FALLBACK job=${stream} from=${from} to=${node} model=${reviewer.model} reason=${token(why)}`,
    }
  }
  const skip = skipped.length ? ` skipped=${skipped.join(',')}` : ''
  return {
    reviewer: { ...opusStandIn(FALLBACK_REASON, reviewer.sumPct), model: opusModel },
    line: `[kovo-dispatch] KERNEL_REVIEW_SPILLOVER_FALLBACK job=${stream} from=${from} to=${opusModel} reason=${token(why)}${skip}`,
  }
}
