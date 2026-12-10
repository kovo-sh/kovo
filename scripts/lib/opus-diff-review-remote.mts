/**
 * Reviewer routing for scripts/opus-diff-review.mjs: run the pinned-Opus `claude -p` reviewer on an authenticated
 * remote headless pool node instead of the caller host.
 *
 * The coordinator's merge-queue daemon has no Claude login (no credentials file, no ANTHROPIC_* env), so a local
 * `claude -p` answers `Not logged in · Please run /login`. The remote headless nodes in the pool registry
 * (~/.config/kovo/compute-pool.json) already hold their own native `/login` custody and accept BatchMode ssh.
 *
 * Route order (`planReviewRoutes`):
 *   1. `--local` / KOVO_OPUS_REVIEW_LOCAL=1: local `claude` only.
 *   2. Online remote headless nodes advertising `claude`, ranked by pool-scheduler `selectNode` headroom
 *      (`code-audit` job kind: a read-only Claude session); online nodes below the admission floor follow.
 *   3. Local `claude`, only when this host shows a credential (scripts/lib/dispatch-claude-auth.mts presence check).
 * A route that reports the CLI login prompt, or a remote route that fails at the transport layer (ssh / spawn
 * error, remote setup exit, no output at all), fails over to the next route; when every route fails, the review
 * fails closed as `auth_missing`.
 *
 * Diff + prompt stay on the caller (piped over ssh stdin). Only non-secret argv + the model kill-switch env cross
 * the wire; credentials are never read, copied, or forwarded (the local check is `existsSync` / env presence only).
 * The remote session runs read-only (`--tools Read,Grep,Glob`) in the node's own repo checkout (`layout.repo`).
 */
import { claudeAuthWarning } from './dispatch-claude-auth.mts'
import { REMOTE_PATH_PREFIX, remoteDirExpr, remoteLayoutDir } from './kovo-paths.mts'
import { loadPoolConfig } from './pool-registry.mts'
import type { PoolNodeConfig } from './pool-registry.mts'

type Env = Record<string, string | undefined>
/** probePool() node state; only the fields read here are typed. */
interface ProbedNode extends PoolNodeConfig {
  readonly online: boolean
  readonly offlineReason?: string
  readonly hasClaude?: boolean
}
interface PlacementDecision {
  readonly action: 'place' | 'wait'
  readonly node?: string
}
type SelectNode = (
  nodes: readonly ProbedNode[],
  jobKind: string,
  inflightByNode: Record<string, never>,
  opts: { requiredCap: string },
) => PlacementDecision
type ProbePool = (opts: {
  nodes: readonly PoolNodeConfig[]
}) => Promise<{ nodes: readonly ProbedNode[] }>
interface Scheduler {
  readonly SSH_KEEPALIVE_OPTS: readonly string[]
  readonly probePool: ProbePool
  readonly selectNode: SelectNode
  readonly shellQuote: (value: string) => string
}
/**
 * pool-scheduler.mjs ships no typings (tsconfig has no allowJs) and sits in an import cycle with this module's
 * importers: load it lazily (typed dynamic import) when a route plan is first needed, never at module load.
 */
const loadScheduler = async () =>
  (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as Scheduler

/** Forces the local `claude` reviewer (same effect as `--local`). */
export const LOCAL_REVIEW_ENV = 'KOVO_OPUS_REVIEW_LOCAL'
/** Reason prefix of a review no authenticated reviewer could run. */
export const AUTH_MISSING_REASON = 'auth_missing'
/** Pool job kind used to rank reviewer nodes: a read-only, I/O-bound Claude session. */
const REMOTE_REVIEW_JOB_KIND = 'code-audit'
const REMOTE_REVIEW_CONNECT_TIMEOUT_SEC = 10
/** Remote exit when the node's repo checkout is missing (no output => fails over like a transport error). */
const REMOTE_SETUP_EXIT_CODE = 66

export interface ReviewRoute {
  readonly id: string
  readonly cmd: string
  readonly args: readonly string[]
  readonly remote: boolean
}
export interface ReviewPlan {
  readonly routes: readonly ReviewRoute[]
  readonly notes: readonly string[]
}
export interface ReviewRouteOpts {
  readonly env: Env
  readonly claudeArgs: readonly string[]
  readonly killSwitchEnv: Readonly<Record<string, string>>
}
export interface ReviewRouteDeps {
  readonly loadPool?: (opts: { env: Env }) => readonly PoolNodeConfig[]
  readonly probe?: ProbePool
  readonly select?: SelectNode
  readonly authWarning?: (env: Env) => string | null
}

/** POSIX remote script: node PATH, cd into the node's read-only repo checkout, exec claude with the pinned argv. */
function buildRemoteReviewScript(
  repoDir: string,
  { claudeArgs, killSwitchEnv }: ReviewRouteOpts,
  shellQuote: Scheduler['shellQuote'],
): string {
  const envArgs = Object.entries(killSwitchEnv).map(([k, v]) => `${k}=${shellQuote(v)}`)
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `cd ${remoteDirExpr(repoDir)} || exit ${REMOTE_SETUP_EXIT_CODE}`,
    `exec env ${envArgs.join(' ')} claude ${claudeArgs.map(shellQuote).join(' ')}`,
  ].join('; ')
}

/**
 * Online remote headless `claude` nodes, best first: repeated `selectNode` picks (headroom order), then the online
 * capable nodes the admission floor refused (a busy reviewer still beats no review).
 */
function rankReviewNodes(nodes: readonly ProbedNode[], select: SelectNode): ProbedNode[] {
  let rest = nodes.filter(n => n.online && !n.local && !n.interactive && n.hasClaude === true)
  const ranked: ProbedNode[] = []
  while (rest.length) {
    const d = select(rest, REMOTE_REVIEW_JOB_KIND, {}, { requiredCap: 'claude' })
    const pick = d.action === 'place' ? rest.find(n => n.name === d.node) : undefined
    if (!pick) break
    ranked.push(pick)
    rest = rest.filter(n => n !== pick)
  }
  return [...ranked, ...rest]
}

/** Why a configured remote headless node is not a reviewer candidate (null when it is one). */
function skipNote(n: ProbedNode): string | null {
  if (!n.online) return `remote:${n.name} offline (${n.offlineReason ?? 'probe failed'})`
  if (n.hasClaude !== true) return `remote:${n.name} has no claude`
  return null
}

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/** Ordered reviewer routes plus `notes` (why nodes were skipped). `deps` inject the pool + auth check (tests). */
export async function planReviewRoutes(
  opts: ReviewRouteOpts,
  deps: ReviewRouteDeps = {},
): Promise<ReviewPlan> {
  const { env, claudeArgs } = opts
  const local: ReviewRoute = { id: 'local', cmd: 'claude', args: claudeArgs, remote: false }
  if (env[LOCAL_REVIEW_ENV] === '1') return { routes: [local], notes: [] }
  const scheduler = await loadScheduler()
  const {
    loadPool = loadPoolConfig,
    probe = scheduler.probePool,
    select = scheduler.selectNode,
    authWarning = claudeAuthWarning,
  } = deps
  const notes: string[] = []
  const routes: ReviewRoute[] = []
  let headless: PoolNodeConfig[] = []
  try {
    headless = loadPool({ env }).filter(n => !n.local && !n.interactive)
  } catch (err) {
    notes.push(`pool config unreadable (${errorText(err)})`)
  }
  if (headless.length) {
    const { nodes } = await probe({ nodes: headless })
    for (const n of nodes) {
      const note = skipNote(n)
      if (note) notes.push(note)
    }
    for (const n of rankReviewNodes(nodes, select)) {
      try {
        const script = buildRemoteReviewScript(
          remoteLayoutDir(n, 'repo'),
          opts,
          scheduler.shellQuote,
        )
        const sshArgs = [
          '-o',
          'BatchMode=yes',
          '-o',
          `ConnectTimeout=${REMOTE_REVIEW_CONNECT_TIMEOUT_SEC}`,
          ...scheduler.SSH_KEEPALIVE_OPTS,
        ]
        routes.push({
          id: `remote:${n.name}`,
          cmd: env.KOVO_SSH_BIN || 'ssh',
          args: [...sshArgs, '--', n.host ?? n.name, script],
          remote: true,
        })
      } catch (err) {
        notes.push(`remote:${n.name} layout invalid (${errorText(err)})`)
      }
    }
  }
  if (authWarning(env)) notes.push(`local: no claude credentials (${AUTH_MISSING_REASON})`)
  else routes.push(local)
  return { routes, notes }
}

export interface ReviewRouter {
  plan(): Promise<ReviewPlan>
  markFailed(id: string): void
  hasFailed(id: string): boolean
}

/**
 * One router per review run: the route plan is probed once (memoized across concurrent shards) and a route that
 * failed at the transport/auth layer is skipped by later shards of the same run.
 */
export function createReviewRouter(
  opts: ReviewRouteOpts,
  deps: ReviewRouteDeps = {},
): ReviewRouter {
  let planned: Promise<ReviewPlan> | null = null
  const failedRoutes = new Set<string>()
  return {
    // A planning error becomes a fail-closed note (no routes), never a crashed or silently clean review.
    plan: () =>
      (planned ??= planReviewRoutes(opts, deps).catch((err: unknown) => ({
        routes: [],
        notes: [`route planning failed (${errorText(err)})`],
      }))),
    markFailed: id => void failedRoutes.add(id),
    hasFailed: id => failedRoutes.has(id),
  }
}

/** Fail-closed reason when no route produced a review: every attempt + every skipped node, never an empty pass. */
export function noReviewerReason(notes: readonly string[], failures: readonly string[]): string {
  const detail = [...failures, ...notes].join('; ') || 'no reviewer routes configured'
  return `${AUTH_MISSING_REASON}: no reachable authenticated claude reviewer (${detail})`
}
