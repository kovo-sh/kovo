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
 * A route that fails at the transport layer (ssh / spawn error, remote setup exit, no output at all) or reports the
 * CLI login prompt fails over to the next route; when every route fails, the review fails closed as `auth_missing`.
 *
 * Diff + prompt stay on the caller (piped over ssh stdin). Only non-secret argv + the model kill-switch env cross
 * the wire; credentials are never read, copied, or forwarded (the local check is `existsSync` / env presence only).
 * The remote session runs read-only (`--tools Read,Grep,Glob`) in the node's own repo checkout (`layout.repo`).
 */
import { claudeAuthWarning } from './dispatch-claude-auth.mts'
import { remoteDirExpr, remoteLayoutDir } from './kovo-paths.mts'
import {
  REMOTE_PATH_PREFIX,
  SSH_KEEPALIVE_OPTS,
  loadPoolConfig,
  probePool,
  selectNode,
  shellQuote,
} from '../pool-scheduler.mjs'

/** Forces the local `claude` reviewer (same effect as `--local`). */
export const LOCAL_REVIEW_ENV = 'KOVO_OPUS_REVIEW_LOCAL'
/** Pool job kind used to rank reviewer nodes: a read-only, I/O-bound Claude session. */
export const REMOTE_REVIEW_JOB_KIND = 'code-audit'
export const REMOTE_REVIEW_CONNECT_TIMEOUT_SEC = 10
/** Remote exit when the node's repo checkout is missing (no output => fails over like a transport error). */
export const REMOTE_SETUP_EXIT_CODE = 66
/** Reason prefix of a review no authenticated reviewer could run. */
export const AUTH_MISSING_REASON = 'auth_missing'

export const forceLocalReview = env => env[LOCAL_REVIEW_ENV] === '1'

/** `ssh` argv (minus the remote script) for one reviewer node. */
export function remoteReviewSshArgs(host) {
  return [
    '-o',
    'BatchMode=yes',
    '-o',
    `ConnectTimeout=${REMOTE_REVIEW_CONNECT_TIMEOUT_SEC}`,
    ...SSH_KEEPALIVE_OPTS,
    '--',
    host,
  ]
}

/** POSIX remote script: node PATH, cd into the node's read-only repo checkout, exec claude with the pinned argv. */
export function buildRemoteReviewScript({ repoDir, claudeArgs, killSwitchEnv }) {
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
export function rankReviewNodes(nodes, select = selectNode) {
  let rest = nodes.filter(n => n.online && !n.local && !n.interactive && n.hasClaude)
  const ranked = []
  while (rest.length) {
    const d = select(rest, REMOTE_REVIEW_JOB_KIND, {}, { requiredCap: 'claude' })
    const pick = d?.action === 'place' ? rest.find(n => n.name === d.node) : undefined
    if (!pick) break
    ranked.push(pick)
    rest = rest.filter(n => n !== pick)
  }
  return [...ranked, ...rest]
}

/** Why a configured remote headless node is not a reviewer candidate (null when it is one). */
function skipNote(n) {
  if (!n.online) return `remote:${n.name} offline (${n.offlineReason ?? 'probe failed'})`
  if (!n.hasClaude) return `remote:${n.name} has no claude`
  return null
}

/**
 * Ordered reviewer routes `{ id, cmd, args, remote }` plus `notes` (why nodes were skipped). deps: `loadPool`,
 * `probe`, `select`, `authWarning` (tests).
 */
export async function planReviewRoutes({ env, claudeArgs, killSwitchEnv }, deps = {}) {
  const {
    loadPool = loadPoolConfig,
    probe = probePool,
    select = selectNode,
    authWarning = claudeAuthWarning,
  } = deps
  const local = { id: 'local', cmd: 'claude', args: claudeArgs, remote: false }
  if (forceLocalReview(env)) return { routes: [local], notes: [] }
  const notes = []
  const routes = []
  let headless = []
  try {
    headless = loadPool({ env }).filter(n => !n.local && !n.interactive)
  } catch (err) {
    notes.push(`pool config unreadable (${err?.message ?? err})`)
  }
  if (headless.length) {
    const { nodes } = await probe({ nodes: headless })
    for (const n of nodes) {
      const note = skipNote(n)
      if (note) notes.push(note)
    }
    for (const n of rankReviewNodes(nodes, select)) {
      try {
        const script = buildRemoteReviewScript({
          repoDir: remoteLayoutDir(n, 'repo'),
          claudeArgs,
          killSwitchEnv,
        })
        routes.push({
          id: `remote:${n.name}`,
          cmd: env.KOVO_SSH_BIN || 'ssh',
          args: [...remoteReviewSshArgs(n.host ?? n.name), script],
          remote: true,
        })
      } catch (err) {
        notes.push(`remote:${n.name} layout invalid (${err?.message ?? err})`)
      }
    }
  }
  const warning = authWarning(env)
  if (warning) notes.push(`local: no claude credentials (${AUTH_MISSING_REASON})`)
  else routes.push(local)
  return { routes, notes }
}

/**
 * One router per review run: the route plan is probed once (memoized across concurrent shards) and a route that
 * failed at the transport/auth layer is skipped by later shards of the same run.
 */
export function createReviewRouter(opts, deps = {}) {
  let planned = null
  const failedRoutes = new Set()
  return {
    // A planning error becomes a fail-closed note (no routes), never a crashed or silently clean review.
    plan: () =>
      (planned ??= planReviewRoutes(opts, deps).catch(err => ({
        routes: [],
        notes: [`route planning failed (${err?.message ?? err})`],
      }))),
    markFailed: id => failedRoutes.add(id),
    hasFailed: id => failedRoutes.has(id),
  }
}

/** Fail-closed reason when no route produced a review: every attempt + every skipped node, never an empty pass. */
export function noReviewerReason(notes, failures) {
  const detail = [...failures, ...notes].join('; ') || 'no reviewer routes configured'
  return `${AUTH_MISSING_REASON}: no reachable authenticated claude reviewer (${detail})`
}
