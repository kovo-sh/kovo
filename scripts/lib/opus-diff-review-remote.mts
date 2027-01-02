/**
 * Reviewer routing for scripts/opus-diff-review.mjs: run the pinned-Opus `claude -p` reviewer on an authenticated
 * remote headless pool node instead of the caller host.
 *
 * The coordinator's merge-queue daemon has no Claude login (no credentials file, no ANTHROPIC_* env), so a local
 * `claude -p` answers `Not logged in · Please run /login`. The remote headless nodes in the pool registry
 * (~/.config/kovo/compute-pool.json) hold the login their dispatched jobs use and accept BatchMode ssh: the env file a
 * job sources on its node (post-job-remote-session.mts `ANTHROPIC_ENV_SH`), else the node's own `/login`. The probe and
 * the review source the same file there; nothing of it is read back or sent.
 *
 * Route order (`planReviewRoutes`): the regular Opus standard-login routes first, the proxy only behind them.
 *   1. `--local` / KOVO_OPUS_REVIEW_LOCAL=1: local `claude` only.
 *   2. Online remote headless nodes advertising `claude`, ranked by pool-scheduler `selectNode` headroom
 *      (`code-audit` job kind: a read-only Claude session); online nodes below the admission floor follow. A
 *      `brokerNode: true` entry is never a route (noted `broker_node`).
 *   3. Local `claude`, only when this host shows a credential (scripts/lib/dispatch-claude-auth.mts presence check).
 *   4. `proxy`: local `claude` through the dispatch workers' Claude proxy custody (scripts/lib/dispatch-cyber-env.mts
 *      `loadCyberEnv`). The proxy base URL + auth token ride the claude child env only (`reviewRouteEnv`), never
 *      argv, logs, or the plan; the reviewer's pinned `--model` is unchanged (the proxy carries auth only). A missing
 *      or incomplete custody file is noted `proxy: cyber-env-missing (<detail>)`; a recorded proxy quota outage
 *      (scripts/lib/review-proxy-outage.mts) is noted and skips the route until its probe is due.
 * A route that reports the CLI login prompt or a typed quota outage (HTTP 429 / 503 API error), or a proxy / remote
 * route that fails at the transport layer (ssh / spawn error, remote setup exit, no output at all), fails over to the
 * next route. When every route fails, the review defers: `auth_missing` when a login failed or no route existed,
 * else the replayable quota outage; the reason names every failed route. Codex never reviews.
 *
 * Diff + prompt stay on the caller (piped over ssh stdin). Only non-secret argv + the model kill-switch env cross
 * the wire; credentials are never read, copied, or forwarded (the local check is `existsSync` / env presence only).
 *
 * Reviewed tree: the read-only session (`--tools Read,Grep,Glob`) must read the exact reviewed head, never whatever
 * the node's own checkout (`layout.repo`) holds. Before a remote route runs, `materialise()` probes the node for a
 * Claude login (none: the route fails over at once, and is tried again as soon as the node has one) and for the head commit and, when absent, ships it as a secret-free git bundle (`^base` when the node has base) fetched into
 * `layout.repo`'s object store (no ref written). The review script then adds a throwaway detached worktree at the
 * head sha, runs claude inside it, and removes it on exit. A head that cannot be materialised fails the route over as
 * a transport failure: a remote review never runs against the wrong tree.
 */
import { spawn } from 'node:child_process'
import { mkdtempSync, openSync, closeSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { CLAUDE_LOGIN_PRESENT_SH, claudeAuthWarning } from './dispatch-claude-auth.mts'
import { CYBER_SHADOWING_ENV, OPUS_CYBER_MODEL, loadCyberEnv } from './dispatch-cyber-env.mts'
import type { CyberEnv } from './dispatch-cyber-env.mts'
import { REVIEWER_OUTAGE_REASON, outageGate, readOutage } from './review-proxy-outage.mts'
import type { OutageState } from './review-proxy-outage.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'
import { REMOTE_PATH_PREFIX, remoteDirExpr, remoteLayoutDir, remoteTmpExpr } from './kovo-paths.mts'
import { BROKER_NODE_REASON, isBrokerNode, loadPoolConfig } from './pool-registry.mts'
import { byPlacementTier } from './pool-placement-tier.mts'
import { remoteWorktreeLifecycle } from './pool-remote-run.mts'
import { ANTHROPIC_ENV_SH } from './post-job-remote-session.mts'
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
const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err))
const loadScheduler = async () =>
  (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as Scheduler

/** Forces the local `claude` reviewer (same effect as `--local`). */
export const LOCAL_REVIEW_ENV = 'KOVO_OPUS_REVIEW_LOCAL'
/** Reason prefix of a review no authenticated reviewer could run. */
export const AUTH_MISSING_REASON = 'auth_missing'
/** Pool job kind used to rank reviewer nodes: a read-only, I/O-bound Claude session. */
const REMOTE_REVIEW_JOB_KIND = 'code-audit'
const REMOTE_REVIEW_CONNECT_TIMEOUT_SEC = 10
/** Remote exit when the node's repo checkout / reviewed head worktree is missing (no output => transport failover). */
const REMOTE_SETUP_EXIT_CODE = 66
/** Head probe ssh round trip (connect + two `git cat-file`). */
const REMOTE_HEAD_PROBE_TIMEOUT_MS = 30_000
/** Head bundle upload + remote `git fetch` (a full bundle when the node lacks base). */
const REMOTE_HEAD_SHIP_TIMEOUT_MS = 600_000
const REVIEW_HEAD_MARKER = 'kovo-review-head'
const COMMIT_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

/** The commit range under review: `sha` is the tree every reviewer route must read, `repoDir` the caller checkout. */
export interface ReviewedHead {
  readonly repoDir: string
  readonly base: string
  readonly sha: string
}
interface ReviewRouteBase {
  readonly id: string
  readonly cmd: string
  readonly args: readonly string[]
  /** Make the reviewed head readable on the route's host: null when ready, else the transport failure reason. */
  readonly materialise: () => Promise<string | null>
}
/**
 * `proxy`: local claude with the proxy custody in its child env (a closure: the values never sit in plan data);
 * `remote`: ssh to a pool node; `local`: local claude on this host's own login.
 */
export type ReviewRoute =
  | (ReviewRouteBase & {
      readonly kind: 'proxy'
      readonly childEnv: (base: Readonly<Env>) => Env
    })
  | (ReviewRouteBase & { readonly kind: 'remote' })
  | (ReviewRouteBase & { readonly kind: 'local' })

/** The reviewer child env for `route`: the proxy custody replaces inherited auth; other routes inherit `base`. */
export function reviewRouteEnv(route: ReviewRoute, base: Readonly<Env>): Env {
  switch (route.kind) {
    case 'proxy':
      return route.childEnv(base)
    case 'remote':
    case 'local':
      return { ...base }
    default:
      return assertNever(route)
  }
}

/**
 * Whether a failed attempt falls through to the next route: a login prompt or a typed quota outage (another route
 * may hold another account) always does; a transport failure (spawn error, silent non-zero exit, unmaterialised head)
 * only on the proxy / remote routes. A local crash never does.
 */
export function reviewRouteFailsOver(
  route: ReviewRoute,
  failover: 'auth' | 'outage' | 'transport' | null,
): boolean {
  if (failover === 'auth' || failover === 'outage') return true
  if (failover === null) return false
  switch (route.kind) {
    case 'proxy':
    case 'remote':
      return true
    case 'local':
      return false
    default:
      return assertNever(route)
  }
}

function assertNever(x: never): never {
  throw new TypeError(`unhandled reviewer route ${JSON.stringify(x)}`)
}
export interface ReviewPlan {
  readonly routes: readonly ReviewRoute[]
  readonly notes: readonly string[]
}
export interface ReviewRouteOpts {
  readonly env: Env
  readonly claudeArgs: readonly string[]
  readonly killSwitchEnv: Readonly<Record<string, string>>
  readonly reviewed: ReviewedHead
}
export interface ReviewRouteDeps {
  readonly loadPool?: (opts: { env: Env }) => readonly PoolNodeConfig[]
  readonly probe?: ProbePool
  readonly select?: SelectNode
  readonly authWarning?: (env: Env) => string | null
  /** Proxy custody loader (tests); default `loadCyberEnv(OPUS_CYBER_MODEL, env)`. */
  readonly proxyCustody?: (env: Env) => CyberEnv
  /** Recorded proxy quota outage (tests); default `readOutage(resolveStateDir(env), 'proxy')`. */
  readonly proxyOutage?: (env: Env) => OutageState
  readonly now?: () => number
}

/** The proxy route from loaded custody, or the typed `cyber-env-missing` note (detail never holds a value). */
function proxyRoute(
  custody: CyberEnv,
  claudeArgs: readonly string[],
): { route: ReviewRoute; note: null } | { route: null; note: string } {
  if (!custody.ok) return { route: null, note: `proxy: ${custody.reason} (${custody.detail})` }
  const { authEnv } = custody
  return {
    note: null,
    route: {
      kind: 'proxy',
      id: 'proxy',
      cmd: 'claude',
      args: claudeArgs,
      materialise: async () => null,
      childEnv: base => {
        const env: Env = { ...base }
        for (const k of CYBER_SHADOWING_ENV) delete env[k]
        return Object.assign(env, authEnv)
      },
    },
  }
}

/**
 * POSIX remote script: node PATH, add a throwaway detached worktree of the node's repo at the reviewed head sha
 * (shipped by `materialise()`), run claude with the pinned argv inside it, and remove the worktree on exit.
 */
function buildRemoteReviewScript(
  repoDir: string,
  tmpExpr: string,
  { claudeArgs, killSwitchEnv, reviewed }: ReviewRouteOpts,
  shellQuote: Scheduler['shellQuote'],
): string {
  const envArgs = Object.entries(killSwitchEnv).map(([k, v]) => `${k}=${shellQuote(v)}`)
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    ANTHROPIC_ENV_SH,
    `REMOTE_REPO=${remoteDirExpr(repoDir)}`,
    `SHA=${shellQuote(reviewed.sha)}`,
    `KT=${tmpExpr}`,
    `mkdir -p "$KT" && TD=$(mktemp -d "$KT/kovo-review-XXXXXX") || exit ${REMOTE_SETUP_EXIT_CODE}`,
    'WT="$TD/wt"',
    // Same flock-serialised lifecycle as the pool's gate / job / exec scripts on this node's repo (never bare git).
    remoteWorktreeLifecycle(REMOTE_SETUP_EXIT_CODE),
    `trap 'remote_worktree remove "$WT" >/dev/null 2>&1; rm -rf "$TD"' EXIT`,
    "trap 'exit 143' HUP INT TERM",
    `remote_worktree add --quiet --detach "$WT" "$SHA" </dev/null >/dev/null 2>&1 || exit ${REMOTE_SETUP_EXIT_CODE}`,
    `cd "$WT" || exit ${REMOTE_SETUP_EXIT_CODE}`,
    `env ${envArgs.join(' ')} claude ${claudeArgs.map(shellQuote).join(' ')}`,
  ].join('; ')
}

/**
 * Remote probe: prints `<marker> <has login 0|1> [<has head 0|1> <has base 0|1>]`. A node with neither the env file's
 * login nor its own stops
 * there (no head shipped, no worktree, no `claude` start); a missing repo checkout exits setup.
 */
function buildHeadProbeScript(
  repoDir: string,
  { sha, base }: ReviewedHead,
  q: Scheduler['shellQuote'],
) {
  return [
    ANTHROPIC_ENV_SH,
    `${CLAUDE_LOGIN_PRESENT_SH} || { echo "${REVIEW_HEAD_MARKER} 0"; exit 0; }`,
    `R=${remoteDirExpr(repoDir)}`,
    `git -C "$R" rev-parse --git-dir >/dev/null 2>&1 || exit ${REMOTE_SETUP_EXIT_CODE}`,
    `h=0; git -C "$R" cat-file -e ${q(`${sha}^{commit}`)} 2>/dev/null && h=1`,
    `b=0; git -C "$R" cat-file -e ${q(`${base}^{commit}`)} 2>/dev/null && b=1`,
    `echo "${REVIEW_HEAD_MARKER} 1 $h $b"`,
  ].join('; ')
}

/** Remote fetch of the bundle on stdin into the repo's object store (no ref written, no FETCH_HEAD). */
function buildHeadShipScript(
  repoDir: string,
  tmpExpr: string,
  bundleRef: string,
  sha: string,
  q: Scheduler['shellQuote'],
): string {
  return [
    `R=${remoteDirExpr(repoDir)}`,
    `KT=${tmpExpr}`,
    `mkdir -p "$KT" && B=$(mktemp "$KT/kovo-review-bundle-XXXXXX") || exit ${REMOTE_SETUP_EXIT_CODE}`,
    `trap 'rm -f "$B"' EXIT`,
    `cat >"$B" || exit ${REMOTE_SETUP_EXIT_CODE}`,
    `git -C "$R" fetch --quiet --no-tags --no-write-fetch-head "$B" ${q(bundleRef)} </dev/null || exit ${REMOTE_SETUP_EXIT_CODE}`,
    `git -C "$R" cat-file -e ${q(`${sha}^{commit}`)} || exit ${REMOTE_SETUP_EXIT_CODE}`,
  ].join('; ')
}

interface CmdResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}
/** Async child run (never blocks concurrent shards' watchdogs); a timeout kills the child and reports code null. */
function runCmd(
  cmd: string,
  args: readonly string[],
  {
    cwd,
    env,
    stdinFd,
    timeoutMs,
  }: { cwd: string; env: Env; stdinFd: number | 'ignore'; timeoutMs: number },
): Promise<CmdResult> {
  return new Promise(done => {
    const child = spawn(cmd, args, { cwd, env, stdio: [stdinFd, 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
    child.stdout?.on('data', (c: Buffer) => void (stdout += c.toString('utf8')))
    child.stderr?.on('data', (c: Buffer) => void (stderr += c.toString('utf8')))
    child.on('error', err => {
      clearTimeout(timer)
      done({ code: null, stdout, stderr: `${stderr}${errorText(err)}` })
    })
    child.on('close', code => {
      clearTimeout(timer)
      done({ code, stdout, stderr })
    })
  })
}

const cmdFailure = (step: string, r: CmdResult) =>
  `head materialise failed: ${step} exit ${r.code ?? 'timeout'}${r.stderr.trim() ? ` (${r.stderr.trim().split('\n').at(-1)})` : ''}`

interface MaterialiseTarget {
  readonly host: string
  readonly repoDir: string
  readonly tmpExpr: string
  readonly sshArgs: readonly string[]
  readonly sshBin: string
}

/**
 * Make `reviewed.sha` present in the node's repo: probe, and when absent ship a secret-free bundle of it
 * (incremental `^base` when the node has base) through a temporary caller-side ref that is always deleted.
 */
async function materialiseHead(
  target: MaterialiseTarget,
  { env, reviewed }: ReviewRouteOpts,
  q: Scheduler['shellQuote'],
): Promise<string | null> {
  const { host, repoDir, tmpExpr, sshArgs, sshBin } = target
  const ssh = (script: string, stdinFd: number | 'ignore', timeoutMs: number) =>
    runCmd(sshBin, [...sshArgs, '--', host, script], {
      cwd: reviewed.repoDir,
      env,
      stdinFd,
      timeoutMs,
    })
  const probe = await ssh(
    buildHeadProbeScript(repoDir, reviewed, q),
    'ignore',
    REMOTE_HEAD_PROBE_TIMEOUT_MS,
  )
  const line = probe.stdout.split('\n').find(l => l.startsWith(`${REVIEW_HEAD_MARKER} `))
  if (probe.code !== 0 || !line) return cmdFailure('probe', probe)
  const [, hasLogin, hasHead, hasBase] = line.trim().split(' ')
  if (hasLogin === '0') return `${AUTH_MISSING_REASON}: no Claude login on this node`
  if (hasHead === '1') return null
  const local = mkdtempSync(join(tmpdir(), 'kovo-review-bundle-'))
  const ref = `refs/kovo-review/${local.split('-').at(-1)}`
  const git = (args: string[]) =>
    runCmd('git', ['-C', reviewed.repoDir, ...args], {
      cwd: reviewed.repoDir,
      env,
      stdinFd: 'ignore',
      timeoutMs: REMOTE_HEAD_SHIP_TIMEOUT_MS,
    })
  let refCreated = false
  try {
    const upd = await git(['update-ref', ref, reviewed.sha])
    if (upd.code !== 0) return cmdFailure('git update-ref', upd)
    refCreated = true
    const bundle = join(local, 'head.bundle')
    const made = await git([
      'bundle',
      'create',
      '-q',
      bundle,
      ...(hasBase === '1' ? [`^${reviewed.base}`] : []),
      ref,
    ])
    if (made.code !== 0) return cmdFailure('git bundle', made)
    const fd = openSync(bundle, 'r')
    try {
      const shipped = await ssh(
        buildHeadShipScript(repoDir, tmpExpr, ref, reviewed.sha, q),
        fd,
        REMOTE_HEAD_SHIP_TIMEOUT_MS,
      )
      return shipped.code === 0 ? null : cmdFailure('ship', shipped)
    } finally {
      closeSync(fd)
    }
  } finally {
    if (refCreated) await git(['update-ref', '-d', ref])
    rmSync(local, { recursive: true, force: true })
  }
}

/**
 * Online remote headless `claude` nodes, best first: repeated `selectNode` picks (machine order, then headroom),
 * then the online capable nodes the admission floor refused, in machine order (a busy reviewer still beats no review).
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
  return [...ranked, ...rest.toSorted(byPlacementTier)]
}

/** Why a configured remote headless node is not a reviewer candidate (null when it is one). */
function skipNote(n: ProbedNode): string | null {
  if (!n.online) return `remote:${n.name} offline (${n.offlineReason ?? 'probe failed'})`
  if (n.hasClaude !== true) return `remote:${n.name} has no claude`
  return null
}

/** Ordered reviewer routes plus `notes` (why nodes were skipped). `deps` inject the pool + auth check (tests). */
export async function planReviewRoutes(
  opts: ReviewRouteOpts,
  deps: ReviewRouteDeps = {},
): Promise<ReviewPlan> {
  const { env, claudeArgs, reviewed } = opts
  // The local route runs with cwd = the reviewed checkout (the caller's --cwd): nothing to materialise.
  const local: ReviewRoute = {
    kind: 'local',
    id: 'local',
    cmd: 'claude',
    args: claudeArgs,
    materialise: async () => null,
  }
  if (env[LOCAL_REVIEW_ENV] === '1') return { routes: [local], notes: [] }
  const scheduler = await loadScheduler()
  const {
    loadPool = loadPoolConfig,
    probe = scheduler.probePool,
    select = scheduler.selectNode,
    authWarning = claudeAuthWarning,
    proxyCustody = (e: Env) => loadCyberEnv(OPUS_CYBER_MODEL, e),
    proxyOutage = (e: Env) => readOutage(resolveStateDir(e), 'proxy'),
    now = Date.now,
  } = deps
  const notes: string[] = []
  const routes: ReviewRoute[] = []
  let headless: PoolNodeConfig[] = []
  if (!COMMIT_SHA_RE.test(reviewed.sha) || !COMMIT_SHA_RE.test(reviewed.base)) {
    notes.push(
      `remote: reviewed range ${reviewed.base}..${reviewed.sha} is not a full commit sha pair`,
    )
  } else {
    try {
      headless = loadPool({ env }).filter(n => !n.local && !n.interactive)
      // A brokerNode (even from an injected pool) is never probed or ssh'd into for a review.
      for (const n of headless.filter(isBrokerNode))
        notes.push(`remote:${n.name} skipped (${BROKER_NODE_REASON})`)
      headless = headless.filter(n => !isBrokerNode(n))
    } catch (err) {
      notes.push(`pool config unreadable (${errorText(err)})`)
    }
  }
  if (headless.length) {
    const { nodes } = await probe({ nodes: headless })
    for (const n of nodes) {
      const note = skipNote(n)
      if (note) notes.push(note)
    }
    for (const n of rankReviewNodes(nodes, select)) {
      try {
        const repoDir = remoteLayoutDir(n, 'repo')
        const tmpExpr = remoteTmpExpr(n.layout ?? {})
        const script = buildRemoteReviewScript(repoDir, tmpExpr, opts, scheduler.shellQuote)
        const sshArgs = [
          '-o',
          'BatchMode=yes',
          '-o',
          `ConnectTimeout=${REMOTE_REVIEW_CONNECT_TIMEOUT_SEC}`,
          ...scheduler.SSH_KEEPALIVE_OPTS,
        ]
        const host = n.host ?? n.name
        const sshBin = env.KOVO_SSH_BIN || 'ssh'
        const target: MaterialiseTarget = { host, repoDir, tmpExpr, sshArgs, sshBin }
        // Memoized: concurrent shards of one run share a single probe/ship per node.
        let materialised: Promise<string | null> | null = null
        routes.push({
          kind: 'remote',
          id: `remote:${n.name}`,
          cmd: sshBin,
          args: [...sshArgs, '--', host, script],
          materialise: () =>
            (materialised ??= materialiseHead(target, opts, scheduler.shellQuote).catch(
              (err: unknown) => `head materialise failed: ${errorText(err)}`,
            )),
        })
      } catch (err) {
        notes.push(`remote:${n.name} layout invalid (${errorText(err)})`)
      }
    }
  }
  if (authWarning(env)) notes.push(`local: no claude credentials (${AUTH_MISSING_REASON})`)
  else routes.push(local)
  // The proxy runs last (like the local route, cwd = the reviewed checkout): only when every standard route failed.
  const proxy = proxyRoute(proxyCustody(env), claudeArgs)
  if (!proxy.route) notes.push(proxy.note)
  else {
    const gate = outageGate('proxy', proxyOutage(env), now())
    if (gate.note) notes.push(gate.note)
    if (gate.kind === 'use') routes.push(proxy.route)
  }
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

export { REVIEWER_OUTAGE_REASON }

/**
 * Fail-closed reason when no route produced a review: every attempt + every skipped node, never an empty pass.
 * `outage`: at least one route answered a typed outage (the review defers, replayable), whatever the others said.
 */
export function noReviewerReason(
  notes: readonly string[],
  failures: readonly string[],
  cause: 'auth' | 'outage',
): string {
  const detail = [...failures, ...notes].join('; ') || 'no reviewer routes configured'
  return cause === 'outage'
    ? `${REVIEWER_OUTAGE_REASON}: every reviewer route is out of quota or unavailable (${detail})`
    : `${AUTH_MISSING_REASON}: no reachable authenticated claude reviewer (${detail})`
}
