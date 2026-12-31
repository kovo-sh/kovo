/**
 * kovo-paths: the ONE Kovo host-path layout contract (repo, foundry, data, state, tmp, worktrees, warm farm,
 * VM cache) for the coordinator and every pool node. scripts/lib/kovo-paths.sh is its fail-closed shell entry.
 *
 * Precedence, every key: explicit flag > the pool node's registry `layout` (scripts/lib/pool-registry.mts) >
 * the EXECUTING node's `KOVO_*_DIR` env > the canonical default. A coordinator cannot read a remote node's env,
 * so remote resolution splits in two:
 *  - `remoteLayoutDir()` (cd / scp targets named on the coordinator): flag > node.layout > lab-root sibling of a
 *    relocated `layout.repo` (foundry / worktrees) > canonical, as a validated `~/...` or absolute path;
 *  - `remotePrelude()` (first lines of every remote job / gate / exec script): exports each pinned key
 *    literally (tmp always, with the node's own `${KOVO_TMPDIR:-...}` when unpinned), plus `KOVO_POOL_NODE`
 *    (every pool box shares one hostname, so the registry name is the only identity), PATH with the node/npm
 *    shims, and `TMPDIR="$KOVO_TMPDIR"`.
 * `--remote-repo` / `KOVO_REMOTE_REPO_DIR` remain the coordinator-side repo overrides (`resolveRemoteRepoDir`).
 *
 * CLI (kovo-paths.sh): `node scripts/lib/kovo-paths.mts get <key> [--node <name>] [--pool-config <file>]
 * [--flag <dir>]` prints the resolved dir (a remote node's `~/...` form, else an absolute local path);
 * `prelude --node <name>` prints that node's remote prelude. Errors exit 2 with no output (never a guessed path).
 */
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  CANONICAL_LAYOUT,
  LAYOUT_ENV,
  LAYOUT_KEYS,
  NODE_NAME_RE,
  PoolConfigError,
  assertDispatchTarget,
  envLayoutPath,
  expandHome,
  loadPoolConfig,
  validateRemoteRepoDir,
} from './pool-registry.mts'
import { jobRunsWithoutBus, SESSION_BUS_SH } from './session-bus-env.mts'
import type { LayoutKey, PoolLayout, PoolNodeConfig } from './pool-registry.mts'

export {
  CANONICAL_LAYOUT,
  LAYOUT_ENV,
  LAYOUT_KEYS,
  envLayoutPath,
  expandHome,
} from './pool-registry.mts'
export type { LayoutKey, PoolLayout } from './pool-registry.mts'

type Env = Record<string, string | undefined>
type LoadPool = (o: {
  env: Env
  includeBrokerNodes: true
  includeTestsOnlyNodes: true
  includeDisabled?: true
  warn?: () => void
}) => readonly PoolNodeConfig[]

/** Names existing readers already consume, exported beside LAYOUT_ENV by the remote prelude. */
const READER_ENV_ALIASES: Readonly<Partial<Record<LayoutKey, string>>> = Object.freeze({
  tmp: 'TMPDIR', // every child process scratch dir
  warmFarm: 'WARM_FARM_DIR', // foundry scripts/warm-oss-farm.sh
  vmCache: 'KOVO_RELEASE_VM_CACHE', // scripts/release-smoke-vm.sh
})

/** Keys that live beside the repo in the lab root: a node relocating `layout.repo` relocates them with it. */
const LAB_ROOT_SIBLINGS: Readonly<Partial<Record<LayoutKey, string>>> = Object.freeze({
  foundry: 'foundry',
  worktrees: 'worktrees',
})

/** Remote PATH prefix: ~/.local/bin (npm user prefix, claude) + mise shims (node / npm). */
export const REMOTE_PATH_PREFIX = '$HOME/.local/bin:$HOME/.local/share/mise/shims'
/** Proof-GT cassette bundles on every host, `$HOME`-relative (scripts/lib/pool-cassette-sync.mts syncs them). */
export const PROOF_GT_CASSETTES_REL = '.cache/kovo/proof-gt-cassettes'
/** Env naming that dir; the remote prelude exports it so pool workers replay with scripts/proof-gt-replay.mts. */
export const PROOF_GT_CASSETTES_ENV = 'KOVO_PROOF_GT_CASSETTES_DIR'

const nonEmpty = (v: string | null | undefined): string | null =>
  typeof v === 'string' && v.trim() ? v.trim() : null

const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/**
 * Resolve a layout dir on the EXECUTING node: flag > node.layout > `$KOVO_*_DIR` > canonical, absolute.
 * `node` is the registry entry this process runs as (`null` when the caller resolves without a pool node).
 */
export function resolveLocalPath(
  key: LayoutKey,
  {
    flag = null,
    node,
    env = process.env,
  }: { flag?: string | null; node: Pick<PoolNodeConfig, 'layout'> | null; env?: Env },
): string {
  const explicit = nonEmpty(flag) ?? nonEmpty(node?.layout?.[key])
  return explicit ? expandHome(explicit, nonEmpty(env.HOME) ?? homedir()) : envLayoutPath(key, env)
}

/** A remote node's dir as named on the coordinator: flag > layout > lab-root sibling > canonical (`~/` kept). */
export function remoteLayoutDir(
  node: Pick<PoolNodeConfig, 'layout'>,
  key: LayoutKey,
  flag: string | null = null,
): string {
  const explicit = nonEmpty(flag) ?? nonEmpty(node.layout?.[key])
  if (explicit) return validateRemoteRepoDir(explicit)
  const sibling = LAB_ROOT_SIBLINGS[key]
  const repo = node.layout?.repo
  if (sibling && repo) return validateRemoteRepoDir(`${dirname(repo)}/${sibling}`)
  return CANONICAL_LAYOUT[key]
}

/** Shell expression for a validated `~/...` or absolute dir, expanded on the executing node. */
export function remoteDirExpr(dir: string): string {
  const valid = validateRemoteRepoDir(dir)
  return valid.startsWith('~/') ? `"$HOME"/${shellQuote(valid.slice(2))}` : shellQuote(valid)
}

/** Registry node behind an ssh target (by `name` or `host`), or null for an unregistered ad-hoc host. */
export function findRemoteNode(
  nodes: readonly PoolNodeConfig[],
  host: string,
): PoolNodeConfig | null {
  return nodes.find(n => !n.local && (n.name === host || n.host === host)) ?? null
}

/**
 * The checkout a `--host` job runs in: explicit `--remote-repo` > the registry node's `layout.repo` >
 * coordinator `$KOVO_REMOTE_REPO_DIR` > canonical. The registry is read only without an explicit dir; a
 * malformed registry throws PoolConfigError (never a silent ship to the default checkout).
 */
export function resolveRemoteRepoDir({
  host,
  remoteRepoDir,
  env,
  loadPool,
}: {
  host: string
  remoteRepoDir: string | null | undefined
  env: Env
  loadPool: LoadPool
}): string {
  if (nonEmpty(remoteRepoDir)) return validateRemoteRepoDir(remoteRepoDir)
  return resolveRemoteTarget({ host, nodeName: null, remoteRepoDir, env, loadPool }).repoDir
}

/** Identity exported as KOVO_POOL_NODE on a node: its registry `poolNodeName`, else its `name`. */
export function poolNodeIdentity(node: Pick<PoolNodeConfig, 'name' | 'poolNodeName'>): string {
  return node.poolNodeName ?? node.name
}

const JOB_KIND_RE = /^[a-z][a-z0-9-]{0,62}$/

/**
 * Remote script prelude (POSIX sh lines; safe under `set -eu`): PATH (+ a fail-closed node check), the pool
 * identity line `export KOVO_POOL_NODE=<name> KOVO_POOL_REMOTE=1 [KOVO_POOL_JOB_KIND=<kind>]`, the pinned layout
 * dirs, the scratch dir, and no session bus for a job without containers (session-bus-env.mts). `nodeName` null =
 * an unplaced script: it fails closed at run time unless the environment already carries KOVO_POOL_NODE. `layout` = the keys this run pins (the registry layout plus the
 * repo the script actually cd's into), each exported literally with its reader alias; unpinned keys stay with the
 * node's own env and its readers' defaults, except tmp (`${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}` + TMPDIR).
 */
export function remotePrelude({
  nodeName,
  jobKind,
  layout,
}: {
  nodeName: string | null
  jobKind: string | null
  layout: PoolLayout
}): string[] {
  if (nodeName !== null && !NODE_NAME_RE.test(nodeName)) {
    throw new PoolConfigError(`invalid pool node name ${JSON.stringify(nodeName)}`)
  }
  if (jobKind !== null && !JOB_KIND_RE.test(jobKind)) {
    throw new PoolConfigError(`invalid pool job kind ${JSON.stringify(jobKind)}`)
  }
  const kind = jobKind === null ? '' : ` KOVO_POOL_JOB_KIND=${jobKind}`
  const identity =
    nodeName === null
      ? `: "\${KOVO_POOL_NODE:?remote prelude: KOVO_POOL_NODE unset}"; export KOVO_POOL_NODE KOVO_POOL_REMOTE=1${kind}`
      : `export KOVO_POOL_NODE=${shellQuote(nodeName)} KOVO_POOL_REMOTE=1${kind}`
  const lines = [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    'command -v node >/dev/null 2>&1 || { echo "remote prelude: node not on PATH" >&2; exit 127; }',
    identity,
  ]
  for (const key of LAYOUT_KEYS) {
    const v = LAYOUT_ENV[key]
    const pinned = nonEmpty(layout[key])
    if (!pinned && key !== 'tmp') continue
    const value = key === 'tmp' ? remoteTmpExpr(layout) : remoteDirExpr(pinned ?? '')
    const alias = READER_ENV_ALIASES[key]
    lines.push(
      alias
        ? `${v}=${value}; ${alias}="$${v}"; export ${v} ${alias}`
        : `${v}=${value}; export ${v}`,
    )
  }
  lines.push('mkdir -p "$KOVO_TMPDIR"')
  if (jobRunsWithoutBus(jobKind)) lines.push(SESSION_BUS_SH, 'session_bus_off')
  const cassettes = `\${${PROOF_GT_CASSETTES_ENV}:-$HOME/${PROOF_GT_CASSETTES_REL}}`
  lines.push(`${PROOF_GT_CASSETTES_ENV}="${cassettes}"; export ${PROOF_GT_CASSETTES_ENV}`)
  return lines
}

/** Shell expression for a node's scratch root: pinned `layout.tmp`, else the node's `${KOVO_TMPDIR:-...}`. */
export function remoteTmpExpr(layout: PoolLayout): string {
  const pinned = nonEmpty(layout.tmp)
  return pinned
    ? remoteDirExpr(pinned)
    : `"\${KOVO_TMPDIR:-${CANONICAL_LAYOUT.tmp.replace(/^~\//, '$HOME/')}}"`
}

/** A placed remote run: the checkout it uses, the KOVO_POOL_NODE identity, and the layout its prelude pins. */
export interface RemoteRunTarget {
  readonly repoDir: string
  readonly nodeName: string
  readonly layout: PoolLayout
  /** The `testsOnly` entry this target names, by whatever name (tests-only-trust.mts `nodeTrust` reads it). */
  readonly testsOnlyEntry: PoolNodeConfig | null
}

/**
 * Resolve a remote run on ssh target `host` with ONE registry read (after placement: `nodeName` is the placed
 * registry node when known). Unregistered ad-hoc hosts get the canonical layout and their host as identity. A target
 * naming a `brokerNode: true` entry throws BROKER_NODE_FORBIDDEN, and one naming a `testsOnly: true` entry throws
 * TESTS_ONLY_NODE_FORBIDDEN unless the caller runs a test-only shard (`allowTestsOnly`; pool-registry
 * `assertDispatchTarget`). A parked (`disabled`) `testsOnly: true` entry counts as well.
 */
export function resolveRemoteTarget({
  host,
  nodeName,
  remoteRepoDir,
  env,
  loadPool,
  allowTestsOnly = false,
}: {
  host: string
  nodeName: string | null
  remoteRepoDir: string | null | undefined
  env: Env
  loadPool: LoadPool
  allowTestsOnly?: boolean
}): RemoteRunTarget {
  const all = { env, includeBrokerNodes: true, includeTestsOnlyNodes: true } as const
  const parked = () => loadPool({ ...all, includeDisabled: true, warn: () => {} }) // the live read printed them
  const live = loadPool(all)
  const named = (n: PoolNodeConfig) =>
    [n.name, n.host, n.poolNodeName].some(
      id => id !== undefined && (id === host || id === nodeName),
    )
  // A machine parked after its shard was placed is still that machine.
  const nodes = live.some(named)
    ? live
    : [...live, ...parked().filter(n => n.testsOnly === true && named(n))]
  assertDispatchTarget(nodes, { host, nodeName, allowTestsOnly })
  const node =
    (nodeName === null ? null : findRemoteNode(nodes, nodeName)) ?? findRemoteNode(nodes, host)
  const repoDir = validateRemoteRepoDir(
    nonEmpty(remoteRepoDir) ??
      nonEmpty(node?.layout?.repo) ??
      nonEmpty(env.KOVO_REMOTE_REPO_DIR) ??
      CANONICAL_LAYOUT.repo,
  )
  return {
    repoDir,
    nodeName: node ? poolNodeIdentity(node) : (nodeName ?? host),
    layout: { ...node?.layout, repo: repoDir },
    testsOnlyEntry: nodes.find(n => n.testsOnly === true && named(n)) ?? null,
  }
}

/* ------------------------------------------------------------------------------------------------ CLI */

const USAGE =
  'usage: node scripts/lib/kovo-paths.mts get <key> [--node <name>] [--pool-config <file>] [--flag <dir>]\n' +
  '       node scripts/lib/kovo-paths.mts prelude --node <name> [--pool-config <file>]\n'

interface KovoPathsCli {
  cmd: string
  key: string | null
  node: string | null
  poolConfig: string | null
  flag: string | null
}

function parseCli(argv: readonly string[]): KovoPathsCli {
  const [cmd = '', ...rest] = argv
  const o: KovoPathsCli = { cmd, key: null, node: null, poolConfig: null, flag: null }
  const takes: Record<string, 'node' | 'poolConfig' | 'flag'> = {
    '--node': 'node',
    '--pool-config': 'poolConfig',
    '--flag': 'flag',
  }
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i] ?? ''
    const field = takes[a]
    if (field) {
      const v = rest[++i]
      if (v === undefined) throw new PoolConfigError(`${a} requires a value`)
      o[field] = v
    } else if (o.key === null && !a.startsWith('-')) o.key = a
    else throw new PoolConfigError(`unknown argument ${JSON.stringify(a)}`)
  }
  return o
}

/** Run the CLI; returns the process exit code (0 ok, 2 usage / config error). */
export function runKovoPathsCli(
  argv: readonly string[],
  { env = process.env, out = (s: string) => void process.stdout.write(s) } = {},
): number {
  try {
    const o = parseCli(argv)
    if (o.cmd !== 'get' && o.cmd !== 'prelude')
      throw new PoolConfigError(`unknown command ${o.cmd}`)
    // --pool-config names THE registry: a missing / empty file has no entries (never a fallback to another file).
    const text =
      o.poolConfig !== null && existsSync(o.poolConfig) ? readFileSync(o.poolConfig, 'utf8') : ''
    const registryEnv = o.poolConfig === null ? env : { ...env, KOVO_COMPUTE_POOL: text }
    const nodes =
      o.node === null || (o.poolConfig !== null && !text.trim())
        ? []
        : loadPoolConfig({
            env: registryEnv,
            includeDisabled: true,
            includeBrokerNodes: true,
            includeTestsOnlyNodes: true,
          })
    const node = o.node === null ? null : (nodes.find(n => n.name === o.node) ?? null)
    if (o.cmd === 'prelude') {
      if (o.node === null) throw new PoolConfigError('prelude needs --node')
      const name = node ? poolNodeIdentity(node) : o.node
      out(
        `${remotePrelude({ nodeName: name, jobKind: null, layout: node?.layout ?? {} }).join('\n')}\n`,
      )
      return 0
    }
    const key = o.key
    if (key === null || !(LAYOUT_KEYS as readonly string[]).includes(key)) {
      throw new PoolConfigError(`get needs a layout key (${LAYOUT_KEYS.join(', ')})`)
    }
    const k = key as LayoutKey
    const remote = o.node !== null && o.node !== 'local'
    out(
      `${remote ? remoteLayoutDir(node ?? {}, k, o.flag) : resolveLocalPath(k, { flag: o.flag, node, env })}\n`,
    )
    return 0
  } catch (err) {
    if (!(err instanceof PoolConfigError)) throw err
    process.stderr.write(`kovo-paths: ${err.message}\n${USAGE}`)
    return 2
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = runKovoPathsCli(process.argv.slice(2))
}
