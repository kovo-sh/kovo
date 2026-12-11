/**
 * pool-registry: the compute-pool registry loader (`loadPoolConfig`) and its node validation, as a synchronous,
 * top-level-await-free leaf. scripts/pool-scheduler.mjs re-exports every symbol here; light consumers
 * (worker-memcap via dispatch-worker, warm-farm-topology) import this leaf directly so `require()`-loaded graphs never
 * pull in the scheduler's async module graph.
 *
 * Registry (first match wins): `KOVO_COMPUTE_POOL` (JSON `[...]` / `{"nodes": [...]}` or a comma list), then
 * `${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json`, then pool-profiles `DEFAULT_POOL`. Malformed input throws
 * `PoolConfigError` (never a silent fallback).
 *
 * Node entry schema: `name`, `host` (or its synonym `ssh`: the ssh alias), `interactive`, `reserveCoresRatio`,
 * `reserveRamGb`, `layout{repo,foundry,data,state,tmp,worktrees,warmFarm,vmCache}` (each `~/...` or absolute; the
 * one layout contract resolved by scripts/lib/kovo-paths.mts; allowed on `local` too), `arch`, `kvm`,
 * `poolNodeName` (the `KOVO_POOL_NODE` identity exported on the node; default `name`), `disabled`. The legacy
 * remote `repoDir` maps to `layout.repo`. Unknown `layout` keys are rejected; unknown node keys only warn.
 */
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { DEFAULT_POOL } from './pool-profiles.mjs'

export class PoolConfigError extends Error {}

/** Pool node name / ssh host alias charset (scheduler node-name contract). */
export const NODE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const REMOTE_DIR_RE = /^(?:~\/|\/)[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/

/**
 * Per-node path layout schema + defaults. This dependency-free leaf holds them so the registry can locate itself
 * (`state`); every other caller resolves through scripts/lib/kovo-paths.mts (flag > node.layout > env > canonical).
 */
export const LAYOUT_KEYS = Object.freeze([
  'repo',
  'foundry',
  'data',
  'state',
  'tmp',
  'worktrees',
  'warmFarm',
  'vmCache',
] as const)
export type LayoutKey = (typeof LAYOUT_KEYS)[number]
export type PoolLayout = Readonly<Partial<Record<LayoutKey, string>>>

/** The executing node's env override per layout key. */
export const LAYOUT_ENV: Readonly<Record<LayoutKey, string>> = Object.freeze({
  repo: 'KOVO_REPO_DIR',
  foundry: 'KOVO_FOUNDRY_DIR',
  data: 'KOVO_DATA_DIR',
  state: 'KOVO_STATE_DIR',
  tmp: 'KOVO_TMPDIR',
  worktrees: 'KOVO_WORKTREES_DIR',
  warmFarm: 'KOVO_WARM_FARM_DIR',
  vmCache: 'KOVO_VM_CACHE_DIR',
})

/** Canonical per-node layout (`~/` = the node's own $HOME). */
export const CANONICAL_LAYOUT: Readonly<Record<LayoutKey, string>> = Object.freeze({
  repo: '~/guardian-lab/repo',
  foundry: '~/guardian-lab/foundry',
  data: '~/guardian-data',
  state: '~/.config/kovo',
  tmp: '~/.cache/kovo/tmp',
  worktrees: '~/guardian-lab/worktrees',
  warmFarm: '~/warm-farm',
  vmCache: '~/.cache/kovo-release-vm',
})

/** `~/x` on the executing node -> absolute; relative values resolve against the cwd. */
export function expandHome(dir: string, home: string): string {
  return resolve(dir === '~' ? home : dir.startsWith('~/') ? join(home, dir.slice(2)) : dir)
}

/** Executing-node tail of the layout precedence: `$KOVO_*_DIR` (trimmed) > canonical, absolute. */
export function envLayoutPath(key: LayoutKey, env: Env = process.env): string {
  const home = env.HOME?.trim() || homedir()
  return expandHome(env[LAYOUT_ENV[key]]?.trim() || CANONICAL_LAYOUT[key], home)
}
type Env = Record<string, string | undefined>

/** Named host merge/review/gate state locations (resolved by scripts/lib/kovo-state-dir.mts). */
export type KovoStateLocation =
  | 'gate'
  | 'ciHeal'
  | 'reviewQueue'
  | 'recallQueue'
  | 'warmFarmState'
  | 'labState'

export interface KovoStateLocationSpec {
  /** Historical per-location override env. */
  env: string
  /** Path relative to the state root used when the override is unset (`.` = the root itself). */
  rel: string
  /**
   * Whether the unset-override fallback follows `$KOVO_STATE_DIR`. `false` pins it under the canonical
   * `$HOME/.config/kovo`, matching writers that never read `KOVO_STATE_DIR` (merge-batch, merge-stream.sh,
   * merge-queue-daemon write `gate` state at `KOVO_GATE_STATE_DIR || ~/.config/kovo`).
   */
  followsStateRoot: boolean
}

/**
 * State-location table on this leaf (not kovo-state-dir.mts) so scripts/run-fast-tests.sh's suite sandbox needs no
 * module beyond the layout leaf every run-fast-tests fixture already ships (GATE-HOST-ISOLATION).
 */
export const KOVO_STATE_LOCATIONS: Readonly<Record<KovoStateLocation, KovoStateLocationSpec>> =
  Object.freeze({
    gate: { env: 'KOVO_GATE_STATE_DIR', rel: '.', followsStateRoot: false },
    ciHeal: { env: 'KOVO_CI_HEAL_STATE_DIR', rel: '.', followsStateRoot: true },
    reviewQueue: {
      env: 'KOVO_REVIEW_QUEUE_FILE',
      rel: 'review-queue.json',
      followsStateRoot: true,
    },
    recallQueue: {
      env: 'KOVO_RECALL_QUEUE_PATH',
      rel: 'recall-queue.json',
      followsStateRoot: true,
    },
    warmFarmState: {
      env: 'KOVO_WARM_FARM_STATE_DIR',
      rel: 'warm-farm-state',
      followsStateRoot: true,
    },
    labState: { env: 'KOVO_LAB_STATE_DIR', rel: 'lab-state', followsStateRoot: true },
  })

/** Env that points the state root and every location override into `dir` (each at its fallback path). */
export function suiteStateEnv(dir: string): Record<string, string> {
  const root = resolve(dir)
  const out: Record<string, string> = { [LAYOUT_ENV.state]: root }
  for (const spec of Object.values(KOVO_STATE_LOCATIONS)) out[spec.env] = join(root, spec.rel)
  return out
}
/** CPU architectures a node may declare (`kvm-cert` VM images are x86_64-only). */
export const NODE_ARCHES = Object.freeze(['x86_64', 'aarch64'] as const)
export type NodeArch = (typeof NODE_ARCHES)[number]
const NODE_KEYS = new Set([
  'name',
  'host',
  'ssh',
  'interactive',
  'reserveCoresRatio',
  'reserveRamGb',
  'repoDir',
  'layout',
  'arch',
  'kvm',
  'poolNodeName',
  'disabled',
])

/** Normalized registry entry (optional members are present only when the registry declares them). */
export interface PoolNodeConfig {
  name: string
  local: boolean
  host?: string
  interactive: boolean
  reserveCoresRatio?: number
  reserveRamGb?: number
  layout?: PoolLayout
  arch?: NodeArch
  kvm?: boolean
  poolNodeName?: string
}
type Warn = (message: string) => void
const stderrWarn: Warn = message => void process.stderr.write(`[pool-registry] WARN ${message}\n`)

export function validateRemoteRepoDir(dir: unknown): string {
  if (typeof dir !== 'string' || !REMOTE_DIR_RE.test(dir) || dir.split('/').includes('..')) {
    throw new PoolConfigError(
      `invalid remote repo dir ${JSON.stringify(dir)} (must start with ~/ or / with safe path characters)`,
    )
  }
  return dir
}

function normalizeLayout(
  name: string,
  raw: unknown,
  legacyRepoDir: unknown,
): PoolLayout | undefined {
  if (raw !== undefined && (raw === null || typeof raw !== 'object' || Array.isArray(raw))) {
    throw new PoolConfigError(`compute pool node "${name}": layout must be an object`)
  }
  const layout: Partial<Record<LayoutKey, string>> = {}
  for (const [key, dir] of Object.entries((raw ?? {}) as Record<string, unknown>)) {
    if (!(LAYOUT_KEYS as readonly string[]).includes(key)) {
      throw new PoolConfigError(
        `compute pool node "${name}": unknown layout key "${key}" (allowed: ${LAYOUT_KEYS.join(', ')})`,
      )
    }
    layout[key as LayoutKey] = validateRemoteRepoDir(dir)
  }
  if (legacyRepoDir !== undefined) {
    const repo = validateRemoteRepoDir(legacyRepoDir)
    if (layout.repo !== undefined && layout.repo !== repo) {
      throw new PoolConfigError(`compute pool node "${name}": repoDir conflicts with layout.repo`)
    }
    layout.repo = repo
  }
  return Object.keys(layout).length ? layout : undefined
}

function normalizeNode(entry: unknown, i: number, warn: Warn): PoolNodeConfig {
  const raw = (typeof entry === 'string' ? { name: entry.trim() } : entry) as Record<
    string,
    unknown
  > | null
  if (
    !raw ||
    typeof raw !== 'object' ||
    typeof raw.name !== 'string' ||
    !NODE_NAME_RE.test(raw.name)
  ) {
    throw new PoolConfigError(
      `compute pool node #${i} has an invalid name ${JSON.stringify(raw?.name ?? entry)}`,
    )
  }
  const name = raw.name
  const local = name === 'local'
  for (const key of Object.keys(raw)) {
    if (!NODE_KEYS.has(key)) warn(`compute pool node "${name}": unknown key "${key}" ignored`)
  }
  if (raw.ssh !== undefined && raw.host !== undefined && raw.ssh !== raw.host) {
    throw new PoolConfigError(`compute pool node "${name}": ssh and host name different aliases`)
  }
  const host = local ? undefined : (raw.host ?? raw.ssh ?? name)
  if (!local && (typeof host !== 'string' || !NODE_NAME_RE.test(host))) {
    throw new PoolConfigError(
      `compute pool node "${name}" has an invalid ssh host alias ${JSON.stringify(host)}`,
    )
  }
  const ratio = raw.reserveCoresRatio
  if (ratio !== undefined && !(typeof ratio === 'number' && ratio >= 0 && ratio < 1)) {
    throw new PoolConfigError(`compute pool node "${name}": reserveCoresRatio must be in [0, 1)`)
  }
  const ram = raw.reserveRamGb
  if (ram !== undefined && !(typeof ram === 'number' && ram >= 0)) {
    throw new PoolConfigError(`compute pool node "${name}": reserveRamGb must be >= 0`)
  }
  // Legacy `repoDir` was remote-only (a local entry's repoDir never applied); `layout` is allowed everywhere.
  const layout = normalizeLayout(name, raw.layout, local ? undefined : raw.repoDir)
  const arch = raw.arch
  if (arch !== undefined && !(NODE_ARCHES as readonly unknown[]).includes(arch)) {
    throw new PoolConfigError(
      `compute pool node "${name}": arch must be one of ${NODE_ARCHES.join(', ')}`,
    )
  }
  if (raw.kvm !== undefined && typeof raw.kvm !== 'boolean') {
    throw new PoolConfigError(`compute pool node "${name}": kvm must be a boolean`)
  }
  const poolNodeName = raw.poolNodeName
  if (
    poolNodeName !== undefined &&
    (typeof poolNodeName !== 'string' || !NODE_NAME_RE.test(poolNodeName))
  ) {
    throw new PoolConfigError(
      `compute pool node "${name}": invalid poolNodeName ${JSON.stringify(poolNodeName)}`,
    )
  }
  return {
    name,
    local,
    ...(typeof host === 'string' ? { host } : {}),
    interactive: typeof raw.interactive === 'boolean' ? raw.interactive : local,
    ...(ratio !== undefined ? { reserveCoresRatio: ratio as number } : {}),
    ...(ram !== undefined ? { reserveRamGb: ram as number } : {}),
    ...(layout ? { layout } : {}),
    ...(arch !== undefined ? { arch: arch as NodeArch } : {}),
    ...(typeof raw.kvm === 'boolean' ? { kvm: raw.kvm } : {}),
    ...(typeof poolNodeName === 'string' ? { poolNodeName } : {}),
  }
}

function parsePoolSpec(
  text: string,
  source: string,
  { warn, includeDisabled }: { warn: Warn; includeDisabled: boolean },
): PoolNodeConfig[] {
  const t = text.trim()
  let list: unknown
  if (t.startsWith('[') || t.startsWith('{')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(t)
    } catch (err) {
      throw new PoolConfigError(`${source}: invalid JSON (${(err as Error)?.message ?? err})`)
    }
    list = Array.isArray(parsed) ? parsed : (parsed as { nodes?: unknown } | null)?.nodes
    if (!Array.isArray(list))
      throw new PoolConfigError(`${source}: expected a JSON array or {"nodes": [...]}`)
  } else {
    list = t.split(/[\s,]+/).filter(Boolean)
  }
  const nodes = (list as unknown[])
    .filter(
      e =>
        includeDisabled ||
        !(e && typeof e === 'object' && (e as { disabled?: unknown }).disabled === true),
    )
    .map((e, i) => normalizeNode(e, i, warn))
  if (nodes.length === 0) throw new PoolConfigError(`${source}: the compute pool is empty`)
  const names = new Set<string>()
  for (const n of nodes) {
    if (names.has(n.name)) throw new PoolConfigError(`${source}: duplicate node "${n.name}"`)
    names.add(n.name)
  }
  return nodes
}

export function poolConfigPath(env: Env = process.env): string {
  return join(envLayoutPath('state', env), 'compute-pool.json')
}

/**
 * Resolve the pool registry: KOVO_COMPUTE_POOL, then compute-pool.json, then DEFAULT_POOL. `includeDisabled`
 * keeps `disabled: true` entries (pool-join re-enrollment reads a parked node's layout); `warn` receives the
 * unknown-key warnings (default: stderr).
 */
export function loadPoolConfig({
  env = process.env,
  readFile = (p: string) => readFileSync(p, 'utf8'),
  exists = existsSync,
  warn = stderrWarn,
  includeDisabled = false,
}: {
  env?: Env
  readFile?: (p: string) => string
  exists?: (p: string) => boolean
  warn?: Warn
  includeDisabled?: boolean
} = {}): PoolNodeConfig[] {
  const parse = { warn, includeDisabled }
  if (env.KOVO_COMPUTE_POOL?.trim())
    return parsePoolSpec(env.KOVO_COMPUTE_POOL, 'KOVO_COMPUTE_POOL', parse)
  const path = poolConfigPath(env)
  if (exists(path)) return parsePoolSpec(readFile(path), path, parse)
  return DEFAULT_POOL.map(n => ({ ...n }))
}
