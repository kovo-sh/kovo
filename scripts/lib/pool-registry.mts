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
 * `poolNodeName` (the `KOVO_POOL_NODE` identity exported on the node; default `name`), `agy{account}`, `sandboxRuntime`
 * (the `SandboxRuntime` pool-join verified; absent = nothing verified), `codexAttested` (the node holds its own
 * hardware-key-attested Codex sign-in; unset = `local` only), `externalRepos{<name>: dir}` (declared `--repo` mirrors;
 * pool-remote-worktree), `state` (lifecycle `online` | `draining` | `terminated`
 * | `preempted`; unset = `online`; only `online` nodes take new placements), `ephemeral` (a cloud burst worker, never a
 * LAN worker), `standby{provider,resourceGroup,vmName}` (the deallocated cloud VM scripts/standby-worker.mts drives),
 * `disabled`, `brokerNode` (a home broker that runs `git push` / `gh` / pool ssh through the node channel as the same OS
 * user every process there shares: NEVER takes a dispatched job; `loadPoolConfig` drops it unless `includeBrokerNodes`,
 * `partitionByLifecycle` parks it as `broker_node`, and `assertDispatchTarget` refuses any remote run aimed at it
 * with BROKER_NODE_FORBIDDEN; not allowed on `local`), `gateDisabled` (the node never takes a merge gate or a
 * merge-train check; pool-profiles `partitionByNodeRole` + gate-worker-health `drainUnhealthyGateNodes`; pre-enqueue
 * checks, worker gates and coding / research / ops jobs still place there), `testsOnly` (a machine that only runs test
 * files, for pre-queue checks and, unless it is also `gateDisabled`, merge gates, and the plan and checks step of a
 * pre-queue check: `loadPoolConfig` drops it unless `includeTestsOnlyNodes`, even under `includeBrokerNodes`, and
 * `assertDispatchTarget` refuses any other run aimed at it with TESTS_ONLY_NODE_FORBIDDEN; not allowed on `local` or
 * with `brokerNode`), `os` (`linux` | `darwin`; unset = `linux`; `darwin` requires `testsOnly`). `arch` is
 * `x86_64` | `aarch64` (`arm64`, the macOS `uname -m`, is read as `aarch64`).
 * `dockerVm` (a `darwin` node only): the name of the Lima VM of this Mac that runs Docker suites of landings and pre-queue
 * checks (mac-docker-group.mts); unset = none run there.
 * `placementTier` (integer >= 1): the order machines get jobs in, lowest first (pool-placement-tier.mts); unset = last.
 * Pool-level option (object form only): `autoBurstOnSaturation` (default `false`: standby VMs start only on LAN outage or a manual `--burst`). The legacy remote `repoDir` maps to
 * `layout.repo`. Unknown `layout` keys are rejected; unknown node keys only warn. Every consumer discovers nodes through
 * `loadPoolConfig` and filters container placement with `sandboxEligibleNodes` (untrusted targets: rootless only).
 */
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { DEFAULT_POOL } from './pool-profiles.mjs'

export class PoolConfigError extends Error {}

/** Pool node name / ssh host alias charset (scheduler node-name contract). */
export const NODE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const REMOTE_DIR_RE = /^(?:~\/|\/)[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/

export const AGY_ACCOUNT_INVALID = 'AGY_ACCOUNT_INVALID'
export const AGY_ACCOUNT_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/

/** A validated opaque account label. The rejected value may contain an email. */
export function assertAgyAccount(v: unknown, where: string): string {
  if (typeof v === 'string' && AGY_ACCOUNT_RE.test(v)) return v
  const why =
    typeof v === 'string' && v.includes('@')
      ? 'email-shaped labels are refused'
      : `must match ${AGY_ACCOUNT_RE}`
  throw new PoolConfigError(
    `${AGY_ACCOUNT_INVALID}: ${where}: agy account label rejected (${why}); \`account\` is an opaque ` +
      'operator label (e.g. acct-a), the masked email belongs in `accountMasked` only',
  )
}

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
  | 'warmFarmState'
  | 'labState'
  | 'privateSources'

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
    warmFarmState: {
      env: 'KOVO_WARM_FARM_STATE_DIR',
      rel: 'warm-farm-state',
      followsStateRoot: true,
    },
    labState: { env: 'KOVO_LAB_STATE_DIR', rel: 'lab-state', followsStateRoot: true },
    privateSources: {
      env: 'KOVO_PRIVATE_SOURCES',
      rel: 'private-sources.json',
      followsStateRoot: false,
    },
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

/** Operating systems a node may declare (`darwin` only on a `testsOnly` node). */
const NODE_OSES = Object.freeze(['linux', 'darwin'] as const)
type NodeOs = (typeof NODE_OSES)[number]

/**
 * Container sandbox runtime a node has VERIFIED (scripts/pool-join.sh step-1 probe -> registry `sandboxRuntime`).
 * `podman_rootless_delegated`: rootless Podman on cgroup v2 with memory + cpu + pids delegated to the user manager,
 * user namespaces enabled and subuid/subgid ranges allocated: the ONLY runtime SANDBOX-RULE admits for untrusted
 * target workloads. `docker_rootful`: a reachable Docker daemon, always treated as rootful (it only ever admits
 * trusted consumers, so a rootless daemon classified here is refused, never over-trusted). `none`: nothing verified.
 */
export const SANDBOX_RUNTIMES = Object.freeze([
  'podman_rootless_delegated',
  'docker_rootful',
  'none',
] as const)
export type SandboxRuntime = (typeof SANDBOX_RUNTIMES)[number]

/**
 * Who consumes a node's container runtime (pool-profiles JOB_PROFILES `sandbox`): `untrusted_target` runs benchmark /
 * OSS target apps (SANDBOX-RULE: verified rootless only), `trusted_rootful` builds or runs repo-owned images (rootful
 * allowed), `none` needs no container runtime (KVM VMs, host processes).
 */
export const SANDBOX_CONSUMERS = Object.freeze([
  'untrusted_target',
  'trusted_rootful',
  'none',
] as const)
export type SandboxConsumer = (typeof SANDBOX_CONSUMERS)[number]

/** cgroup v2 controllers the user manager must delegate for rootless resource limits. */
export const SANDBOX_CGROUP_CONTROLLERS = Object.freeze(['memory', 'cpu', 'pids'] as const)
type SandboxCgroupController = (typeof SANDBOX_CGROUP_CONTROLLERS)[number]

/** Host-attested step-1 probe facts (pool-join `key=value` lines); anything unreadable parses fail-closed. */
export interface SandboxProbe {
  readonly podman: 'rootless' | 'rootful' | 'down' | 'missing'
  readonly cgroup: 'v2' | 'v1'
  readonly delegated: readonly SandboxCgroupController[]
  readonly userns: 'enabled' | 'disabled'
  readonly subids: 'allocated' | 'missing'
  readonly docker: 'ok' | 'down'
}

const oneOf = <T extends string>(v: string | undefined, allowed: readonly T[], closed: T): T =>
  (allowed as readonly (string | undefined)[]).includes(v) ? (v as T) : closed

/** Parse pool-join probe lines (`podman=`, `cgroup=`, `cgroup_delegate=`, `userns=`, `subids=`, `docker=`). */
export function parseSandboxProbe(kv: Readonly<Record<string, string | undefined>>): SandboxProbe {
  const listed = new Set((kv.cgroup_delegate ?? '').split(','))
  return {
    podman: oneOf(kv.podman, ['rootless', 'rootful', 'down'] as const, 'missing'),
    cgroup: oneOf(kv.cgroup, ['v2'] as const, 'v1'),
    delegated: SANDBOX_CGROUP_CONTROLLERS.filter(c => listed.has(c)),
    userns: oneOf(kv.userns, ['enabled'] as const, 'disabled'),
    subids: oneOf(kv.subids, ['allocated'] as const, 'missing'),
    docker: oneOf(kv.docker, ['ok'] as const, 'down'),
  }
}

/** Gap codes standing between the probe and `podman_rootless_delegated` (empty = fully verified). */
export function sandboxGaps(p: SandboxProbe): string[] {
  const gaps: string[] = []
  if (p.podman !== 'rootless') gaps.push(`podman-${p.podman}`)
  if (p.cgroup !== 'v2') gaps.push('cgroup-v1')
  for (const c of SANDBOX_CGROUP_CONTROLLERS)
    if (!p.delegated.includes(c)) gaps.push(`delegate-missing-${c}`)
  if (p.userns !== 'enabled') gaps.push('userns-disabled')
  if (p.subids !== 'allocated') gaps.push('subids-missing')
  return gaps
}

export function classifySandboxRuntime(p: SandboxProbe): SandboxRuntime {
  if (sandboxGaps(p).length === 0) return 'podman_rootless_delegated'
  return p.docker === 'ok' ? 'docker_rootful' : 'none'
}

/** Whether `runtime` may host `consumer`: untrusted targets NEVER land on a rootful (or unverified) runtime. */
export function sandboxAdmits(runtime: SandboxRuntime, consumer: SandboxConsumer): boolean {
  switch (consumer) {
    case 'untrusted_target':
      return runtime === 'podman_rootless_delegated'
    case 'trusted_rootful':
      return runtime !== 'none'
    case 'none':
      return true
    default:
      throw new PoolConfigError(
        `unknown sandbox consumer ${JSON.stringify(consumer satisfies never)}`,
      )
  }
}

/** Registry nodes (loadPoolConfig output) able to host `consumer`; an undeclared node verified nothing (`none`). */
export function sandboxEligibleNodes<T extends Pick<PoolNodeConfig, 'sandboxRuntime'>>(
  nodes: readonly T[],
  consumer: SandboxConsumer,
): T[] {
  return nodes.filter(n => sandboxAdmits(n.sandboxRuntime ?? 'none', consumer))
}
const NODE_KEYS = new Set([
  'name',
  'location',
  'warRoom',
  'host',
  'ssh',
  'interactive',
  'reserveCoresRatio',
  'reserveRamGb',
  'repoDir',
  'layout',
  'arch',
  'kvm',
  'agy',
  'poolNodeName',
  'sandboxRuntime',
  'codexAttested',
  'externalRepos',
  'state',
  'ephemeral',
  'standby',
  'disabled',
  'brokerNode',
  'gateDisabled',
  'testsOnly',
  'os',
  'placementTier',
  'dockerVm',
])

/**
 * Node lifecycle. `online` takes new placements; `draining` (scale-down or a preemption notice) lets in-flight jobs
 * finish but takes none; `terminated` (deallocated / destroyed) and `preempted` (evicted) take none.
 */
export const NODE_LIFECYCLES = Object.freeze([
  'online',
  'draining',
  'terminated',
  'preempted',
] as const)
export type NodeLifecycle = (typeof NODE_LIFECYCLES)[number]

/** The deallocated cloud VM behind a standby node (scripts/standby-worker.mts `az vm start` / `deallocate`). */
export interface StandbySpec {
  readonly provider: 'azure'
  readonly resourceGroup: string
  readonly vmName: string
}
/** Azure naming rules: resource group 1-90 of `[-\w._()]` not ending in `.`; Linux VM name 1-64 of `[A-Za-z0-9-]`. */
const AZURE_RG_RE = /^[-\w._()]{0,89}[-\w_()]$/
const AZURE_VM_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/

/** A registry node's lifecycle (unset = `online`, the pre-lifecycle behavior). */
export function nodeLifecycle(node: Pick<PoolNodeConfig, 'state'>): NodeLifecycle {
  return node.state ?? 'online'
}

/** Placement refusal reason of a `brokerNode: true` registry entry (never takes a dispatched job). */
export const BROKER_NODE_REASON = 'broker_node'
/** Fail-closed code of a remote run aimed at a `brokerNode: true` entry (`assertDispatchTarget`). */
export const BROKER_NODE_FORBIDDEN = 'BROKER_NODE_FORBIDDEN'
/** The same for a `testsOnly: true` entry and a run that is not a test-only shard. */
const TESTS_ONLY_NODE_FORBIDDEN = 'TESTS_ONLY_NODE_FORBIDDEN'

/** A home broker node: its OS user holds `git push` / `gh` / pool ssh custody, so no dispatched job runs there. */
export function isBrokerNode(node: Pick<PoolNodeConfig, 'brokerNode'>): boolean {
  return node.brokerNode === true
}

/** The dispatchable subset of an (injected or loaded) node list: every `brokerNode: true` entry removed. */
export function excludeBrokerNodes<T extends Pick<PoolNodeConfig, 'brokerNode'>>(
  nodes: readonly T[],
): T[] {
  return nodes.filter(n => !isBrokerNode(n))
}

/**
 * Split nodes into new-placement candidates (`online`, not a broker) and the rest, rejected as `broker_node` or
 * `lifecycle_<state>`.
 */
export function partitionByLifecycle<
  T extends Pick<PoolNodeConfig, 'name' | 'state' | 'brokerNode'>,
>(nodes: readonly T[]): { placeable: T[]; parked: { node: string; reason: string }[] } {
  const placeable: T[] = []
  const parked: { node: string; reason: string }[] = []
  for (const n of nodes) {
    const state = nodeLifecycle(n)
    if (isBrokerNode(n)) parked.push({ node: n.name, reason: BROKER_NODE_REASON })
    else if (state === 'online') placeable.push(n)
    else parked.push({ node: n.name, reason: `lifecycle_${state}` })
  }
  return { placeable, parked }
}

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
  agy?: { account?: string }
  poolNodeName?: string
  /** Verified container runtime; absent = nothing verified (`sandboxEligibleNodes` reads it as `none`). */
  sandboxRuntime?: SandboxRuntime
  /**
   * Codex may run here (pool-capabilities `codexEligibleNodes`): the node holds its own attested Codex sign-in, which
   * never leaves it (pool-sync-creds refuses `~/.codex/**`). Absent = registry-unset: pool-capabilities
   * `isCodexAttested` reads it as `local` (the pre-attestation CODEX-LOCAL-ONLY behavior).
   */
  codexAttested?: boolean
  /** Declared external repo mirrors (`--repo` basename -> `~/...` / absolute dir); pool-remote-worktree reads it. */
  externalRepos?: Readonly<Record<string, string>>
  /** Lifecycle (`nodeLifecycle`); absent = `online`. */
  state?: NodeLifecycle
  /** A cloud burst worker (never counted as a LAN worker). */
  ephemeral?: boolean
  /** The deallocated cloud VM this node is (scripts/standby-worker.mts). */
  standby?: StandbySpec
  /** A home broker (`isBrokerNode`): never takes a dispatched job. Absent = `false` (a dispatchable node). */
  brokerNode?: boolean
  /** Operator display label for where the node lives (e.g. `shed`, `azure`); trimmed, non-empty. */
  location?: string
  /** Operator display flag for war-room nodes (Machines dialog badge). */
  warRoom?: boolean
  /** Never takes a merge gate or merge-train check (pool-profiles `node_gate_disabled`); absent = allowed. */
  gateDisabled?: boolean
  /** Only runs test files; seen only by a `loadPoolConfig({ includeTestsOnlyNodes: true })` caller. Absent = `false`. */
  testsOnly?: boolean
  /** Always set on a `testsOnly` node; absent on any other = `linux` (undeclared). */
  os?: NodeOs
  /** Order among machines that admit a job, lowest first (pool-placement-tier `byPlacementTier`); absent = last. */
  placementTier?: number
  /** The Lima VM of this Mac that runs Docker suites (mac-docker-group.mts); absent = it runs none. */
  dockerVm?: string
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

/** External repo name grammar (a `--repo` checkout basename: no separators, no leading dot). */
export const EXTERNAL_REPO_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

function normalizeExternalRepos(name: string, raw: unknown): PoolNodeConfig['externalRepos'] {
  if (raw === undefined) return undefined
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new PoolConfigError(`compute pool node "${name}": externalRepos must be an object`)
  }
  const out: Record<string, string> = {}
  for (const [repo, dir] of Object.entries(raw as Record<string, unknown>)) {
    if (!EXTERNAL_REPO_NAME_RE.test(repo)) {
      throw new PoolConfigError(
        `compute pool node "${name}": invalid externalRepos name ${JSON.stringify(repo)}`,
      )
    }
    out[repo] = validateRemoteRepoDir(dir)
  }
  return Object.freeze(out)
}

function normalizeAgy(name: string, raw: unknown): PoolNodeConfig['agy'] {
  if (raw === undefined) return undefined
  const where = `compute pool node "${name}"`
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new PoolConfigError(`${where}: agy must be an object`)
  }
  const { account } = raw as Record<string, unknown>
  return account === undefined ? {} : { account: assertAgyAccount(account, `${where} agy.account`) }
}

function normalizeStandby(name: string, local: boolean, raw: unknown): StandbySpec | undefined {
  if (raw === undefined) return undefined
  const where = `compute pool node "${name}": standby`
  if (local) throw new PoolConfigError(`${where} is not allowed on \`local\` (the executing node)`)
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
    throw new PoolConfigError(`${where} must be an object`)
  const { provider, resourceGroup, vmName } = raw as Record<string, unknown>
  if (provider !== 'azure') throw new PoolConfigError(`${where}.provider must be "azure"`)
  if (typeof resourceGroup !== 'string' || !AZURE_RG_RE.test(resourceGroup))
    throw new PoolConfigError(`${where}.resourceGroup is not a valid Azure resource group name`)
  if (typeof vmName !== 'string' || !AZURE_VM_RE.test(vmName))
    throw new PoolConfigError(`${where}.vmName is not a valid Azure VM name`)
  return { provider, resourceGroup, vmName }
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
  const agy = normalizeAgy(name, raw.agy)
  const externalRepos = normalizeExternalRepos(name, raw.externalRepos)
  const arch = raw.arch === 'arm64' ? 'aarch64' : raw.arch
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
  if (raw.codexAttested !== undefined && typeof raw.codexAttested !== 'boolean') {
    throw new PoolConfigError(`compute pool node "${name}": codexAttested must be a boolean`)
  }
  if (raw.state !== undefined && !(NODE_LIFECYCLES as readonly unknown[]).includes(raw.state)) {
    throw new PoolConfigError(
      `compute pool node "${name}": state must be one of ${NODE_LIFECYCLES.join(', ')}`,
    )
  }
  if (raw.ephemeral !== undefined && typeof raw.ephemeral !== 'boolean') {
    throw new PoolConfigError(`compute pool node "${name}": ephemeral must be a boolean`)
  }
  const standby = normalizeStandby(name, local, raw.standby)
  if (raw.brokerNode !== undefined && typeof raw.brokerNode !== 'boolean') {
    throw new PoolConfigError(`compute pool node "${name}": brokerNode must be a boolean`)
  }
  if (local && raw.brokerNode === true) {
    throw new PoolConfigError(
      `compute pool node "${name}": brokerNode is not allowed on \`local\` (the executing node runs dispatched jobs)`,
    )
  }
  const location = typeof raw.location === 'string' ? raw.location.trim() : raw.location
  if (location !== undefined && (typeof location !== 'string' || location === '')) {
    throw new PoolConfigError(`compute pool node "${name}": location must be a non-empty string`)
  }
  if (raw.warRoom !== undefined && typeof raw.warRoom !== 'boolean') {
    throw new PoolConfigError(`compute pool node "${name}": warRoom must be a boolean`)
  }
  if (raw.gateDisabled !== undefined && typeof raw.gateDisabled !== 'boolean') {
    throw new PoolConfigError(`compute pool node "${name}": gateDisabled must be a boolean`)
  }
  if (raw.testsOnly !== undefined && typeof raw.testsOnly !== 'boolean') {
    throw new PoolConfigError(`compute pool node "${name}": testsOnly must be a boolean`)
  }
  if (raw.testsOnly === true && (local || raw.brokerNode === true)) {
    throw new PoolConfigError(
      `compute pool node "${name}": testsOnly is not allowed ${local ? 'on `local`' : 'together with brokerNode'}`,
    )
  }
  const os = raw.os === undefined && raw.testsOnly === true ? 'linux' : raw.os
  if (os !== undefined && !(NODE_OSES as readonly unknown[]).includes(os)) {
    throw new PoolConfigError(
      `compute pool node "${name}": os must be one of ${NODE_OSES.join(', ')}`,
    )
  }
  if (os === 'darwin' && raw.testsOnly !== true) {
    throw new PoolConfigError(`compute pool node "${name}": os "darwin" requires testsOnly: true`)
  }
  const tier = raw.placementTier
  if (tier !== undefined && !(typeof tier === 'number' && Number.isInteger(tier) && tier >= 1)) {
    throw new PoolConfigError(`compute pool node "${name}": placementTier must be an integer >= 1`)
  }
  const { dockerVm } = raw
  if (dockerVm !== undefined && (typeof dockerVm !== 'string' || !NODE_NAME_RE.test(dockerVm))) {
    throw new PoolConfigError(`compute pool node "${name}": dockerVm must be the name of a Lima VM`)
  }
  if (dockerVm !== undefined && os !== 'darwin') {
    throw new PoolConfigError(`compute pool node "${name}": dockerVm requires os "darwin"`)
  }
  const sandboxRuntime = raw.sandboxRuntime
  if (
    sandboxRuntime !== undefined &&
    !(SANDBOX_RUNTIMES as readonly unknown[]).includes(sandboxRuntime)
  ) {
    throw new PoolConfigError(
      `compute pool node "${name}": sandboxRuntime must be one of ${SANDBOX_RUNTIMES.join(', ')}`,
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
    ...(agy ? { agy } : {}),
    ...(arch !== undefined ? { arch: arch as NodeArch } : {}),
    ...(typeof raw.kvm === 'boolean' ? { kvm: raw.kvm } : {}),
    ...(typeof poolNodeName === 'string' ? { poolNodeName } : {}),
    ...(sandboxRuntime !== undefined ? { sandboxRuntime: sandboxRuntime as SandboxRuntime } : {}),
    ...(typeof raw.codexAttested === 'boolean' ? { codexAttested: raw.codexAttested } : {}),
    ...(externalRepos ? { externalRepos } : {}),
    ...(raw.state !== undefined ? { state: raw.state as NodeLifecycle } : {}),
    ...(typeof raw.ephemeral === 'boolean' ? { ephemeral: raw.ephemeral } : {}),
    ...(standby ? { standby } : {}),
    ...(typeof raw.brokerNode === 'boolean' ? { brokerNode: raw.brokerNode } : {}),
    ...(typeof location === 'string' ? { location } : {}),
    ...(typeof raw.warRoom === 'boolean' ? { warRoom: raw.warRoom } : {}),
    ...(typeof raw.gateDisabled === 'boolean' ? { gateDisabled: raw.gateDisabled } : {}),
    ...(typeof raw.testsOnly === 'boolean' ? { testsOnly: raw.testsOnly } : {}),
    ...(os !== undefined ? { os: os as NodeOs } : {}),
    ...(tier !== undefined ? { placementTier: tier as number } : {}),
    ...(typeof dockerVm === 'string' ? { dockerVm } : {}),
  }
}

/** A registry text's raw node entries, by form (only the object form carries pool-level options). */
type PoolSpec =
  | { readonly form: 'list'; readonly list: unknown[] }
  | { readonly form: 'array'; readonly list: unknown[] }
  | { readonly form: 'object'; readonly list: unknown[]; readonly top: Record<string, unknown> }

export function readPoolSpec(text: string, source: string): PoolSpec {
  const t = text.trim()
  if (!(t.startsWith('[') || t.startsWith('{')))
    return { form: 'list', list: t.split(/[\s,]+/).filter(Boolean) }
  let parsed: unknown
  try {
    parsed = JSON.parse(t)
  } catch (err) {
    throw new PoolConfigError(`${source}: invalid JSON (${(err as Error)?.message ?? err})`)
  }
  if (Array.isArray(parsed)) return { form: 'array', list: parsed }
  const list = (parsed as { nodes?: unknown } | null)?.nodes
  if (!Array.isArray(list))
    throw new PoolConfigError(`${source}: expected a JSON array or {"nodes": [...]}`)
  return { form: 'object', list, top: parsed as Record<string, unknown> }
}

function parsePoolSpec(
  text: string,
  source: string,
  { warn, includeDisabled }: { warn: Warn; includeDisabled: boolean },
): PoolNodeConfig[] {
  const nodes = readPoolSpec(text, source)
    .list.filter(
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

type RegistryIo = {
  env?: Env
  readFile?: (p: string) => string
  exists?: (p: string) => boolean
}

/** The registry text in effect (KOVO_COMPUTE_POOL, then compute-pool.json) or null (DEFAULT_POOL). */
export function poolSource({
  env = process.env,
  readFile = (p: string) => readFileSync(p, 'utf8'),
  exists = existsSync,
}: RegistryIo): { text: string; source: string } | null {
  if (env.KOVO_COMPUTE_POOL?.trim())
    return { text: env.KOVO_COMPUTE_POOL, source: 'KOVO_COMPUTE_POOL' }
  const path = poolConfigPath(env)
  return exists(path) ? { text: readFile(path), source: path } : null
}

/**
 * Resolve the pool registry: KOVO_COMPUTE_POOL, then compute-pool.json, then DEFAULT_POOL. `includeDisabled`
 * keeps `disabled: true` entries (pool-join re-enrollment reads a parked node's layout); `includeBrokerNodes` keeps
 * `brokerNode: true` entries (inventory / layout readers and `assertDispatchTarget` only: every placement consumer
 * takes the default, so a broker node is never probed or placed on); `includeTestsOnlyNodes` keeps `testsOnly: true`
 * entries (test-file runners, layout / lifecycle readers and `assertDispatchTarget`; independent of `includeBrokerNodes`); `warn` receives the unknown-key warnings
 * (default: stderr). A registry whose every entry is dropped throws (nothing is dispatchable).
 */
export function loadPoolConfig({
  warn = stderrWarn,
  includeDisabled = false,
  includeBrokerNodes = false,
  includeTestsOnlyNodes = false,
  ...io
}: RegistryIo & {
  warn?: Warn
  includeDisabled?: boolean
  includeBrokerNodes?: boolean
  includeTestsOnlyNodes?: boolean
} = {}): PoolNodeConfig[] {
  const spec = poolSource(io)
  if (!spec) return DEFAULT_POOL.map(n => ({ ...n }))
  const nodes = parsePoolSpec(spec.text, spec.source, { warn, includeDisabled })
  const visible = includeTestsOnlyNodes ? nodes : nodes.filter(n => n.testsOnly !== true)
  const kept = includeBrokerNodes ? visible : excludeBrokerNodes(visible)
  if (kept.length === 0)
    throw new PoolConfigError(
      `${spec.source}: every compute pool node is a brokerNode or testsOnly (nothing dispatchable)`,
    )
  return kept
}

/**
 * `nodes` with the lifecycle the registry gives each of them now. A waiting job keeps the node list it started with, so
 * every probe asks again: a node drained meanwhile takes nothing more, and one that is back takes jobs again. One that
 * is `testsOnly` since the list was read takes nothing more from it either: that list knows it as a full worker. A node
 * the registry does not name keeps its own state, as does every node while the registry cannot be read (one `warn`).
 */
export function withCurrentLifecycle<
  T extends Pick<PoolNodeConfig, 'name' | 'state'> & { readonly testsOnly?: boolean },
>(nodes: readonly T[], { warn = stderrWarn, ...io }: RegistryIo & { warn?: Warn } = {}): T[] {
  try {
    const spec = poolSource(io)
    if (!spec) return [...nodes]
    const parsed = parsePoolSpec(spec.text, spec.source, { warn: () => {}, includeDisabled: true })
    const now = new Map(parsed.map(n => [n.name, n]))
    return nodes.map(n => {
      const current = now.get(n.name)
      if (!current) return n
      const state = current.testsOnly && !n.testsOnly ? 'draining' : current.state
      return state === n.state ? n : { ...n, state }
    })
  } catch (err) {
    warn(
      `compute pool lifecycle not re-read, waiting jobs keep the last one: ${(err as Error).message}`,
    )
    return [...nodes]
  }
}

/**
 * Fail closed (PoolConfigError) when a remote run's ssh `host` or placed `nodeName` names (by name, ssh alias, or
 * `poolNodeName`) a `brokerNode: true` entry (`BROKER_NODE_FORBIDDEN`), or a `testsOnly: true` one without
 * `allowTestsOnly` (`TESTS_ONLY_NODE_FORBIDDEN`): the last-mile guard every remote run resolves through (kovo-paths
 * `resolveRemoteTarget`), so an explicit / ad-hoc target can never reach either.
 */
export function assertDispatchTarget(
  nodes: readonly PoolNodeConfig[],
  {
    host,
    nodeName,
    allowTestsOnly,
  }: { host: string; nodeName: string | null; allowTestsOnly: boolean },
): void {
  const targets = new Set([host, ...(nodeName === null ? [] : [nodeName])])
  const named = nodes.filter(n =>
    [n.name, n.host, n.poolNodeName].some(id => id !== undefined && targets.has(id)),
  )
  const broker = named.find(isBrokerNode)
  if (broker)
    throw new PoolConfigError(
      `${BROKER_NODE_FORBIDDEN}: node "${broker.name}" is a brokerNode (${BROKER_NODE_REASON}): ` +
        'no dispatched job, gate, or rerun may run on it',
    )
  const testsOnly = allowTestsOnly ? undefined : named.find(n => n.testsOnly === true)
  if (testsOnly)
    throw new PoolConfigError(
      `${TESTS_ONLY_NODE_FORBIDDEN}: node "${testsOnly.name}" is testsOnly: ` +
        'only test shards and the plan and checks step of a pre-queue check may run on it',
    )
}

/** Pool-level options (the `{"nodes": [...], ...}` object form's top-level keys). */
export interface PoolOptions {
  /**
   * Start standby VMs on ordinary LAN saturation. Default `false` (FLEET-BURST-DEFAULT): scripts/standby-worker.mts
   * starts one only on a LAN outage (`onlineLanWorkers === 0`) or an explicit `--burst`.
   */
  readonly autoBurstOnSaturation: boolean
}

export function loadPoolOptions(io: RegistryIo = {}): PoolOptions {
  const src = poolSource(io)
  const spec = src ? readPoolSpec(src.text, src.source) : null
  const auto = spec?.form === 'object' ? spec.top.autoBurstOnSaturation : undefined
  if (auto !== undefined && typeof auto !== 'boolean')
    throw new PoolConfigError(`${src?.source}: autoBurstOnSaturation must be a boolean`)
  return { autoBurstOnSaturation: auto ?? false }
}
