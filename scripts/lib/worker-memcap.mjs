/**
 * Per-worker memory caps for `scripts/dispatch-worker.mjs`.
 *
 * Why: worker children inherit the room pane's cgroup. One runaway process (a 70 GB RSS node
 * test, 2026-12-03) tripped the global kernel OOM killer and systemd stopped the whole room
 * scope (OOMPolicy=stop), killing the room host and every worker it had dispatched. Each worker
 * child (claude, and the opencode fallback) now runs in its own transient user scope:
 *
 *   systemd-run --user --scope -q --unit=kovo-worker-<slug>-<ts>[-opencode] \
 *     --slice=kovo-workers.slice -p MemoryMax=<12G> -p MemorySwapMax=0 -- <cmd> <args...>
 *
 * The scope inherits OOMPolicy=stop, so a cap hit kills ONLY that worker's scope; the shared
 * `kovo-workers.slice` bounds all workers together. Scope mode exec()s the command, so the watchdog's
 * SIGTERM, stdio pipes, cwd, and env all reach the worker unchanged.
 *
 * Proportional slice caps (`proportionalSliceCaps`, scripts/lib/worker-memcap-proportional.mts): both slices nest
 * under `kovo.slice`, sized from the HOST (`os.totalmem()` / `os.cpus().length`, the online CPUs; never the caller's
 * affinity- or cgroup-quota-constrained `os.availableParallelism()`, which made a gate running inside a throttled
 * `kovo.slice` re-size it from its own quota and ratchet it down) minus the node-role reserve (pool-profiles RESERVES;
 * role = `nodeRole`: the `KOVO_POOL_NODE` pool node's `interactive` flag; unset or absent from the registry ->
 * `unknown`, which fails closed: no slice is ever (re)sized for it; `kovo.slice` runs at CPUWeight=100, never idle).
 * `applySliceCaps` checks the user manager delegates cpu + memory, sets `kovo.slice` first (stderr event
 * `memcap.proportional_kovo_slice_applied`), then the child slice (`systemctl --user set-property --runtime`,
 * best-effort, one structured stderr line on failure). `KOVO_WORKERS_MEM_MAX` still overrides the worker
 * slice MemoryMax; `KOVO_CGROUP_ROOT` relocates the cgroup v2 mount the delegation check
 * reads. `scripts/worker-gate.sh` re-execs the gate in `kovo-gates.slice` through this module's
 * CLI: `node scripts/lib/worker-memcap.mjs gate-slice-argv` prints the `systemd-run` slice argv (one per
 * line, exit 0) or the unavailability reason (exit 3), plus one stderr `worker-memcap: GATE_CPU_PIN=<range|unpinned>`
 * marker (the gates slice's pinned CPUs, read back by sharded-gate-run.mts `GATE_SHARD_PLACEMENT`).
 *
 * Reversible gate CPU pinning (`applyGateCpuPin`): on a `merge_checks_first` node (pool-profiles `nodeRole`) whose
 * `<state>/gate-cpu-pin.json` enables it and whose user manager delegates `cpuset`, every gate pins
 * `kovo-gates.slice` and the other kovo child slices to disjoint `AllowedCPUs=` ranges (`computeGateCpuPinPlan`),
 * each in its own `systemctl --user set-property --runtime` call after the slice caps. `"enabled": false` clears
 * `AllowedCPUs=` on every child. Toggle: `node scripts/lib/worker-memcap.mjs --cpu-pin on|off [--node <name>]...`.
 *
 * Cap kills are detected from the unit (`Result=oom-kill`, kept because failed units linger until
 * `reset-failed`) or, as a fallback, a SIGKILL/137 exit with MemoryPeak within 5% of MemoryMax.
 * MemoryPeak of a cleanly exited scope is gone with its unit, so a tracker samples the scope's
 * cgroup `memory.peak` while the worker runs, and its `cpu.stat` `usage_usec` with it (the CPU total systemd logs
 * as "Consumed ... CPU time"; the last sample is up to PEAK_SAMPLE_MS old).
 *
 * A command an operator starts on a worker by hand (pool-exec, `pool-scheduler remote-exec`) gets the scope of a coding
 * job through two CLI modes, called by the remote script (pool-remote-run.mts `remoteProcessGroupRunLines`):
 * `hand-scope-argv` prints the words to put in front of the command (one per line, exit 0) or why there is no limit
 * (exit 3); `hand-scope-exit <unit> <exit code>` prints one stderr line when the limit ended the command.
 *
 * Zero dependencies; every system call goes through an injectable `run(cmd, args)` (spawnSync
 * shape) so tests drive it with fake `systemd-run` / `systemctl` binaries on PATH.
 */

import { spawnSync } from 'node:child_process'
import { mkdirSync, readFileSync, watch, writeFileSync } from 'node:fs'
import { cpus, totalmem } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { DEFAULT_POOL, KOVO_SLICE_MEMORY_HIGH_RATIO, nodeRole as placementRole, RESERVES } from './pool-profiles.mjs'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { loadPoolConfig } from './pool-registry.mts'
import { SCOPE_WITHOUT_BUS_ARG, withSessionBus } from './session-bus-env.mts'
import {
  checkCpusetDelegation,
  checkSliceDelegation,
  computeProportionalSliceCaps,
  decideGateCpuPin,
  GATE_CPU_PIN_FILE,
  GATE_CPU_PIN_OTHER_SLICES,
  GATES_SLICE,
  parseGateCpuPinConfig,
  KOVO_SLICE,
  sliceDelegationFailure,
  WORKERS_SLICE,
} from './worker-memcap-proportional.mts'

export { GATES_SLICE, KOVO_SLICE, WORKERS_SLICE }
export const DEFAULT_WORKER_MEM_MAX = '12G'
export const HEAVY_WORKER_MEM_MAX = '32G'
/**
 * Host RAM at/above which the default per-worker cap rises to HIGH_RAM_WORKER_MEM_MAX. 56 GiB (not 64) so a
 * 60 GiB pool node gets the 18G cap like the 91 GiB nodes: 12G OOM-killed gate tsc/sim-gate runs there.
 */
export const HIGH_RAM_HOST_BYTES = 56 * 1024 ** 3
export const HIGH_RAM_WORKER_MEM_MAX = '18G'

/** Host-sized default per-worker MemoryMax: 18G on >= 56 GiB hosts, else 12G (also for unknown / non-finite RAM). */
export function resolveDefaultWorkerMemMax(totalMemBytes) {
  return Number.isFinite(totalMemBytes) && totalMemBytes >= HIGH_RAM_HOST_BYTES ? HIGH_RAM_WORKER_MEM_MAX : DEFAULT_WORKER_MEM_MAX
}
export const MEM_TIERS = Object.freeze(['standard', 'heavy'])
export const OOM_EXIT_CODE = 137
export const UNIT_PREFIX = 'kovo-worker-'
/** A SIGKILL exit counts as a cap kill when MemoryPeak >= this fraction of MemoryMax. */
export const OOM_PEAK_RATIO = 0.95
export const PEAK_SAMPLE_MS = 10_000
export const CGROUP_ROOT = '/sys/fs/cgroup'

const SIZE_UNITS = { '': 1, B: 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3, T: 1024 ** 4 }
const SIZE_RE = /^(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?$/i

/** systemd-style size (1024-based K/M/G/T, optional `B`/`iB`) -> bytes; null when invalid or 0. */
export function parseMemSize(value) {
  if (typeof value === 'number') return Number.isFinite(value) && value > 0 ? Math.floor(value) : null
  const m = SIZE_RE.exec(String(value ?? '').trim())
  if (!m) return null
  const bytes = Math.floor(Number(m[1]) * SIZE_UNITS[m[2].toUpperCase()])
  return bytes > 0 ? bytes : null
}

/** True when `KOVO_WORKER_MEM_CAP` turns capping off. */
function capDisabledByEnv(env) {
  return /^(?:0|false|off|no)$/i.test(String(env?.KOVO_WORKER_MEM_CAP ?? '').trim())
}

/** Under `node --test` no real scope/slice is touched unless `KOVO_WORKER_MEM_CAP=1`. */
function hermeticTest(env) {
  return Boolean(env?.NODE_TEST_CONTEXT) && String(env?.KOVO_WORKER_MEM_CAP ?? '').trim() !== '1'
}

/**
 * Node role from `KOVO_POOL_NODE` (set on pool-placed jobs) looked up in the pool registry (default: the
 * live compute-pool registry, pool-registry.mts `loadPoolConfig({ env })`, read only when `KOVO_POOL_NODE` is set,
 * so a node enrolled by scripts/pool-join.sh gets headless caps; a malformed registry throws PoolConfigError):
 * `interactive` (or `local` with `interactive` unset) -> 'local', else 'headless'. Unset, or a name the registry
 * does not list (e.g. a node whose own registry is the DEFAULT_POOL fallback) -> 'unknown': never guessed as the
 * desktop, so every slice sizer fails closed on it (`applySliceCaps` logs `slice_caps_failed`, changes nothing).
 */
export function nodeRole(env = process.env, registry = undefined) {
  const name = String(env?.KOVO_POOL_NODE ?? '').trim()
  if (!name) return 'unknown'
  const node = (registry ?? loadPoolConfig({ env: env ?? {}, includeTestsOnlyNodes: true })).find((n) => n?.name === name)
  if (!node) return 'unknown'
  return (node.interactive ?? node.local) ? 'local' : 'headless'
}

/**
 * The HOST shape the proportional caps derive from: total RAM and online CPUs. Never `availableParallelism()`: it
 * honours the calling process's CPU affinity and its cgroup `cpu.max`, so a pinned caller (or a gate inside a
 * throttled `kovo.slice`) would size the whole host as its own share. Tests pass `{ totalMemBytes, cpuCount }`.
 */
export function readHostShape() {
  return { totalMemBytes: totalmem(), cpuCount: cpus().length }
}

/** `kovo.slice` + child caps for `role` on `host`, net of the pool-profiles RESERVES. Throws on an unknown role. */
export function proportionalSliceCaps(role, host = readHostShape()) {
  if (role !== 'local' && role !== 'headless') throw new Error(`unknown slice role ${JSON.stringify(role)}`)
  return computeProportionalSliceCaps({ role, host, reserves: RESERVES, memoryHighRatio: KOVO_SLICE_MEMORY_HIGH_RATIO })
}

/** Child slice caps (`kind`: 'workers' | 'gates') for `role` on `host`. Throws on an unknown kind/role or no budget. */
export function sliceCaps(kind, role, host = readHostShape()) {
  if (kind !== 'workers' && kind !== 'gates') throw new Error(`unknown slice kind ${JSON.stringify(kind)}`)
  const plan = proportionalSliceCaps(role, host)
  if (plan.kind !== 'proportional') throw new Error(`no slice budget (${plan.reason})`)
  return plan[kind]
}

/** User-manager cpu/memory delegation (`KOVO_CGROUP_ROOT` relocates the cgroup v2 mount; default CGROUP_ROOT). */
export function readUserSliceDelegation({
  env = process.env,
  readFile = (p) => readFileSync(p, 'utf8'),
  uid = process.getuid?.() ?? null,
} = {}) {
  return checkSliceDelegation({ cgroupRoot: env?.KOVO_CGROUP_ROOT?.trim() || CGROUP_ROOT, uid, readFile })
}

/** `systemd-run --user --scope` argv fragment placing a scope in the role-capped slice (pure for a given host). */
export function systemdSliceArgs(kind, role, host = readHostShape()) {
  const caps = sliceCaps(kind, role, host)
  return [`--slice=${caps.slice}`, '-p', `MemoryMax=${caps.MemoryMax}`, '-p', `CPUQuota=${caps.CPUQuota}`]
}

/**
 * Resolve the cap config (pure). Precedence for the per-worker cap:
 * `--mem-tier heavy` (32G) > `KOVO_WORKER_MEM_MAX` > 12G.
 * Slice total: `KOVO_WORKERS_MEM_MAX` > the proportional workers cap for nodeRole on `host` (host RAM minus the
 * role reserve); the slice CPUQuota always comes from the role. A host with no budget left after its reserve keeps
 * the per-worker cap with `sliceMax: null` (the slice set then fails and warns). `KOVO_WORKER_MEM_CAP=0` disables
 * everything. Under `node --test` capping is off unless `KOVO_WORKER_MEM_CAP=1` (tests never create real scopes).
 * Throws `Error` with a usage message on an invalid size (callers wrap it as a usage error).
 */
export function resolveMemCapConfig({ memTier } = {}, env = process.env, { registry, host = readHostShape() } = {}) {
  if (memTier !== undefined && !MEM_TIERS.includes(memTier)) {
    throw new Error(`invalid --mem-tier "${memTier}" (expected one of: ${MEM_TIERS.join(', ')})`)
  }
  let size
  let source
  if (memTier === 'heavy') [size, source] = [HEAVY_WORKER_MEM_MAX, '--mem-tier heavy']
  else if (env?.KOVO_WORKER_MEM_MAX?.trim()) [size, source] = [env.KOVO_WORKER_MEM_MAX.trim(), 'KOVO_WORKER_MEM_MAX']
  else [size, source] = [DEFAULT_WORKER_MEM_MAX, 'default']
  const memMaxBytes = parseMemSize(size)
  if (memMaxBytes === null) throw new Error(`invalid ${source} "${size}" (expected a size like 12G, 4096M)`)
  const role = nodeRole(env, registry)
  const plan = role === 'unknown' ? null : proportionalSliceCaps(role, host)
  const roleCaps = plan?.kind === 'proportional' ? plan.workers : null
  const sliceRaw = env?.KOVO_WORKERS_MEM_MAX?.trim() || roleCaps?.MemoryMax || null
  const sliceMaxBytes = sliceRaw === null ? null : parseMemSize(sliceRaw)
  if (sliceRaw !== null && sliceMaxBytes === null) throw new Error(`invalid KOVO_WORKERS_MEM_MAX "${sliceRaw}" (expected a size like 64G)`)
  const base = {
    memMax: String(size).trim(),
    memMaxBytes,
    source,
    memTier: memTier ?? 'standard',
    sliceMax: sliceRaw,
    sliceMaxBytes,
    sliceMaxExplicit: Boolean(env?.KOVO_WORKERS_MEM_MAX?.trim()),
    sliceCpuQuota: roleCaps?.CPUQuota ?? null,
    slice: WORKERS_SLICE,
    role,
    host,
  }
  if (capDisabledByEnv(env)) return { ...base, enabled: false, reason: 'disabled:KOVO_WORKER_MEM_CAP=0' }
  if (hermeticTest(env)) return { ...base, enabled: false, reason: 'disabled:hermetic-test' }
  return { ...base, enabled: true, reason: null }
}

/** `run(cmd, args)` default: spawnSync with the dispatch env (so PATH-resolved fakes work in tests) and its real bus. */
export function makeSystemRunner(env = process.env) {
  return (cmd, args) => spawnSync(cmd, args, { encoding: 'utf8', env: withSessionBus(env), timeout: 10_000 })
}

/** Parse `systemctl show` `Key=Value` lines. */
export function parseShowOutput(text) {
  const out = {}
  for (const line of String(text ?? '').split('\n')) {
    const eq = line.indexOf('=')
    if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim()
  }
  return out
}

function failReason(r, what) {
  if (r?.error) return `${what}:${r.error.code ?? r.error.message}`
  return `${what}:exit-${r?.status ?? 'signal'}`
}

function logSliceLine(line) {
  process.stderr.write(`${line}\n`)
}

/** `systemctl --user set-property --runtime <slice> <props...>`; returns null on success, else the reason. */
function setSliceProperties(run, slice, props) {
  let r
  try {
    r = run('systemctl', ['--user', 'set-property', '--runtime', slice, ...props])
  } catch (err) {
    r = { status: null, error: err }
  }
  return r?.error || r?.status !== 0 ? failReason(r, 'slice-set-property') : null
}

/**
 * Best-effort proportional caps for `kind`'s slice on `host`: an `unknown` role fails closed (`role-unknown`, nothing
 * set: a misrouted caller never shrinks the node's slices); then verifies the user manager delegates cpu + memory
 * (`readDelegation`), sets the parent `kovo.slice` (MemoryMax / MemoryHigh / CPUQuota / CPUWeight; emits one
 * `memcap.proportional_kovo_slice_applied` line via `emit`), then the child slice MemoryMax / CPUQuota / CPUWeight.
 * `memoryMax` / `cpuQuota` override the child value; `null` omits that property. CPUWeight is always (re)applied:
 * `--runtime` properties vanish on reboot, and every gate re-applies them through `resolveGateSlice`. Never
 * throws: returns `{ ok, reason, slice }` and, on failure, writes one structured `slice_caps_failed` line via
 * `log` (`log: null` = the caller reports `reason` itself).
 */
export function applySliceCaps(
  kind,
  role,
  {
    run = makeSystemRunner(),
    memoryMax,
    cpuQuota,
    log = logSliceLine,
    emit = logSliceLine,
    host = readHostShape(),
    readDelegation = readUserSliceDelegation,
  } = {},
) {
  const fail = (reason, slice = null) => {
    log?.(`worker-memcap: slice_caps_failed ${JSON.stringify({ slice, kind, role, reason })}`)
    return { ok: false, reason, slice }
  }
  if (role === 'unknown') return fail('role-unknown:KOVO_POOL_NODE unset or not in the pool registry', KOVO_SLICE)
  let plan
  let caps
  try {
    plan = proportionalSliceCaps(role, host)
    caps = sliceCaps(kind, role, host)
  } catch (err) {
    return fail(`invalid:${err?.message ?? err}`)
  }
  const delegationFailure = sliceDelegationFailure(readDelegation())
  if (delegationFailure) return fail(delegationFailure, KOVO_SLICE)
  const { kovo } = plan
  const { MemoryMax, MemoryHigh, CPUQuota, CPUWeight } = kovo
  const kovoProps = [`MemoryMax=${MemoryMax}`, `MemoryHigh=${MemoryHigh}`, `CPUQuota=${CPUQuota}`, `CPUWeight=${CPUWeight}`]
  const kovoFailure = setSliceProperties(run, KOVO_SLICE, kovoProps)
  if (kovoFailure) return fail(kovoFailure, KOVO_SLICE)
  const applied = { slice: KOVO_SLICE, kind, role, ...host, MemoryMax, MemoryHigh, CPUQuota, CPUWeight }
  emit?.(`worker-memcap: memcap.proportional_kovo_slice_applied ${JSON.stringify(applied)}`)
  const props = []
  if (memoryMax !== null) props.push(`MemoryMax=${memoryMax ?? caps.MemoryMax}`)
  if (cpuQuota !== null) props.push(`CPUQuota=${cpuQuota ?? caps.CPUQuota}`)
  props.push(`CPUWeight=${caps.CPUWeight}`)
  const childFailure = setSliceProperties(run, caps.slice, props)
  if (childFailure) return fail(childFailure, caps.slice)
  return { ok: true, reason: null, slice: caps.slice }
}

const USEC_PER = { us: 1, ms: 1e3, s: 1e6, min: 6e7 }

/** systemd's `CPUQuotaPerSecUSec` (`19.200000s`, `1min 4s`) in percent of a core; `infinity` stays; null: unreadable. */
function quotaPercent(text) {
  if (text === 'infinity') return Infinity
  const parts = String(text ?? '').split(' ').map(part => /^([\d.]+)(us|ms|s|min)$/.exec(part))
  if (parts.some(m => m === null)) return null
  return Math.round(parts.reduce((usec, m) => usec + Number(m[1]) * USEC_PER[m[2]], 0) / 1e4)
}

/**
 * Probe for a usable `systemd-run --user` and make sure the shared slice is capped (role caps via
 * `applySliceCaps`). MemoryMax is set when absent or when `KOVO_WORKERS_MEM_MAX` differs; CPUQuota when
 * systemd reports another one than the role's, or none (an unreported or unreadable value is left alone): a quota kept
 * from before the node's role or reserve changed held one worker's jobs at 19.2 of 27.2 cores for two weeks.
 * Returns `{ available, reason, sliceSet }`. `apply: false` (dry-run) never mutates the slice.
 */
export function probeSystemdScope({ config, run, platform = process.platform, apply = true, readDelegation = readUserSliceDelegation }) {
  if (platform !== 'linux') return { available: false, reason: `platform:${platform}`, sliceSet: false }
  const ver = run('systemd-run', ['--version'])
  if (ver?.error || ver?.status !== 0) return { available: false, reason: failReason(ver, 'systemd-run'), sliceSet: false }
  const show = run('systemctl', ['--user', 'show', config.slice, '-p', 'MemoryMax', '-p', 'CPUQuotaPerSecUSec'])
  if (show?.error || show?.status !== 0) return { available: false, reason: failReason(show, 'systemctl-user-bus'), sliceSet: false }
  const props = parseShowOutput(show.stdout)
  const current = props.MemoryMax ?? ''
  const currentBytes = parseMemSize(current)
  const absent = currentBytes === null // `infinity` / empty / unset
  const memNeedsSet = absent || (config.sliceMaxExplicit && currentBytes !== config.sliceMaxBytes)
  const quotaNow = quotaPercent(props.CPUQuotaPerSecUSec)
  const cpuNeedsSet =
    Boolean(config.sliceCpuQuota) && quotaNow !== null && quotaNow !== parseFloat(config.sliceCpuQuota)
  const needsSet = memNeedsSet || cpuNeedsSet
  if (!needsSet || !apply) return { available: true, reason: null, sliceSet: false, sliceNeedsSet: needsSet, sliceCurrent: current || null }
  const set = applySliceCaps('workers', config.role, {
    run,
    host: config.host,
    readDelegation,
    memoryMax: memNeedsSet ? config.sliceMaxBytes : null,
    cpuQuota: cpuNeedsSet ? config.sliceCpuQuota : null,
    log: null, // createMemCap warns with the reason
  })
  if (!set.ok) return { available: true, reason: null, sliceSet: false, sliceWarning: set.reason }
  return { available: true, reason: null, sliceSet: true }
}

/** `GATE_CPU_PIN=` value of a gate outside a pinned gates slice. */
const UNPINNED = 'unpinned'

/**
 * Gate slice plan for `scripts/worker-gate.sh`: caps `kovo-gates.slice` for the node role (best-effort),
 * then proves a scope can be created there (`systemd-run --user --scope ... -- true`).
 * Returns `{ ok, role, reason, argv, cpuPin }`; `argv` = `systemdSliceArgs('gates', role)` when ok (an `unknown` role:
 * only `--slice=kovo-gates.slice`, so the gate still runs bounded by the slices as they are, which it never re-sizes);
 * `cpuPin` = the gates slice's `applyGateCpuPin` range when ok, else `unpinned`.
 */
export function resolveGateSlice({
  env = process.env,
  run = makeSystemRunner(env),
  platform = process.platform,
  registry = undefined,
  host = readHostShape(),
  readFile = (p) => readFileSync(p, 'utf8'),
} = {}) {
  const role = nodeRole(env, registry)
  const none = (reason) => ({ ok: false, role, reason, argv: [], cpuPin: UNPINNED })
  if (hermeticTest(env)) return none('disabled:hermetic-test')
  if (platform !== 'linux') return none(`platform:${platform}`)
  let argv
  try {
    argv = role === 'unknown' ? [`--slice=${GATES_SLICE}`] : systemdSliceArgs('gates', role, host)
  } catch (err) {
    return none(`no-slice-budget:${err?.message ?? err}`)
  }
  applySliceCaps('gates', role, { run, host, readDelegation: () => readUserSliceDelegation({ env, readFile }) })
  const pin = applyGateCpuPin({ env, run, host, readFile })
  const probe = run('systemd-run', ['--user', '--scope', '--quiet', '--collect', ...argv, '--', 'true'])
  // The gate then runs unsliced: the gates slice's pin does not apply to it.
  if (probe?.error || probe?.status !== 0) return none(failReason(probe, 'systemd-run-scope'))
  return { ok: true, role, reason: null, argv, cpuPin: pin.cpus }
}

/** `<state>/gate-cpu-pin.json` (`$KOVO_STATE_DIR`, else `~/.config/kovo`). */
function gateCpuPinPath(env = process.env) {
  return join(resolveKovoStateDir(env), GATE_CPU_PIN_FILE)
}

/** The pin config file (absent -> `absent`; unreadable -> `invalid`, which clears any pin: fail safe). */
function readGateCpuPinConfig(env, readFile) {
  let text
  try {
    text = readFile(gateCpuPinPath(env))
  } catch (err) {
    if (err?.code === 'ENOENT') return parseGateCpuPinConfig(null)
    return { kind: 'invalid', detail: `unreadable:${err?.code ?? err?.message ?? err}` }
  }
  return parseGateCpuPinConfig(text)
}

/** `AllowedCPUs=<cpus>` on every kovo child slice in one `--runtime` call each; the failure reasons. */
function setAllowedCpus(run, entries) {
  return entries.flatMap(([slice, cpus]) => {
    const failure = setSliceProperties(run, slice, [`AllowedCPUs=${cpus}`])
    return failure ? [`${slice}:${failure}`] : []
  })
}

/**
 * Reversible gate CPU pin for this node (`decideGateCpuPin` over `KOVO_POOL_NODE`'s pool-profiles role, the pin
 * config, the cgroup v2 `cpuset` delegation and `host.cpuCount`), applied as separate `AllowedCPUs=` runtime calls.
 * A failed pin call clears every child (never a half-pinned split). Never throws: `{ cpus, decision }`, `cpus` =
 * the gates slice range when pinned, else UNPINNED; one `gate_cpu_pin` stderr line unless the pin does not apply.
 */
export function applyGateCpuPin({
  env = process.env,
  run = makeSystemRunner(env),
  host = readHostShape(),
  readFile = (p) => readFileSync(p, 'utf8'),
  log = logSliceLine,
} = {}) {
  const node = String(env?.KOVO_POOL_NODE ?? '').trim()
  const cgroupRoot = env?.KOVO_CGROUP_ROOT?.trim() || CGROUP_ROOT
  const decision = decideGateCpuPin({
    node,
    placementRole: placementRole({ name: node }),
    config: readGateCpuPinConfig(env, readFile),
    cpuset: checkCpusetDelegation({ cgroupRoot, uid: process.getuid?.() ?? null, readFile }),
    cpuCount: host.cpuCount,
  })
  const report = (fields, cpus) => {
    log?.(`worker-memcap: gate_cpu_pin ${JSON.stringify({ node, ...fields, cpus })}`)
    return { cpus, decision }
  }
  const clearAll = () => setAllowedCpus(run, [GATES_SLICE, ...GATE_CPU_PIN_OTHER_SLICES].map((s) => [s, '']))
  switch (decision.kind) {
    case 'skip':
      return { cpus: UNPINNED, decision }
    case 'unavailable':
      return report({ decision: decision.kind, reason: decision.reason }, UNPINNED)
    case 'clear': {
      const failed = clearAll()
      return report({ decision: decision.kind, reason: decision.reason, failed }, UNPINNED)
    }
    case 'pin': {
      const { gatesCpus, otherCpus } = decision.plan
      const failed = setAllowedCpus(run, [[GATES_SLICE, gatesCpus], ...GATE_CPU_PIN_OTHER_SLICES.map((s) => [s, otherCpus])])
      if (failed.length === 0) return report({ decision: decision.kind, otherCpus }, gatesCpus)
      return report({ decision: 'pin_failed', failed, cleared_failed: clearAll() }, UNPINNED)
    }
    default:
      throw new Error(`unknown gate cpu pin decision ${JSON.stringify(decision)}`)
  }
}

/** `--cpu-pin on|off [--node <name>]...`: write the pin config (nodes default: the file's, else merge_checks_first). */
function writeGateCpuPinCli(args, env = process.env) {
  const [mode, ...rest] = args
  const nodes = []
  for (let i = 0; i < rest.length; i += 2) {
    if (rest[i] !== '--node' || !rest[i + 1]?.trim()) return usage()
    nodes.push(rest[i + 1].trim())
  }
  if (mode !== 'on' && mode !== 'off') return usage()
  const path = gateCpuPinPath(env)
  const prior = readGateCpuPinConfig(env, (p) => readFileSync(p, 'utf8'))
  const defaults = prior.kind === 'config' && prior.nodes.length > 0
    ? prior.nodes
    : DEFAULT_POOL.filter((n) => placementRole(n) === 'merge_checks_first').map((n) => n.name)
  const config = { enabled: mode === 'on', nodes: nodes.length > 0 ? nodes : [...defaults] }
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, `${JSON.stringify(config)}\n`)
  process.stdout.write(`gate-cpu-pin: ${path} ${JSON.stringify(config)} (applied by the next gate on each node)\n`)
}

function usage() {
  process.stderr.write('usage: node scripts/lib/worker-memcap.mjs gate-slice-argv\n' +
    '       node scripts/lib/worker-memcap.mjs hand-scope-argv | hand-scope-exit <unit> <exit code>\n' +
    '       node scripts/lib/worker-memcap.mjs --cpu-pin on|off [--node <name>]...\n')
  process.exitCode = 2
}

function compactTs(now) {
  return new Date(now).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
}

/**
 * `hand-scope-argv`: the scope of a coding job for a command of this shell. Slice, limit and host size are
 * dispatch-worker's own. The command's environment stays as it is: the bus is off in the scope only where the job runs
 * without it already, and then systemd-run alone gets the real address. A throwaway scope with the same arguments runs
 * first: a refusal after the command was handed over would read as the command's own exit.
 */
async function handScopeArgv(env = process.env) {
  const { resolveDispatchMemCapConfig } = await import('./dispatch-worker-options.mts')
  const run = makeSystemRunner(env)
  const cap = createMemCap({ config: resolveDispatchMemCapConfig({}, env), env, run, branch: 'hand-command' })
  if (!cap.enabled) return { ok: false, reason: cap.reason }
  const bus = withSessionBus(env).DBUS_SESSION_BUS_ADDRESS
  const busIsOff = bus !== env.DBUS_SESSION_BUS_ADDRESS
  const scopeArgs = (unit, command) => [
    // The command and its `$` arrive verbatim, and systemd does not log it as the unit's description.
    '--expand-environment=no', '--description=kovo hand command',
    ...buildScopeArgs({ unit, config: cap.config, command }).filter((arg) => busIsOff || arg !== SCOPE_WITHOUT_BUS_ARG),
  ]
  const probe = run('systemd-run', ['--collect', ...scopeArgs(cap.unitFor('probe'), 'true')])
  if (probe?.error || probe?.status !== 0) return { ok: false, reason: `unavailable:${failReason(probe, 'systemd-run-scope')}` }
  const busWords = bus === undefined ? ['-u', 'DBUS_SESSION_BUS_ADDRESS'] : [`DBUS_SESSION_BUS_ADDRESS=${bus}`]
  const words = ['systemd-run', ...scopeArgs(cap.unitFor(), 'true').slice(0, -1)]
  return { ok: true, argv: busIsOff ? ['env', ...busWords, ...words] : words }
}

/** `hand-scope-exit <unit> <exit code>`: name the limit and the peak when the limit ended the command. */
async function reportHandScopeExit(unit, exitCode, env = process.env) {
  const { resolveDispatchMemCapConfig } = await import('./dispatch-worker-options.mts')
  const config = resolveDispatchMemCapConfig({}, env)
  const show = inspectScope({ unit, run: makeSystemRunner(env) })
  const { oom, evidence, memPeak } = classifyScopeExit({ show, exitCode, config })
  if (!oom) return
  const peak = memPeak === null ? 'not recorded' : `${(memPeak / 1024 ** 3).toFixed(1)}G`
  process.stderr.write(`worker-memcap: the memory limit ended the command: MemoryMax=${config.memMax} peak=${peak} (${evidence}, exit ${exitCode})\n`)
}

/** `kovo-worker-<branch-or-worktree-slug>-<ts>-<pid>[-<role>]` (valid systemd unit name, no `.scope`). */
export function buildUnitName({ branch, worktree, now = Date.now(), pid = process.pid, role } = {}) {
  const label = branch && branch !== 'HEAD' ? String(branch).replace(/^agents\//, '') : basename(String(worktree ?? 'worker'))
  const slug = label.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'worker'
  return `${UNIT_PREFIX}${slug}-${compactTs(now)}-${pid}${role ? `-${role}` : ''}`
}

/** argv for `systemd-run --user --scope` around `command args...`, which runs without the session bus (pure). */
export function buildScopeArgs({ unit, config, command, args = [] }) {
  return [
    '--user', '--scope', '-q',
    `--unit=${unit}`,
    `--slice=${config.slice}`,
    '-p', `MemoryMax=${config.memMaxBytes}`,
    '-p', 'MemorySwapMax=0',
    SCOPE_WITHOUT_BUS_ARG,
    '--', command, ...args,
  ]
}

/** Wrap an invocation `{ command, args, env, ... }` into its capped scope; systemd-run gets the real bus (pure). */
export function wrapInvocation(inv, { unit, config, systemdRunBin = 'systemd-run' }) {
  const args = buildScopeArgs({ unit, config, command: inv.command, args: inv.args })
  const inner = { command: inv.command, args: inv.args }
  return { ...inv, env: inv.env && withSessionBus(inv.env), command: systemdRunBin, args, unit, inner }
}

/**
 * Classify a finished scope. `show` = parsed `systemctl show` of the unit (may be empty);
 * `polledPeak` = max sampled cgroup memory.peak. Pure.
 */
export function classifyScopeExit({ show = {}, exitCode = null, signal = null, polledPeak = null, config }) {
  const showPeak = /^\d+$/.test(show.MemoryPeak ?? '') ? Number(show.MemoryPeak) : null
  const memPeak = [showPeak, polledPeak].filter((v) => typeof v === 'number' && Number.isFinite(v)).reduce((a, b) => Math.max(a, b), -1)
  const peak = memPeak >= 0 ? memPeak : null
  const killed = signal === 'SIGKILL' || exitCode === OOM_EXIT_CODE
  let oom = false
  let evidence = null
  if (show.Result === 'oom-kill') {
    oom = true
    evidence = 'result:oom-kill'
  } else if (killed && peak !== null && config?.memMaxBytes && peak >= config.memMaxBytes * OOM_PEAK_RATIO) {
    oom = true
    evidence = 'sigkill+peak≈max'
  }
  return { oom, evidence, memPeak: peak, result: show.Result ?? null }
}

/**
 * Samples the scope cgroup's `memory.peak` and CPU use while the worker runs (the unit — and its MemoryPeak —
 * is garbage-collected when a scope exits cleanly). It also counts the scope's OOM kills (`memory.events`), read on
 * every change of that file: a scope with `OOMPolicy=continue` outlives a kill, and systemd then reports none.
 * Best-effort: every failure is ignored.
 */
export function createPeakTracker({ unit, run, readFile = (p) => readFileSync(p, 'utf8'), cgroupRoot = CGROUP_ROOT, intervalMs = PEAK_SAMPLE_MS }) {
  let cgroup = null
  let peak = null
  let cpuUsec = null
  let oomKills = 0
  let eventsWatch = null
  let timer = null
  const sampleCpu = () => {
    const usec = /^usage_usec (\d+)$/m.exec(String(readFile(join(cgroupRoot, cgroup, 'cpu.stat'))))?.[1]
    if (usec !== undefined) cpuUsec = Math.max(cpuUsec ?? 0, Number(usec))
  }
  const sampleOomKills = () => {
    try {
      const kills = /^oom_kill (\d+)$/m.exec(String(readFile(join(cgroupRoot, cgroup, 'memory.events'))))?.[1]
      if (kills !== undefined) oomKills = Math.max(oomKills, Number(kills))
    } catch {
      // cgroup gone or unreadable: keep the last count
    }
  }
  const watchOomKills = () => {
    try {
      eventsWatch = watch(join(cgroupRoot, cgroup, 'memory.events'), { persistent: false }, sampleOomKills)
      eventsWatch.on('error', () => {}) // the periodic sample still reads the count
    } catch {
      // no watch on this host: the periodic sample still reads the count
    }
  }
  const sample = () => {
    try {
      if (!cgroup) {
        const r = run('systemctl', ['--user', 'show', `${unit}.scope`, '-p', 'ControlGroup'])
        const cg = r?.status === 0 ? parseShowOutput(r.stdout).ControlGroup : ''
        if (!cg || !cg.startsWith('/')) return peak
        cgroup = cg
        if (timer) watchOomKills()
      }
      sampleOomKills()
      const v = Number(String(readFile(join(cgroupRoot, cgroup, 'memory.peak'))).trim())
      if (Number.isFinite(v) && v >= 0) peak = Math.max(peak ?? 0, v)
      sampleCpu()
    } catch {
      // cgroup gone or unreadable: keep the last sample
    }
    return peak
  }
  return {
    start() {
      const first = setTimeout(sample, Math.min(1000, intervalMs))
      first.unref?.()
      timer = setInterval(sample, intervalMs)
      timer.unref?.()
    },
    stop() {
      if (timer) clearInterval(timer)
      timer = null
      eventsWatch?.close()
      eventsWatch = null
      return peak
    },
    sample,
    get peak() {
      return peak
    },
    get cpuUsec() {
      return cpuUsec
    },
    get oomKills() {
      return oomKills
    },
  }
}

/** Read the finished unit's Result/MemoryPeak, then `reset-failed` it so failed scopes never pile up. */
export function inspectScope({ unit, run }) {
  let show = {}
  try {
    const r = run('systemctl', ['--user', 'show', `${unit}.scope`, '-p', 'Result', '-p', 'MemoryPeak', '-p', 'ActiveState'])
    if (r?.status === 0) show = parseShowOutput(r.stdout)
  } catch {
    show = {}
  }
  if (show.ActiveState === 'failed') {
    try {
      run('systemctl', ['--user', 'reset-failed', `${unit}.scope`])
    } catch {
      // best-effort cleanup
    }
  }
  return show
}

let warnedUnavailable = false
/** Test hook: re-arm the warn-once latch. */
export function resetMemCapWarnings() {
  warnedUnavailable = false
}

/**
 * Build the dispatch-time memory-cap controller.
 * Returns `{ config, enabled, reason, wrap(inv, role) -> { inv, scope }, finish(scope, { exitCode, signal }), cpuSec() }`.
 * `cpuSec()` is the CPU of every finished scope so far (null: none was sampled).
 * When capping is off/unavailable `wrap` is the identity and `finish` reports `{ oom: false, memPeak: null }`.
 */
export function createMemCap({ config, env = process.env, run = makeSystemRunner(env), platform = process.platform, branch, worktree, now = Date.now(), pid = process.pid, warn = () => {}, apply = true, readFile, cgroupRoot, intervalMs }) {
  let enabled = config.enabled
  let reason = config.reason
  let probe = null
  if (enabled) {
    probe = probeSystemdScope({ config, run, platform, apply, readDelegation: () => readUserSliceDelegation({ env }) })
    if (!probe.available) {
      enabled = false
      reason = `unavailable:${probe.reason}`
      if (!warnedUnavailable) {
        warnedUnavailable = true
        warn(`[dispatch-worker] warning: systemd-run --user unavailable (${probe.reason}); running worker UNCAPPED (set KOVO_WORKER_MEM_CAP=0 to silence)`)
      }
    } else if (probe.sliceWarning) {
      const at = config.sliceMax ?? 'its proportional size'
      warn(`[dispatch-worker] warning: could not cap ${config.slice} at ${at} (${probe.sliceWarning}); per-worker cap still applies`)
    }
  }
  let cpuUsec = null
  const unitFor = (role) => buildUnitName({ branch, worktree, now, pid, role })
  return {
    config,
    enabled,
    reason,
    probe,
    unitFor,
    wrap(inv, role) {
      if (!enabled) return { inv, scope: null }
      const unit = unitFor(role)
      const tracker = createPeakTracker({ unit, run, ...(readFile ? { readFile } : {}), ...(cgroupRoot ? { cgroupRoot } : {}), ...(intervalMs ? { intervalMs } : {}) })
      return { inv: wrapInvocation(inv, { unit, config }), scope: { unit, tracker } }
    },
    finish(scope, { exitCode = null, signal = null } = {}) {
      if (!scope) return { oom: false, evidence: null, memPeak: null, unit: null }
      const polledPeak = scope.tracker.stop()
      if (scope.tracker.cpuUsec !== null) cpuUsec = (cpuUsec ?? 0) + scope.tracker.cpuUsec
      const show = inspectScope({ unit: scope.unit, run })
      return { ...classifyScopeExit({ show, exitCode, signal, polledPeak, config }), unit: scope.unit }
    },
    cpuSec: () => (cpuUsec === null ? null : cpuUsec / 1e6),
  }
}

/** `mem_cap=` token for the DONE line. */
export function memCapToken(cap) {
  return cap?.enabled ? cap.config.memMax : 'off'
}

/**
 * CLI: `gate-slice-argv` -> slice argv lines (exit 0) or the unavailability reason (exit 3) + the stderr
 * `GATE_CPU_PIN=` marker; `hand-scope-argv` / `hand-scope-exit <unit> <exit code>` -> the scope of a command started by
 * hand (same exit codes); `--cpu-pin on|off [--node <name>]...` -> writes `<state>/gate-cpu-pin.json`.
 */
async function main(argv = process.argv.slice(2)) {
  if (argv[0] === '--cpu-pin') return writeGateCpuPinCli(argv.slice(1))
  if (argv[0] === 'hand-scope-argv') {
    const scope = await handScopeArgv()
    process.stdout.write(`${scope.ok ? scope.argv.join('\n') : scope.reason}\n`)
    process.exitCode = scope.ok ? 0 : 3
    return
  }
  if (argv[0] === 'hand-scope-exit' && argv.length === 3) return reportHandScopeExit(argv[1], Number(argv[2]))
  if (argv[0] !== 'gate-slice-argv') return usage()
  const r = resolveGateSlice({})
  process.stderr.write(`worker-memcap: GATE_CPU_PIN=${r.cpuPin}\n`)
  process.stdout.write(`${r.ok ? r.argv.join('\n') : r.reason}\n`)
  process.exitCode = r.ok ? 0 : 3
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stdout.write(`cli-error:${String(err?.message ?? err).slice(0, 200)}\n`)
    process.exitCode = 3
  })
}
