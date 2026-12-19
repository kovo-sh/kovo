#!/usr/bin/env node
/**
 * sync-host-control-plane (Coordinator Autopilot V2-B): reconciles the repo-tracked host control plane
 * `scripts/host-control-plane.json` (schema `kovo.host-control-plane/v1`) onto this host, fail-closed:
 *
 *   - `landingSubscribers` -> `<state>/main-landing-hooks.json` (scripts/lib/main-landing-bus.mts). A managed
 *     subscriber is enabled only while its target script exists in `--repo-dir` (a rollout never writes a broken
 *     hook); a missing one is written `enabled: false`. Operator-added subscribers (ids the manifest does not manage)
 *     are preserved verbatim. An unreadable hooks file is never clobbered: the run refuses. Atomic tmp + rename, 0600.
 *   - `guardianUnits` -> `<systemd-dir>/<name>.{service,timer}`. The manifest's unit list IS the Guardian allowlist:
 *     only those exact file names are ever read, written or passed to `systemctl --user` (never a list / glob / any
 *     other unit, e.g. kovo-cloud). A unit whose script is missing is skipped. Only units whose rendered content
 *     changed (or whose activation is still pending from a failed run) get `daemon-reload` + `enable --now <name>.timer`.
 *   - Stale ExecStart overrides: a `<systemd-dir>/<name>.service.d/*.conf` drop-in of a managed unit that sets
 *     `ExecStart=` silently replaces the manifest's command line (e.g. a legacy `cap.conf` pinning the drainer to
 *     `--max-wip 2` after C89 removed the code cap). The manifest owns ExecStart, so such a drop-in is drift: it is
 *     removed, and the unit gets `daemon-reload` + `enable --now <name>.timer` + `try-restart <name>.service` (the
 *     running daemon drops the stale command line). Other drop-ins (Environment=, limits, ...) are kept verbatim.
 *
 *   - cgroup firewall: `opsSlice` -> `<systemd-dir>/<name>.slice`, the one CPU / memory / zero-swap ceiling every
 *     guardian service joins (the decoder refuses a guardian service without `Slice=<opsSlice>`, a positive `Nice=`
 *     and `OOMPolicy=kill`). `protectedUnits` -> `<systemd-dir>/<unit>.d/<dropIn>` resource-protection drop-ins
 *     for units outside the slice (Pino's `kovo-priorities.service`): never `Slice=`, never a negative `Nice=` (the
 *     user manager lacks CAP_SYS_NICE, so the unit would fail 201/NICE). A changed slice / drop-in gets
 *     `daemon-reload` only (cgroup attributes re-apply on reload); a protected unit is never restarted.
 *
 * Templates use `@REPO_DIR@` (rendered as `%h/<path>` under the home dir in units, absolute in hooks) and systemd's
 * `%h`; the manifest never holds a host home path. A failed activation is kept in
 * `<state>/host-control-plane-pending.json` and retried on the next run, so a content-unchanged rerun cannot skip it.
 *
 *   node scripts/sync-host-control-plane.mts [--dry-run] [--check] [--json] [--repo-dir <path>]
 *                                            [--state-dir <path>] [--systemd-dir <path>]
 *
 * `--repo-dir` defaults to the primary checkout of this script's tree (never an ephemeral worktree). `--check` plans
 * only and exits 1 on drift. Exit: 0 in sync / applied, 1 drift (--check) / refused / apply failure, 2 usage / manifest.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { isDeepStrictEqual, parseArgs } from 'node:util'
import { writeFileAtomic } from '../src/server/core/scratch/shared-plane-files.ts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { parseMainLandingSubscriber, type MainLandingMatch } from './lib/main-landing-bus.mts'
import { childVerdict, closeExit, foldInfraVerdict } from './lib/merge-infra-verdict.mts'
import type { ChildExit, InfraVerdict } from './lib/merge-infra-verdict.mts'

const HOST_CONTROL_PLANE_SCHEMA = 'kovo.host-control-plane/v1'
const MANIFEST_REL = 'scripts/host-control-plane.json'
const HOOKS_FILE = 'main-landing-hooks.json'
const PENDING_FILE = 'host-control-plane-pending.json'
const REPO_DIR_TOKEN = '@REPO_DIR@'
/** Physical wall-clock ceiling for one `systemctl --user` call (a hung user bus reads as a timeout fault). */
const SYSTEMCTL_TIMEOUT_MS = 30_000
const UNIT_NAME_RE = /^kovo-[a-z0-9]+(?:-[a-z0-9]+)*$/
const SLICE_NAME_RE = /^kovo-[a-z0-9]+(?:-[a-z0-9]+)*\.slice$/
const PROTECTED_UNIT_RE = /^kovo-[a-z0-9]+(?:-[a-z0-9]+)*\.service$/
const DROP_IN_RE = /^[0-9]{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.conf$/
const SCRIPT_RE = /^scripts\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\.(?:mts|mjs|ts)$/
const USAGE =
  'usage: node scripts/sync-host-control-plane.mts [--dry-run] [--check] [--json] [--repo-dir <path>]\n' +
  '                                                [--state-dir <path>] [--systemd-dir <path>]\n'

export interface ManagedSubscriber {
  readonly id: string
  readonly script: string
  readonly args: readonly string[]
  readonly match: MainLandingMatch
  readonly cooldownSec: number
}

export interface GuardianUnit {
  readonly name: string
  readonly script: string
  readonly service: readonly string[]
  readonly timer: readonly string[]
}

/** The cgroup slice every guardian service runs in: one combined CPU / memory / zero-swap ceiling. */
export interface OpsSlice {
  readonly name: string
  readonly slice: readonly string[]
}

/** A resource-protection drop-in for a unit that must stay OUTSIDE the ops slice (e.g. Pino). */
export interface ProtectedUnit {
  readonly unit: string
  readonly dropIn: string
  readonly lines: readonly string[]
}

export interface HostControlPlaneManifest {
  readonly schema: typeof HOST_CONTROL_PLANE_SCHEMA
  readonly landingSubscribers: readonly ManagedSubscriber[]
  readonly opsSlice: OpsSlice
  readonly protectedUnits: readonly ProtectedUnit[]
  /** The explicit Guardian allowlist: no other unit name is ever read, written or handed to systemctl. */
  readonly guardianUnits: readonly GuardianUnit[]
}

type Decoded<T> =
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'invalid'; readonly detail: string }

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isStringList = (v: unknown): v is readonly string[] =>
  Array.isArray(v) && v.every(s => typeof s === 'string')

function closedKeys(o: Readonly<Record<string, unknown>>, keys: readonly string[], at: string) {
  const extra = Object.keys(o).filter(k => !keys.includes(k))
  if (extra.length > 0) throw new TypeError(`${at}: unknown key(s) ${extra.join(', ')}`)
  for (const k of keys) if (!(k in o)) throw new TypeError(`${at}: missing key ${k}`)
}

function decodeScript(v: unknown, at: string): string {
  if (typeof v !== 'string' || !SCRIPT_RE.test(v))
    throw new TypeError(`${at}: script must be a repo-relative scripts/**.{mts,mjs,ts} path`)
  return v
}

function decodeSubscriber(v: unknown, i: number): ManagedSubscriber {
  const at = `landingSubscribers[${i}]`
  if (!isRecord(v)) throw new TypeError(`${at}: not an object`)
  closedKeys(v, ['id', 'script', 'args', 'match', 'cooldownSec'], at)
  const script = decodeScript(v.script, at)
  if (!isStringList(v.args)) throw new TypeError(`${at}: args must be an array of strings`)
  // The bus's own closed-schema decoder is the single subscriber schema.
  const bus = parseMainLandingSubscriber({
    id: v.id,
    enabled: true,
    match: v.match,
    command: ['node', script, ...v.args],
    cooldownSec: v.cooldownSec,
  })
  if (bus.kind === 'invalid') throw new TypeError(`${at}: ${bus.detail}`)
  return {
    id: bus.value.id,
    script,
    args: v.args,
    match: bus.value.match,
    cooldownSec: bus.value.cooldownSec ?? 0,
  }
}

/** Values of every `Key=value` assignment of `key` (systemd syntax: whitespace around the key is ignored). */
const directive = (lines: readonly string[], key: string): readonly string[] =>
  lines.flatMap(l => {
    const eq = l.indexOf('=')
    return eq > 0 && l.slice(0, eq).trim() === key ? [l.slice(eq + 1).trim()] : []
  })

const isInteger = (v: string): boolean => /^[+-]?[0-9]+$/.test(v)

function decodeOpsSlice(v: unknown): OpsSlice {
  if (!isRecord(v)) throw new TypeError('opsSlice: not an object')
  closedKeys(v, ['name', 'slice'], 'opsSlice')
  if (typeof v.name !== 'string' || !SLICE_NAME_RE.test(v.name))
    throw new TypeError(`opsSlice: name must match ${SLICE_NAME_RE.source}`)
  if (!isStringList(v.slice)) throw new TypeError('opsSlice: slice must be an array of lines')
  for (const key of ['CPUQuota', 'MemoryHigh', 'MemoryMax'])
    if (directive(v.slice, key).length !== 1)
      throw new TypeError(`opsSlice: must set ${key}= exactly once`)
  if (directive(v.slice, 'MemorySwapMax').join() !== '0')
    throw new TypeError('opsSlice: must set MemorySwapMax=0 exactly once')
  return { name: v.name, slice: v.slice }
}

function decodeProtectedUnit(v: unknown, i: number, opsSlice: string): ProtectedUnit {
  const at = `protectedUnits[${i}]`
  if (!isRecord(v)) throw new TypeError(`${at}: not an object`)
  closedKeys(v, ['unit', 'dropIn', 'lines'], at)
  if (typeof v.unit !== 'string' || !PROTECTED_UNIT_RE.test(v.unit))
    throw new TypeError(`${at}: unit must match ${PROTECTED_UNIT_RE.source}`)
  if (typeof v.dropIn !== 'string' || !DROP_IN_RE.test(v.dropIn))
    throw new TypeError(`${at}: dropIn must match ${DROP_IN_RE.source}`)
  if (!isStringList(v.lines)) throw new TypeError(`${at}: lines must be an array of lines`)
  if (directive(v.lines, 'Slice').length > 0)
    throw new TypeError(
      `${v.unit}: a protected unit never sets Slice= (it stays outside ${opsSlice})`,
    )
  if (directive(v.lines, 'Nice').some(n => !isInteger(n) || Number(n) < 0))
    throw new TypeError(
      `${v.unit}: Nice= must be a non-negative integer (user manager lacks CAP_SYS_NICE)`,
    )
  return { unit: v.unit, dropIn: v.dropIn, lines: v.lines }
}

function decodeUnit(v: unknown, i: number, opsSlice: string): GuardianUnit {
  const at = `guardianUnits[${i}]`
  if (!isRecord(v)) throw new TypeError(`${at}: not an object`)
  closedKeys(v, ['name', 'script', 'service', 'timer'], at)
  if (typeof v.name !== 'string' || !UNIT_NAME_RE.test(v.name))
    throw new TypeError(`${at}: name must match ${UNIT_NAME_RE.source}`)
  const script = decodeScript(v.script, at)
  if (!isStringList(v.service) || !isStringList(v.timer))
    throw new TypeError(`${v.name}: service and timer must be arrays of lines`)
  const entry = `${REPO_DIR_TOKEN}/${script}`
  if (!v.service.some(l => l.startsWith('ExecStart=') && l.split(' ').includes(entry)))
    throw new TypeError(`${v.name}: service ExecStart must run ${entry}`)
  // cgroup firewall: every guardian service runs niced inside the ops slice and dies alone on OOM.
  if (directive(v.service, 'Slice').join('\n') !== opsSlice)
    throw new TypeError(`${v.name}: service must set Slice=${opsSlice} exactly once`)
  const nice = directive(v.service, 'Nice')
  if (nice.length !== 1 || !isInteger(nice[0] ?? '') || Number(nice[0]) <= 0)
    throw new TypeError(`${v.name}: service must set one positive Nice=`)
  if (directive(v.service, 'OOMPolicy').join('\n') !== 'kill')
    throw new TypeError(`${v.name}: service must set OOMPolicy=kill exactly once`)
  // A timer may only ever start its own service: `Unit=` pointing anywhere else would activate a foreign unit.
  for (const line of v.timer) {
    if (line.startsWith('Unit=') && line !== `Unit=${v.name}.service`)
      throw new TypeError(`${v.name}: timer ${line} names a unit outside the allowlist`)
  }
  return { name: v.name, script, service: v.service, timer: v.timer }
}

/** Closed-schema decode of the manifest; duplicate ids / unit names are refused. */
export function decodeHostControlPlaneManifest(raw: unknown): Decoded<HostControlPlaneManifest> {
  try {
    if (!isRecord(raw)) throw new TypeError('manifest is not an object')
    closedKeys(
      raw,
      ['schema', 'landingSubscribers', 'opsSlice', 'protectedUnits', 'guardianUnits'],
      'manifest',
    )
    if (raw.schema !== HOST_CONTROL_PLANE_SCHEMA)
      throw new TypeError(`schema must be ${HOST_CONTROL_PLANE_SCHEMA}`)
    const { landingSubscribers: subs, protectedUnits: prot, guardianUnits: units } = raw
    if (!Array.isArray(subs) || !Array.isArray(prot) || !Array.isArray(units))
      throw new TypeError('landingSubscribers, protectedUnits and guardianUnits must be arrays')
    const landingSubscribers = subs.map(decodeSubscriber)
    const opsSlice = decodeOpsSlice(raw.opsSlice)
    const protectedUnits = prot.map((v: unknown, i) => decodeProtectedUnit(v, i, opsSlice.name))
    const guardianUnits = units.map((v: unknown, i) => decodeUnit(v, i, opsSlice.name))
    for (const p of protectedUnits)
      if (guardianUnits.some(u => `${u.name}.service` === p.unit))
        throw new TypeError(
          `${p.unit}: a protected unit cannot also be a guardian (ops slice) unit`,
        )
    for (const [what, names] of [
      ['subscriber id', landingSubscribers.map(s => s.id)],
      ['unit name', guardianUnits.map(u => u.name)],
      ['protected unit', protectedUnits.map(p => p.unit)],
    ] as const) {
      const dup = names.find((n, i) => names.indexOf(n) !== i)
      if (dup !== undefined) throw new TypeError(`duplicate ${what} ${dup}`)
    }
    return {
      kind: 'ok',
      value: {
        schema: HOST_CONTROL_PLANE_SCHEMA,
        landingSubscribers,
        opsSlice,
        protectedUnits,
        guardianUnits,
      },
    }
  } catch (err) {
    return { kind: 'invalid', detail: (err as Error).message }
  }
}

export type HooksFileState =
  | { readonly kind: 'missing' }
  | { readonly kind: 'present'; readonly subscribers: readonly unknown[] }
  | { readonly kind: 'unreadable'; readonly detail: string }

interface ActivationIntent {
  readonly units: readonly string[]
  readonly restart: readonly string[]
}

export type PendingActivation =
  | { readonly kind: 'none' }
  | ({ readonly kind: 'pending' } & ActivationIntent)
  | { readonly kind: 'unreadable'; readonly detail: string }

export interface UnitFiles {
  readonly service: string | null
  readonly timer: string | null
}

/** One `<name>.service.d/<fileName>` drop-in of a managed unit. */
export interface UnitDropIn {
  readonly fileName: string
  readonly content: string
}

export interface HostControlPlaneState {
  readonly repoDir: string
  readonly homeDir: string
  readonly hooks: HooksFileState
  /** Repo-relative scripts that exist as files under repoDir. */
  readonly scriptsPresent: ReadonlySet<string>
  /** Observed unit files, keyed by unit name; every key must be on the allowlist. */
  readonly units: ReadonlyMap<string, UnitFiles>
  /** Observed `<name>.service.d/*.conf` drop-ins, keyed by allowlisted unit name. */
  readonly dropIns: ReadonlyMap<string, readonly UnitDropIn[]>
  /** Observed cgroup files (ops slice + protected drop-ins), keyed by systemd-dir-relative path; absent = missing. */
  readonly cgroupFiles: ReadonlyMap<string, string | null>
  readonly pending: PendingActivation
}

export type SubscriberDecision = {
  readonly id: string
  readonly kind: 'enabled' | 'disabled_script_missing'
}
export type UnitDecision = {
  readonly name: string
  readonly kind: 'unchanged' | 'changed' | 'stale_exec_override' | 'skipped_script_missing'
}
export interface UnitFileWrite {
  readonly fileName: string
  readonly content: string
}

export type HostControlPlanePlan =
  | { readonly kind: 'refused'; readonly reasons: readonly string[] }
  | {
      readonly kind: 'planned'
      /** Full new hooks file text, or null when the managed + preserved set already matches. */
      readonly hooksWrite: string | null
      readonly subscribers: readonly SubscriberDecision[]
      /** Ids (or `#<index>` for id-less rules) of operator subscribers kept verbatim. */
      readonly preserved: readonly string[]
      readonly units: readonly UnitDecision[]
      readonly unitWrites: readonly UnitFileWrite[]
      /** Units that get `daemon-reload` + `enable --now <name>.timer` (changed, or pending from a failed run). */
      readonly activate: readonly string[]
      /** cgroup files (slice / protected drop-in) that changed or are pending: `daemon-reload` only, no restart. */
      readonly reloadOnly: readonly string[]
      /** `<name>.service.d/<file>` drop-ins overriding the manifest's ExecStart: removed before activation. */
      readonly dropInRemovals: readonly string[]
      /** Units whose running service gets `try-restart` (stale ExecStart override removed, or service file changed). */
      readonly restart: readonly string[]
      /** A pending file names only units that no longer activate: remove it. */
      readonly clearPending: boolean
    }

/** `@REPO_DIR@` -> `%h/<rel>` for systemd when repoDir is under the home dir (no host home path on disk), else absolute. */
function unitRepoDir(repoDir: string, homeDir: string): string {
  if (repoDir === homeDir) return '%h'
  return repoDir.startsWith(`${homeDir}/`) ? `%h/${repoDir.slice(homeDir.length + 1)}` : repoDir
}

const renderLines = (lines: readonly string[], repo: string): string =>
  `${lines.map(l => l.replaceAll(REPO_DIR_TOKEN, repo)).join('\n')}\n`

/** A drop-in line assigning `ExecStart` (systemd unit syntax: `Key=`, optional whitespace around the key). */
const overridesExecStart = (content: string): boolean =>
  content.split('\n').some(line => line.includes('=') && line.split('=')[0]?.trim() === 'ExecStart')

/** systemd-dir-relative path -> template lines of every managed cgroup file (ops slice + protected drop-ins). */
function cgroupFileTemplates(
  manifest: HostControlPlaneManifest,
): ReadonlyMap<string, readonly string[]> {
  return new Map([
    [manifest.opsSlice.name, manifest.opsSlice.slice],
    ...manifest.protectedUnits.map(p => [`${p.unit}.d/${p.dropIn}`, p.lines] as const),
  ])
}

/** Pure plan: no I/O. Refuses (never guesses) on a non-allowlisted unit, an unreadable hooks or pending file. */
export function planHostControlPlaneSync(
  manifest: HostControlPlaneManifest,
  state: HostControlPlaneState,
): HostControlPlanePlan {
  const allow = new Map(manifest.guardianUnits.map(u => [u.name, u.script]))
  const cgroup = cgroupFileTemplates(manifest)
  const reasons: string[] = []
  for (const name of state.units.keys())
    if (!allow.has(name)) reasons.push(`unit ${name} is not in the Guardian allowlist`)
  if (state.pending.kind === 'unreadable')
    reasons.push(`pending activation file unreadable: ${state.pending.detail}`)
  const pending = state.pending.kind === 'pending' ? state.pending.units : []
  const pendingRestarts = state.pending.kind === 'pending' ? state.pending.restart : []
  for (const name of pending)
    if (!allow.has(name) && !cgroup.has(name))
      reasons.push(`pending unit ${name} is not in the Guardian allowlist`)
  for (const name of pendingRestarts) {
    const script = allow.get(name)
    if (script === undefined)
      reasons.push(`pending restart ${name} is not in the Guardian allowlist`)
    else if (!state.scriptsPresent.has(script))
      reasons.push(`pending restart ${name}: missing ${script}`)
  }
  if (state.hooks.kind === 'unreadable')
    reasons.push(`hooks file unreadable (never clobbered): ${state.hooks.detail}`)
  if (reasons.length > 0) return { kind: 'refused', reasons }

  const subscribers: SubscriberDecision[] = []
  const desired = new Map<string, unknown>()
  for (const s of manifest.landingSubscribers) {
    const enabled = state.scriptsPresent.has(s.script)
    subscribers.push({ id: s.id, kind: enabled ? 'enabled' : 'disabled_script_missing' })
    desired.set(s.id, {
      id: s.id,
      enabled,
      match: s.match,
      command: ['node', join(state.repoDir, s.script), ...s.args].map(a =>
        a.replaceAll(REPO_DIR_TOKEN, state.repoDir),
      ),
      cwd: state.repoDir,
      cooldownSec: s.cooldownSec,
    })
  }
  const current = state.hooks.kind === 'present' ? state.hooks.subscribers : []
  const next: unknown[] = []
  const placed = new Set<string>()
  const preserved: string[] = []
  current.forEach((raw, i) => {
    const id = isRecord(raw) && typeof raw.id === 'string' ? raw.id : null
    const want = id === null ? undefined : desired.get(id)
    if (id === null || want === undefined) {
      next.push(raw)
      preserved.push(id ?? `#${i}`)
    } else if (!placed.has(id)) {
      placed.add(id) // a duplicate managed rule is dropped (the bus already ignores all but the first)
      next.push(want)
    }
  })
  for (const [id, want] of desired) if (!placed.has(id)) next.push(want)
  const hooksWrite =
    state.hooks.kind === 'present' && isDeepStrictEqual(next, state.hooks.subscribers)
      ? null
      : `${JSON.stringify({ subscribers: next }, null, 2)}\n`

  const repo = unitRepoDir(state.repoDir, state.homeDir)
  const units: UnitDecision[] = []
  const unitWrites: UnitFileWrite[] = []
  const activate: string[] = []
  const dropInRemovals: string[] = []
  const restart: string[] = []
  for (const unit of manifest.guardianUnits) {
    if (!state.scriptsPresent.has(unit.script)) {
      units.push({ name: unit.name, kind: 'skipped_script_missing' })
      continue
    }
    const have = state.units.get(unit.name) ?? { service: null, timer: null }
    const want = { service: renderLines(unit.service, repo), timer: renderLines(unit.timer, repo) }
    let changed = false
    for (const file of ['service', 'timer'] as const) {
      if (have[file] === want[file]) continue
      unitWrites.push({ fileName: `${unit.name}.${file}`, content: want[file] })
      changed = true
    }
    const stale = (state.dropIns.get(unit.name) ?? []).filter(d => overridesExecStart(d.content))
    dropInRemovals.push(...stale.map(d => `${unit.name}.service.d/${d.fileName}`))
    // A rewritten service (e.g. newly sliced) only takes effect in a running daemon after a restart.
    const serviceChanged = have.service !== null && have.service !== want.service
    if (stale.length > 0 || serviceChanged || pendingRestarts.includes(unit.name))
      restart.push(unit.name)
    if (changed || stale.length > 0 || pending.includes(unit.name)) activate.push(unit.name)
    const kind = stale.length > 0 ? 'stale_exec_override' : changed ? 'changed' : 'unchanged'
    units.push({ name: unit.name, kind })
  }
  const reloadOnly: string[] = []
  for (const [fileName, lines] of cgroup) {
    const content = renderLines(lines, repo)
    const drifted = (state.cgroupFiles.get(fileName) ?? null) !== content
    if (drifted) unitWrites.push({ fileName, content })
    if (drifted || pending.includes(fileName)) reloadOnly.push(fileName)
  }
  const clearPending = pending.length > 0 && activate.length === 0 && reloadOnly.length === 0
  return {
    kind: 'planned',
    hooksWrite,
    subscribers,
    preserved,
    units,
    unitWrites,
    activate,
    reloadOnly,
    dropInRemovals,
    restart,
    clearPending,
  }
}

interface HostPaths {
  readonly repoDir: string
  readonly stateDir: string
  readonly systemdDir: string
}

function readText(path: string): string | null {
  return existsSync(path) ? readFileSync(path, 'utf8') : null
}

function readHooks(path: string): HooksFileState {
  const text = readText(path)
  if (text === null) return { kind: 'missing' }
  try {
    const raw: unknown = JSON.parse(text)
    if (!isRecord(raw) || !Array.isArray(raw.subscribers) || Object.keys(raw).length !== 1)
      return { kind: 'unreadable', detail: 'hooks file must be exactly { "subscribers": [...] }' }
    return { kind: 'present', subscribers: raw.subscribers }
  } catch (err) {
    return { kind: 'unreadable', detail: (err as Error).message }
  }
}

function readPending(path: string): PendingActivation {
  const text = readText(path)
  if (text === null) return { kind: 'none' }
  try {
    const raw: unknown = JSON.parse(text)
    if (!isRecord(raw) || !isStringList(raw.units))
      return { kind: 'unreadable', detail: 'pending file must have a string array "units"' }
    // Legacy records lost the restart bit. Retry their Guardian services with try-restart, which leaves inactive units idle.
    const restart =
      raw.restart === undefined ? raw.units.filter(name => UNIT_NAME_RE.test(name)) : raw.restart
    if (!isStringList(restart))
      return { kind: 'unreadable', detail: 'pending file "restart" must be a string array' }
    return { kind: 'pending', units: raw.units, restart }
  } catch (err) {
    return { kind: 'unreadable', detail: (err as Error).message }
  }
}

/** `<systemd-dir>/<name>.service.d/*.conf` of one allowlisted unit (the only directory ever listed). */
function readDropIns(systemdDir: string, name: string): readonly UnitDropIn[] {
  const dir = join(systemdDir, `${name}.service.d`)
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter(f => f.endsWith('.conf') && statSync(join(dir, f)).isFile())
    .sort()
    .map(fileName => ({ fileName, content: readFileSync(join(dir, fileName), 'utf8') }))
}

/** Reads only the manifest's own paths: allowlisted unit files by exact name + their own drop-in dirs. */
function readHostControlPlaneState(
  manifest: HostControlPlaneManifest,
  paths: HostPaths,
): HostControlPlaneState {
  const scripts = [...manifest.landingSubscribers, ...manifest.guardianUnits].map(e => e.script)
  const scriptsPresent = new Set(
    scripts.filter(s => {
      const abs = join(paths.repoDir, s)
      return existsSync(abs) && statSync(abs).isFile()
    }),
  )
  const units = new Map<string, UnitFiles>(
    manifest.guardianUnits.map(u => [
      u.name,
      {
        service: readText(join(paths.systemdDir, `${u.name}.service`)),
        timer: readText(join(paths.systemdDir, `${u.name}.timer`)),
      },
    ]),
  )
  const dropIns = new Map(
    manifest.guardianUnits.map(u => [u.name, readDropIns(paths.systemdDir, u.name)] as const),
  )
  const cgroupFiles = new Map(
    [...cgroupFileTemplates(manifest).keys()].map(
      rel => [rel, readText(join(paths.systemdDir, rel))] as const,
    ),
  )
  return {
    repoDir: paths.repoDir,
    homeDir: homedir(),
    cgroupFiles,
    hooks: readHooks(join(paths.stateDir, HOOKS_FILE)),
    scriptsPresent,
    units,
    dropIns,
    pending: readPending(join(paths.stateDir, PENDING_FILE)),
  }
}

/** One `systemctl --user` call; every exit goes through the merge-infra verdict primitive. */
function runSystemctl(args: readonly string[]): {
  readonly verdict: InfraVerdict<number>
  readonly stderr: string
} {
  const r = spawnSync('systemctl', ['--user', ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: SYSTEMCTL_TIMEOUT_MS,
  })
  const exit: ChildExit =
    r.error === undefined
      ? closeExit(r.status, r.signal, '')
      : (r.error as NodeJS.ErrnoException).code === 'ETIMEDOUT'
        ? { kind: 'timed_out', detail: `${SYSTEMCTL_TIMEOUT_MS}ms` }
        : { kind: 'spawn_error', message: r.error.message }
  const label = `systemctl --user ${args.join(' ')}`
  return { verdict: childVerdict(exit, label, code => code), stderr: r.stderr ?? '' }
}

interface ApplyReport {
  readonly hooksWritten: boolean
  readonly unitFilesWritten: readonly string[]
  readonly dropInsRemoved: readonly string[]
  readonly systemctl: readonly {
    readonly args: readonly string[]
    readonly problem: string | null
  }[]
  readonly stillPending: readonly string[]
}

function systemctlStep(args: readonly string[]): string | null {
  const { verdict, stderr } = runSystemctl(args)
  return foldInfraVerdict(verdict, {
    conclusive: code => (code === 0 ? null : `exited ${code}: ${stderr.trim()}`),
    inconclusive: (fault, detail) => `${fault}: ${detail}`,
  })
}

function applyPlan(
  plan: Extract<HostControlPlanePlan, { kind: 'planned' }>,
  paths: HostPaths,
): ApplyReport {
  const pendingPath = join(paths.stateDir, PENDING_FILE)
  // Persist both operations before file changes can hide drift from a retry.
  let pending: ActivationIntent = {
    units: [...plan.activate, ...plan.reloadOnly],
    restart: plan.restart,
  }
  const hasIntent = pending.units.length > 0 || pending.restart.length > 0
  if (hasIntent) {
    mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 })
    writeFileAtomic(pendingPath, `${JSON.stringify(pending)}\n`, 0o600)
  } else if (plan.clearPending) rmSync(pendingPath, { force: true })
  if (plan.hooksWrite !== null) {
    mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 })
    writeFileAtomic(join(paths.stateDir, HOOKS_FILE), plan.hooksWrite, 0o600)
  }
  for (const w of plan.unitWrites) {
    const target = join(paths.systemdDir, w.fileName)
    mkdirSync(dirname(target), { recursive: true, mode: 0o700 })
    writeFileAtomic(target, w.content, 0o644)
  }
  for (const rel of plan.dropInRemovals) rmSync(join(paths.systemdDir, rel), { force: true })
  const calls: ApplyReport['systemctl'][number][] = []
  const stepSucceeded = (args: readonly string[]): boolean => {
    const problem = systemctlStep(args)
    calls.push({ args, problem })
    return problem === null
  }
  if (hasIntent && stepSucceeded(['daemon-reload'])) {
    pending = {
      units: plan.activate.filter(name => !stepSucceeded(['enable', '--now', `${name}.timer`])),
      restart: plan.restart.filter(name => !stepSucceeded(['try-restart', `${name}.service`])),
    }
    if (pending.units.length === 0 && pending.restart.length === 0)
      rmSync(pendingPath, { force: true })
    else writeFileAtomic(pendingPath, `${JSON.stringify(pending)}\n`, 0o600)
  }
  return {
    hooksWritten: plan.hooksWrite !== null,
    unitFilesWritten: plan.unitWrites.map(w => w.fileName),
    dropInsRemoved: plan.dropInRemovals,
    systemctl: calls,
    stillPending: [...new Set([...pending.units, ...pending.restart])],
  }
}

/** The primary checkout owning this tree (`<primary>/.git/worktrees/<name>` gitdir), else the tree itself. */
function primaryCheckout(tree: string): string {
  const dotGit = join(tree, '.git')
  if (!existsSync(dotGit) || statSync(dotGit).isDirectory()) return tree
  const line = readFileSync(dotGit, 'utf8')
    .split('\n')
    .find(l => l.startsWith('gitdir:'))
  if (line === undefined) return tree
  const gitdir = resolve(tree, line.slice('gitdir:'.length).trim())
  const worktrees = dirname(gitdir)
  const common = dirname(worktrees)
  return basename(worktrees) === 'worktrees' && basename(common) === '.git' ? dirname(common) : tree
}

const drift = (p: Extract<HostControlPlanePlan, { kind: 'planned' }>): boolean =>
  p.hooksWrite !== null ||
  p.unitWrites.length > 0 ||
  p.activate.length > 0 ||
  p.restart.length > 0 ||
  p.reloadOnly.length > 0 ||
  p.dropInRemovals.length > 0 ||
  p.clearPending

function summary(p: Extract<HostControlPlanePlan, { kind: 'planned' }>) {
  return {
    hooks: p.hooksWrite === null ? 'unchanged' : 'write',
    subscribers: p.subscribers,
    preserved: p.preserved,
    units: p.units,
    unitWrites: p.unitWrites.map(w => w.fileName),
    activate: p.activate,
    reloadOnly: p.reloadOnly,
    dropInRemovals: p.dropInRemovals,
    restart: p.restart,
    clearPending: p.clearPending,
  }
}

const parseCli = (argv: readonly string[]) =>
  parseArgs({
    args: [...argv],
    options: {
      'dry-run': { type: 'boolean', default: false },
      check: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      'repo-dir': { type: 'string' },
      'state-dir': { type: 'string' },
      'systemd-dir': { type: 'string' },
      help: { type: 'boolean', default: false },
    },
    strict: true,
    allowPositionals: false,
  }).values

function main(argv: readonly string[]): number {
  let values: ReturnType<typeof parseCli>
  try {
    values = parseCli(argv)
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n${USAGE}`)
    return 2
  }
  if (values.help) {
    process.stdout.write(USAGE)
    return 0
  }
  const configHome = process.env.XDG_CONFIG_HOME || join(homedir(), '.config')
  const paths: HostPaths = {
    repoDir: resolve(values['repo-dir'] ?? primaryCheckout(dirname(import.meta.dirname))),
    stateDir: resolve(values['state-dir'] ?? resolveKovoStateDir()),
    systemdDir: resolve(values['systemd-dir'] ?? join(configHome, 'systemd', 'user')),
  }
  const manifestPath = join(paths.repoDir, MANIFEST_REL)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(manifestPath, 'utf8'))
  } catch (err) {
    process.stderr.write(
      `sync-host-control-plane: cannot read ${manifestPath}: ${(err as Error).message}\n`,
    )
    return 2
  }
  const manifest = decodeHostControlPlaneManifest(raw)
  if (manifest.kind === 'invalid') {
    process.stderr.write(
      `sync-host-control-plane: invalid manifest ${manifestPath}: ${manifest.detail}\n`,
    )
    return 2
  }
  const plan = planHostControlPlaneSync(
    manifest.value,
    readHostControlPlaneState(manifest.value, paths),
  )
  const mode = values.check ? 'check' : values['dry-run'] ? 'dry-run' : 'apply'
  const emit = (report: Readonly<Record<string, unknown>>, text: string): void => {
    process.stdout.write(
      values.json ? `${JSON.stringify({ mode, paths, ...report }, null, 2)}\n` : text,
    )
  }
  if (plan.kind === 'refused') {
    emit({ status: 'refused', reasons: plan.reasons }, '')
    for (const r of plan.reasons) process.stderr.write(`sync-host-control-plane: REFUSED ${r}\n`)
    return 1
  }
  const planned = summary(plan)
  const lines = [
    `sync-host-control-plane: ${mode} hooks=${planned.hooks} unitWrites=${planned.unitWrites.length}` +
      ` activate=${planned.activate.join(',') || '-'} preserved=${planned.preserved.length}`,
    ...plan.subscribers
      .filter(s => s.kind !== 'enabled')
      .map(s => `  subscriber ${s.id}: ${s.kind}`),
    ...plan.units.filter(u => u.kind !== 'unchanged').map(u => `  unit ${u.name}: ${u.kind}`),
    ...plan.dropInRemovals.map(
      rel => `  drop-in ${rel}: remove (overrides the manifest ExecStart)`,
    ),
  ]
  if (mode !== 'apply') {
    const status = drift(plan) ? 'drift' : 'in_sync'
    emit({ status, plan: planned }, `${lines.join('\n')}\n  status=${status}\n`)
    return mode === 'check' && status === 'drift' ? 1 : 0
  }
  let applied: ApplyReport
  try {
    applied = applyPlan(plan, paths)
  } catch (err) {
    process.stderr.write(`sync-host-control-plane: apply failed: ${(err as Error).message}\n`)
    return 1
  }
  const problems = applied.systemctl.filter(c => c.problem !== null)
  for (const c of problems)
    process.stderr.write(`sync-host-control-plane: systemctl ${c.args.join(' ')}: ${c.problem}\n`)
  const status = problems.length > 0 ? 'activation_pending' : drift(plan) ? 'applied' : 'in_sync'
  emit({ status, plan: planned, applied }, `${lines.join('\n')}\n  status=${status}\n`)
  return problems.length > 0 ? 1 : 0
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
