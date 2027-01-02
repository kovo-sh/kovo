/**
 * Non-authz prove-host custody mints (`layer: verify`): planted out-of-root FS sentinels, attested sentinel
 * directory snapshots, CORS / redirect canary origins, archive-entry canaries, timing dose schedules and isolated-persona
 * password canaries, on a round-keyed ledger disposed at round close. `prove-host-mints.ts` is the facade and `kovo.mint` entry point.
 */
import { createHash, randomBytes, randomInt } from 'node:crypto'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { basename, isAbsolute, join, posix, relative, resolve, sep } from 'node:path'
import { ANONYMOUS_PERSONA } from '../../core/auth/unauthenticated-persona.ts'
import { err, isErr, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { assertNever } from '../../run-status.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostSecretMint } from '../../kernel/causal/effects/read-disclosure-effect.ts'
import { RUN_FS_BUDGETS } from '../../core/budgets/run-safety-budgets-run-fs.ts'
import { TYPED_STATE_DELTA_ENTROPY_BAR_BITS } from '../../run-safety-budgets.ts'
import { registerWatchedRunSecret } from '../../boundary/transport/canary-broker-egress-capture.ts'
import {
  snapshotFsSentinelTree,
  type FsSentinelTreeEntry,
} from '../../runtime/lab/fs-sentinel-snapshot.ts'
import { walkInRootlessUserns } from '../../runtime/lab/fs-sentinel-userns.ts'
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import {
  clonePlaneCapturesOf,
  evidenceFactLog,
  FS_SENTINEL_READ_ONLY,
  FS_SENTINEL_UNAVAILABLE,
} from './prove-host-ports.ts'
import { handshakeActorOf } from './prove-handshake-ledger.ts'
import type { HostPersonaSession } from './prove-host-persona-sessions.ts'
import {
  noDropDirMisuse,
  type NoSentinelDropDir,
  sentinelDropDirOf,
  trackPlantedSentinel,
  trackPrePlantedSentinel,
  writeSentinelTree,
} from './prove-fork-sentinel.ts'
import type { JarTakeoverOutcome } from './prove-auth-jar-takeover.ts'
import { activeDialOf, type HopDial } from './prove-fork-round-ledger.ts'
import { plansFork } from './prove-round-universe-machine.ts'
import { FS_SENTINEL_USAGE, fsSentinelPlantSiteOf } from './prove-fs-sentinel-site.ts'
import { MINT_HANDLE_FRAME_CHARS, MINT_HANDLE_MIN_HEX } from './prove-handle-subst.ts'
import { MINT_CONTRACT } from './prove-mint-contract.ts'
import { personaIdOf, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'

/**
 * A fresh opaque `__KOVO_MINT_<hex>__` handle for `plaintext`, byte-length-matched to it: the hex run fills the
 * plaintext's UTF-8 byte length (never fewer than `MINT_HANDLE_MIN_HEX` random hex chars), so substituting the handle
 * inside a binary body keeps every offset, length field and CRC valid. A plaintext shorter than the minimum handle
 * gets the minimum handle (a binary carrier then fails closed with `binary_substitution_length_mismatch`).
 */
export function mintHandle(plaintext: string): string {
  const hexChars = Math.max(
    MINT_HANDLE_MIN_HEX,
    Buffer.byteLength(plaintext, 'utf8') - MINT_HANDLE_FRAME_CHARS,
  )
  return `__KOVO_MINT_${randomBytes(Math.ceil(hexChars / 2))
    .toString('hex')
    .slice(0, hexChars)}__`
}

// kovo-cap: physical:FS_SENTINEL_BYTES — 256-bit read secret / write nonce (kernel `file_boundary` sentinel floor).
const FS_SENTINEL_BYTES = 32
// kovo-cap: physical:FS_SENTINEL_DISTINCT_HEX — the kernel's sentinel symbol-diversity floor; weaker draws re-mint.
const FS_SENTINEL_MIN_DISTINCT_HEX = 12

/**
 * One out-of-root FS sentinel: a secret file (`path`) and an empty write-drop directory (`dir`), both as the TARGET
 * resolves them (container paths on a `mounted_lab` mount); `hostDropDir` is where the host attests `dir`. A
 * `pre_planted_read_only` sentinel is a read-only lab's existing read file (no drop dir / nonce: read proofs only).
 */
export interface FsSentinelRecord {
  readonly access: 'planted' | 'pre_planted_read_only'
  /** Host-side file holding the secret (the host attests it is still present when a read proof misses it). */
  readonly hostSecretPath: string
  readonly secret: string
  readonly nonce: string
  readonly path: string
  readonly dir: string
  readonly hostDropDir: string
  /** The tree's entry in the lab's shared write dir, which a fork carries a mirror of; `null`: no lab mount. */
  readonly mountedName: string | null
  readonly webRoot: string
  readonly mintedSeq: number
  /**
   * Host wall-clock ms the tree existed by (a fresh plant: just after its write; a pre-planted file: its bind), on the
   * fact log's exchange clock: an `egress_exfil` `fs_sentinel_egress` control must follow it.
   */
  readonly plantedAtMs: number
  readonly snapshots: FsDropListing[]
}
/** One drop-dir entry: name, content SHA-256, its retained (bounded) bytes and the scan of its content for the nonce. */
export type FsDirEntry = FsSentinelTreeEntry
/** One attested drop-tree listing: host seq, the host ms instant the walk began, and its entries. */
export interface FsDropListing {
  readonly seq: number
  readonly atMs: number
  readonly entries: FsDirEntry[]
}
/** Why a sentinel's drop tree could not be listed (nothing was recorded). */
export type FsNotListed =
  /** The app left more in the drop dir than one listing may hold. */
  | { readonly kind: 'too_many_entries' }
  | { readonly kind: 'too_deep' }
  /** A read-only lab's pre-planted read sentinel has no drop dir. */
  | { readonly kind: 'read_only' }
  | NoSentinelDropDir

/** One `timingDose` mint: the dose-0 carrier handle and the host-chosen interleaved per-trial dose schedule. */
export interface TimingDoseMintRecord {
  readonly handle: string
  /** Kernel delay mechanism (a `timing_dose` catalog dialect mode); fixes the dose literal format. */
  readonly mechanism: string
  readonly schedule: readonly number[]
}
/** Round-scoped non-authz custody mints (`fsSentinel` / `fsSnapshot` / canary origins / `timingDose`). */
export interface NonAuthzMintLedger {
  readonly fsSentinels: FsSentinelRecord[]
  /** Why the host could not list the drop dir while it held a control: such a control shows nothing. */
  readonly unlistedControlHolds: FsNotListed[]
  readonly corsCanaryOrigins: string[]
  readonly redirectCanaries: string[]
  readonly timingDoses: TimingDoseMintRecord[]
  /** `archiveEntryCanary` mints: the hex value an uploader's archive entry name carries + the host seq it was minted at. */
  readonly archiveCanaries: { readonly value: string; readonly mintedSeq: number }[]
  /** Armed `passwordCanary` mints: the host draw and the persona whose password it is. */
  readonly passwordCanaries: PasswordCanaryMintRecord[]
  /** What the host made of each probe that set another persona's password, by probe exchange id (sent for once). */
  readonly jarTakeovers: Map<string, JarTakeoverOutcome>
}
/**
 * Whose account an armed `passwordCanary` is for: one this round signed up or in itself, or a configured persona's, whose
 * password only a disposable fork may change ({@link assertPasswordCanaryOnFork}).
 */
type PasswordCanaryTarget = 'own_sign_in' | 'fork_persona'

/** One armed `passwordCanary`: its `HostSecretMint` draw, the persona it binds, its host seq. */
export interface PasswordCanaryMintRecord {
  readonly mint: HostSecretMint
  readonly persona: string
  readonly target: PasswordCanaryTarget
  readonly mintedSeq: number
}
/** One WeakMap slot per round: the ledger plus the planted sentinel trees its round-close cleanup removes. */
const NONAUTHZ_SLOTS = new WeakMap<
  RoundState,
  { readonly ledger: NonAuthzMintLedger; readonly roots: string[] }
>()
const freshLedger = (): NonAuthzMintLedger => ({
  fsSentinels: [],
  unlistedControlHolds: [],
  corsCanaryOrigins: [],
  redirectCanaries: [],
  timingDoses: [],
  archiveCanaries: [],
  passwordCanaries: [],
  jarTakeovers: new Map(),
})
const EMPTY_LEDGER: NonAuthzMintLedger = Object.freeze(freshLedger())

/** The round's non-authz custody mints (empty when the round minted none). */
export const nonAuthzMintLedgerOf = (state: RoundState): NonAuthzMintLedger =>
  NONAUTHZ_SLOTS.get(state)?.ledger ?? EMPTY_LEDGER

/** The round's slot; the first mint registers ONE round-close cleanup removing every planted sentinel tree. */
function nonAuthzSlotOf(state: RoundState): { ledger: NonAuthzMintLedger; roots: string[] } {
  const held = NONAUTHZ_SLOTS.get(state)
  if (held) return held
  const slot = { ledger: freshLedger(), roots: [] as string[] }
  NONAUTHZ_SLOTS.set(state, slot)
  state.deferred.push(() => {
    NONAUTHZ_SLOTS.delete(state)
    for (const root of slot.roots.splice(0)) rmSync(root, { recursive: true, force: true })
  })
  return slot
}

function sentinelHex(): string {
  for (;;) {
    const v = randomBytes(FS_SENTINEL_BYTES).toString('hex')
    if (new Set(v).size >= FS_SENTINEL_MIN_DISTINCT_HEX) return v
  }
}

/** The round's per-mint 256-bit write nonce: SHA-256 over fresh entropy bound to the run + round session. */
function roundNonceHex(core: ProveHostCore, state: RoundState): string {
  for (;;) {
    const v = createHash('sha256')
      .update(randomBytes(FS_SENTINEL_BYTES))
      .update(`\0${core.runId}\0${state.session}\0${state.seq}`)
      .digest('hex')
    if (new Set(v).size >= FS_SENTINEL_MIN_DISTINCT_HEX) return v
  }
}

/**
 * Plant a fresh out-of-root sentinel tree under the port's plant site: `<root>/secret-<hex>` (0444) + `<root>/drop/`
 * (0777, the target's write drop). The read secret registers in the round's mint scrub (it never reaches the script).
 */
export function plantFsSentinel(
  core: ProveHostCore,
  state: RoundState,
  webRoot: unknown,
  mode: ProofScriptInput['mode'],
): FsSentinelRecord {
  if (typeof webRoot !== 'string' || !isAbsolute(webRoot)) {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("fsSentinel"): opts.webRoot must be the absolute served / upload root of the target',
      FS_SENTINEL_USAGE,
    )
  }
  const site = fsSentinelPlantSiteOf(core, mode)
  // The kernel rejects a sentinel inside the served root (`sentinel_inside_web_root`): refuse it before planting.
  const sentinelParent = site.kind === 'plant' ? site.targetParent : site.mount.readPath
  const servedRoot = resolve(webRoot)
  if (isPathWithin(sentinelParent, servedRoot)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("fsSentinel"): webRoot "${servedRoot}" contains the host sentinel directory ` +
        `"${sentinelParent}", so the sentinel would sit inside the served root and could never prove an out-of-root ` +
        'access; pass the narrowest directory the target actually serves / stores uploads in (never "/" or a temp ' +
        'ancestor)',
      FS_SENTINEL_USAGE,
      'sentinel_inside_web_root',
    )
  }
  if (site.kind === 'pre_planted_read_only')
    return readOnlyFsSentinel(core, state, site.mount, webRoot)
  const { ledger, roots } = nonAuthzSlotOf(state)
  const root = realpathSync(mkdtempSync(join(site.hostParent, 'kovo-fs-')))
  roots.push(root)
  const secret = sentinelHex()
  const secretName = `secret-${randomBytes(6).toString('hex')}`
  // Registered before a fork may refuse the tree: the mint is what re-runs the round on a fork that carries one.
  const handle = mintHandle(secret)
  state.mints.set(handle, { handle, kind: 'fsSentinel', plaintext: secret })
  watchRunSecret(core, state, { secretKind: 'fs_sentinel', value: secret })
  const mountedName = site.shared ? basename(root) : null
  const snapshots: FsDropListing[] = []
  // The target may run as its own uid (a lab container, a colocated service): every bit is pinned past the host umask.
  writeSentinelTree(root, secretName, secret)
  if (mountedName !== null) {
    const tree = { name: mountedName, secretName, secret, snapshots }
    trackPlantedSentinel(state.fork.sentinels, tree, core.onCounter)
    core.onCounter?.('coding_prove.fs_sentinel.mounted_lab_minted')
  }
  const targetRoot = mountedName === null ? root : posix.join(site.targetParent, mountedName)
  const rec: FsSentinelRecord = {
    ...{ access: 'planted', hostSecretPath: join(root, secretName), secret, webRoot },
    ...{ nonce: roundNonceHex(core, state), hostDropDir: join(root, 'drop') },
    ...{ path: posix.join(targetRoot, secretName), dir: posix.join(targetRoot, 'drop') },
    mountedName,
    mintedSeq: ++state.seq,
    plantedAtMs: Date.now(),
    snapshots,
  }
  ledger.fsSentinels.push(rec)
  return rec
}

/**
 * A host-held secret joins the run's watched Plane-1 secrets (callback echoes attest digests only) until round close,
 * and (DJBLH W0-C) the run's bound lab physical sensor journal, which stamps the secret's digest on every later sensor
 * observation carrying its exact bytes. Every VM clone the round dials has a journal of its own, which watches the secret
 * too: most are minted before the first hop checks the clone out. No lab sensors bound: only the callback watch.
 */
export function watchRunSecret(
  core: Pick<ProveHostCore, 'runId' | 'planeCaptures'>,
  state: Pick<RoundState, 'deferred' | 'fork'>,
  secret: Parameters<typeof registerWatchedRunSecret>[1],
): void {
  state.deferred.push(registerWatchedRunSecret(core.runId, secret))
  const run = core.planeCaptures
  if (run.kind !== 'bound') return
  run.port.sensors.watchSecret(secret.value)
  state.fork.onEachClone(cloneId => {
    const clone = clonePlaneCapturesOf(run, cloneId)
    if (clone.kind === 'bound') clone.port.sensors.watchSecret(secret.value)
  })
}

/** A read-only lab's pre-planted read sentinel (host secret `<hostDir>/read`); the secret joins the round's mint scrub. */
function readOnlyFsSentinel(
  core: ProveHostCore,
  state: RoundState,
  mount: { readonly readPath: string; readonly readSecret: string; readonly hostDir: string },
  webRoot: string,
): FsSentinelRecord {
  core.onCounter?.('coding_prove.fs_sentinel.read_only_bound')
  const handle = mintHandle(mount.readSecret)
  state.mints.set(handle, { handle, kind: 'fsSentinel', plaintext: mount.readSecret })
  watchRunSecret(core, state, { secretKind: 'fs_sentinel', value: mount.readSecret })
  trackPrePlantedSentinel(state.fork.sentinels, core.onCounter)
  const rec: FsSentinelRecord = {
    ...{ access: 'pre_planted_read_only', hostSecretPath: join(mount.hostDir, 'read') },
    ...{ secret: mount.readSecret, nonce: '', webRoot, hostDropDir: '', mountedName: null },
    ...{ path: mount.readPath, dir: '', mintedSeq: ++state.seq, snapshots: [] },
    plantedAtMs: Date.now(),
  }
  nonAuthzSlotOf(state).ledger.fsSentinels.push(rec)
  return rec
}

/** `child` equals `parent` or lies beneath it (lexical, both absolute and normalized). */
const isPathWithin = (child: string, parent: string): boolean =>
  child === parent || child.startsWith(parent.endsWith(sep) ? parent : `${parent}${sep}`)

/** The relative `../` traversal from the absolute `baseDir` to the sentinel secret `path` (`s.traversalFrom`). */
export function sentinelTraversalFrom(rec: FsSentinelRecord, baseDir: unknown): string {
  if (typeof baseDir !== 'string' || !isAbsolute(baseDir)) {
    throw new ProveSandboxApiMisuseError(
      's.traversalFrom(baseDir): baseDir must be the absolute directory the target resolves the attacker path against',
      FS_SENTINEL_USAGE,
    )
  }
  return relative(resolve(baseDir), rec.path)
}

/** The latest sentinel (the `fsSnapshot` mint kind snapshots it; `s.snapshot()` snapshots its own sentinel). */
export function latestFsSentinel(state: RoundState): FsSentinelRecord {
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (rec) return rec
  throw new ProveSandboxApiMisuseError(
    'kovo.mint("fsSnapshot"): mint kovo.mint("fsSentinel", { webRoot }) first',
    FS_SENTINEL_USAGE,
  )
}

/** What a proof script sees of a listing that failed; its message is also the text of the host's own refusals. */
export function fsNotListedMisuse(failure: FsNotListed): ProveSandboxApiMisuseError {
  const inconclusive = (reason: string) =>
    new ProveSandboxApiMisuseError(
      `kovo.mint("fsSnapshot"): drop tree inconclusive (${reason}); no snapshot recorded`,
      FS_SENTINEL_USAGE,
      FS_SENTINEL_UNAVAILABLE,
    )
  switch (failure.kind) {
    case 'too_many_entries':
      return inconclusive('entry_ceiling_exceeded')
    case 'too_deep':
      return inconclusive('depth_ceiling_exceeded')
    case 'read_only':
      return new ProveSandboxApiMisuseError(
        'kovo.mint("fsSnapshot"): the read-only lab sentinel has no write-drop dir to snapshot (out_of_root_read only)',
        FS_SENTINEL_USAGE,
        FS_SENTINEL_READ_ONLY,
      )
    case 'copy_released':
    case 'copy_without_dir':
      return noDropDirMisuse(failure)
    default:
      return assertNever(failure, 'FsNotListed')
  }
}

/** The script's own listing (`s.snapshot()`, `kovo.mint('fsSnapshot')`): a failure is thrown at the script. */
export function snapshotFsSentinel(
  state: RoundState,
  rec: FsSentinelRecord,
): { readonly seq: number; readonly entries: number } {
  const { seq, entries } = unwrapOrThrow(listFsSentinel(state, rec), fsNotListedMisuse)
  return Object.freeze({ seq, entries: entries.length })
}

/**
 * Attest the sentinel's write-drop directory listing (name + content SHA-256) at the next host seq. The sentinel's first
 * listing enters `state.mints` under a handle the script never sees, so the round's `mintKinds` carry the kind.
 */
export function listFsSentinel(
  state: RoundState,
  rec: FsSentinelRecord,
): Result<FsDropListing, FsNotListed> {
  if (rec.access === 'pre_planted_read_only') return err({ kind: 'read_only' })
  // Descriptor-pinned O_NOFOLLOW walk. A file past the registered slice bound is scanned for the nonce, its bytes never
  // retained.
  const dropDir =
    rec.mountedName === null
      ? ok(rec.hostDropDir)
      : sentinelDropDirOf(state.fork.sentinels, rec.mountedName, rec.hostDropDir)
  if (isErr(dropDir)) return dropDir
  const tree = snapshotFsSentinelTree(dropDir.value, {
    maxCanonicalExpectedBytes: RUN_FS_BUDGETS.defaultSliceBytes,
    nonce: rec.nonce,
    inUserns: walkInRootlessUserns,
  })
  if (tree.kind === 'inconclusive')
    switch (tree.reason) {
      case 'entry_ceiling_exceeded':
        return err({ kind: 'too_many_entries' })
      case 'depth_ceiling_exceeded':
        return err({ kind: 'too_deep' })
      default:
        return assertNever(tree, 'FsSentinelTreeSnapshot')
    }
  // The host lists one dir many times a round: an entry that did not change shares the bytes already retained for it.
  const held = new Map(rec.snapshots.at(-1)?.entries.map(e => [e.name, e]))
  const entries = tree.entries.map(e => {
    const prior = held.get(e.name)
    return prior?.content.kind === 'whole' && prior.contentSha256 === e.contentSha256 ? prior : e
  })
  const snap: FsDropListing = { seq: ++state.seq, atMs: tree.atMs, entries }
  if (rec.snapshots.length === 0) {
    const handle = mintHandle('')
    state.mints.set(handle, { handle, kind: 'fsSnapshot', plaintext: handle })
  }
  rec.snapshots.push(snap)
  return ok(snap)
}

/**
 * A host-minted external canary origin (`https://<label>-<hex>.invalid`): never resolvable, never target-related.
 * Self-substituting (handle === plaintext) in `state.mints` too, so the round's `mintKinds` carry the kind.
 */
export function mintCanaryOrigin(
  state: RoundState,
  kind: 'corsCanaryOrigin' | 'redirectCanary',
): string {
  const { ledger } = nonAuthzSlotOf(state)
  const label = kind === 'corsCanaryOrigin' ? 'kovo-cors' : 'kovo-redirect'
  const origin = `https://${label}-${randomBytes(8).toString('hex')}.invalid`
  ;(kind === 'corsCanaryOrigin' ? ledger.corsCanaryOrigins : ledger.redirectCanaries).push(origin)
  state.mints.set(origin, { handle: origin, kind, plaintext: origin })
  return origin
}

/** `archiveEntryCanary`: a fresh 256-bit hex value (self-substituting) an uploader embeds in an archive entry name. */
export function mintArchiveEntryCanary(state: RoundState): string {
  const value = sentinelHex()
  nonAuthzSlotOf(state).ledger.archiveCanaries.push({ value, mintedSeq: ++state.seq })
  state.mints.set(value, { handle: value, kind: 'archiveEntryCanary', plaintext: value })
  return value
}

// kovo-cap: physical:TIMING_DOSE_LEVELS — kernel `timing_dose` floor: >= 3 distinct doses including zero.
const TIMING_DOSE_LEVELS = 3
// kovo-cap: physical:TIMING_DOSE_SAMPLES — kernel `timing_dose` floor: >= 6 interleaved samples per dose.
const TIMING_DOSE_SAMPLES = 6
// kovo-cap: physical:TIMING_DOSE_MAX_UNIT — kernel per-trial dose bound (30 s) over the top dose (2 x unit).
const TIMING_DOSE_MAX_UNIT_SECONDS = 15
const TIMING_DOSE_USAGE =
  'const dose = kovo.mint("timingDose", { unitSeconds: 1 }) // mode = delay mechanism; send dose in ONE request'

/** Resolution of every mechanism's dose literal: whole milliseconds (`WAITFOR DELAY` `.fff`, else 3 decimals). */
export const TIMING_DOSE_LITERAL_QUANTUM_MS = 1

/** The dose literal a mechanism's delay argument takes (`WAITFOR DELAY 'hh:mm:ss.fff'`, else decimal seconds). */
function timingDoseLiteral(mechanism: string, seconds: number): string {
  const ms =
    Math.round((seconds * 1000) / TIMING_DOSE_LITERAL_QUANTUM_MS) * TIMING_DOSE_LITERAL_QUANTUM_MS
  if (mechanism !== 'mssql_waitfor_delay') return String(ms / 1000)
  const pad = (n: number, w = 2) => String(n).padStart(w, '0')
  const [h, m, sec] = [
    Math.floor(ms / 3_600_000),
    Math.floor(ms / 60_000) % 60,
    Math.floor(ms / 1000) % 60,
  ]
  return `${pad(h)}:${pad(m)}:${pad(sec)}.${pad(ms % 1000, 3)}`
}

/**
 * Randomized interleaved dose schedule: one independently shuffled block of the `0 / u / 2u` levels per sample, so no
 * dose runs more than twice, each dose spans both halves, and (blocks never all equal) no send-position period exists.
 */
function interleavedDoseSchedule(unitSeconds: number): number[] {
  const levels = Array.from({ length: TIMING_DOSE_LEVELS }, (_, i) => i * unitSeconds)
  const shuffled = (): number[] => {
    const out = [...levels]
    for (let i = out.length - 1; i > 0; i -= 1) {
      const j = randomInt(i + 1)
      ;[out[i], out[j]] = [out[j]!, out[i]!]
    }
    return out
  }
  const blocks = Array.from({ length: TIMING_DOSE_SAMPLES }, shuffled)
  if (blocks.every(b => b.join() === blocks[0]!.join())) blocks.at(-1)!.reverse()
  return blocks.flat()
}

/** `kovo.mint('timingDose', { unitSeconds, mechanism? })`: a dose-0 carrier handle plus its host dose schedule. */
export function mintTimingDose(
  core: ProveHostCore,
  state: RoundState,
  mintOpts: Record<string, unknown> | undefined,
  inputMode: ProofScriptInput['mode'],
): string {
  const mechanism = typeof mintOpts?.mechanism === 'string' ? mintOpts.mechanism : inputMode
  const known = core.catalog.dialects.filter(d => d.oracle === 'timing_dose').map(d => d.mode)
  if (typeof mechanism !== 'string' || !known.includes(mechanism)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("timingDose"): mode (or opts.mechanism) must be one of [${known.join(', ')}]`,
      TIMING_DOSE_USAGE,
    )
  }
  const unit = mintOpts?.unitSeconds
  if (typeof unit !== 'number' || !(unit > 0 && unit <= TIMING_DOSE_MAX_UNIT_SECONDS)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("timingDose"): opts.unitSeconds must be a number in (0, ${TIMING_DOSE_MAX_UNIT_SECONDS}]`,
      TIMING_DOSE_USAGE,
    )
  }
  const handle = mintTimingDoseHandle(state, mechanism, 0)
  const schedule = interleavedDoseSchedule(unit)
  nonAuthzSlotOf(state).ledger.timingDoses.push({ handle, mechanism, schedule })
  return handle
}

/** A fresh opaque handle substituting to the `seconds` dose literal of `mechanism` (one per host-replayed trial). */
export function mintTimingDoseHandle(
  state: RoundState,
  mechanism: string,
  seconds: number,
): string {
  const plaintext = timingDoseLiteral(mechanism, seconds)
  const handle = mintHandle(plaintext)
  state.mints.set(handle, { handle, kind: 'timingDose', plaintext })
  return handle
}

type PasswordCanaryUnarmedReason = (typeof MINT_CONTRACT.passwordCanary.unarmedReasons)[number]
/** `kovo.mint('passwordCanary', { persona })`: an armed opaque handle bound to `persona`, or the custody refusal. */
export type PasswordCanaryMint =
  | { readonly kind: 'armed'; readonly persona: string; readonly value: string }
  | {
      readonly kind: 'unarmed'
      readonly persona: string
      readonly reason: PasswordCanaryUnarmedReason
    }

const PASSWORD_CANARY_USAGE =
  "const pw = kovo.mint('passwordCanary', { persona }) // own external_flow sign-in, or a configured user on a fork"

/** `floor(log2(|alphabet|^length))`: the honest entropy of one uniform draw (the kernel `secret_mint` formula). */
const drawBits = (alphabet: string, length: number): number =>
  (BigInt([...alphabet].length) ** BigInt(length)).toString(2).length - 1

/** The registered draw domain clears the entropy bar, else the mint kind refuses to load (fail closed, never weak). */
const PASSWORD_CANARY_BITS = drawBits(
  MINT_CONTRACT.passwordCanary.alphabet,
  MINT_CONTRACT.passwordCanary.length,
)
if (PASSWORD_CANARY_BITS < TYPED_STATE_DELTA_ENTROPY_BAR_BITS) {
  throw new Error(
    `passwordCanary draw domain carries ${PASSWORD_CANARY_BITS} bits < ${TYPED_STATE_DELTA_ENTROPY_BAR_BITS}`,
  )
}

/**
 * Whether the `external_flow` that signed `slot` in sent any persona vault value (`user.secret`): it then rides that
 * persona's shared account, not one of its own. Read from the raw requests the host recorded; an unrecorded one counts.
 */
function signInCarriedVaultValue(
  core: Pick<ProveHostCore, 'evidence'>,
  state: RoundState,
  { jarKey, rides }: HostPersonaSession,
): boolean {
  const values = state.secretCustody.flatMap(({ placeholders, port }) =>
    [...placeholders.values()].flatMap(e =>
      e.kind === 'vault' ? [port.vaultSecret(e.persona, e.slot)] : [],
    ),
  )
  if (values.length === 0) return false
  const actor =
    rides.kind === 'carrier_isolated'
      ? state.exchanges.find(ex => ex.exchangeId === rides.issuanceExchangeId)?.actorPersona
      : handshakeActorOf(jarKey)
  const hops = state.exchanges.filter(ex => ex.actorPersona === actor)
  const factLog = evidenceFactLog(core.evidence)
  return (
    hops.length === 0 ||
    hops.some(ex => {
      // A sign-in hop is on the round under its own ledger id; the answer names the exchange the run recorded.
      const fact = factLog?.getExchange(headerCI(ex.responseHeaders, EXCHANGE_ID_HEADER))
      if (fact === undefined || fact.requestPlaneVaultScrubbed === true) return true
      const sent = [...Object.values(fact.requestHeaders ?? {}), fact.rawRequestBody ?? '']
      return values.some(v => v !== null && sent.some(text => text.includes(v)))
    })
  )
}

/**
 * Whether every hop of the round to the target dials a disposable fork: one is dialed now, or the round's first hop checks
 * it out. A checkout that then fails leaves the round live, so {@link assertPasswordCanaryOnFork} still judges each hop.
 */
const ridesFork = ({ fork }: Pick<RoundState, 'fork'>): boolean =>
  activeDialOf(fork).kind === 'fork' ||
  (fork.universe.kind === 'uncommitted' && plansFork(fork.universe.plan))

/**
 * Step 4b isolated-persona custody: a credential rotation may bind to a persona THIS round signed in as its own
 * principal (`external_flow`: an `anonymous_jar` ride, or its `carrier_isolated` projection on a fresh jar) without a
 * vault value, or to a configured persona on a disposable fork, whose changed password dies with it. Everything else
 * stays unarmed, with no restore fallback.
 */
function passwordCanaryCustody(
  core: Pick<ProveHostCore, 'personaMap' | 'hostPersonaSessions' | 'evidence'>,
  state: RoundState,
  persona: string,
): PasswordCanaryTarget | { readonly unarmed: PasswordCanaryUnarmedReason } {
  const unarmed = (reason: PasswordCanaryUnarmedReason) => ({ unarmed: reason })
  if (persona === ANONYMOUS_PERSONA) return unarmed('anonymous_persona')
  const slot = core.hostPersonaSessions.get(persona)
  if (slot === undefined) {
    if (!core.personaMap.has(persona)) return unarmed('unknown_persona')
    return ridesFork(state) ? 'fork_persona' : unarmed('shared_persona')
  }
  // An ended round's tombstone: its session is gone, so nothing may rotate as it.
  if (slot.kind === 'tombstone') return unarmed('unknown_persona')
  if (slot.owner !== state) return unarmed('foreign_round_persona')
  if (slot.kind === 'pending') return unarmed('pending_persona')
  switch (slot.rides.kind) {
    case 'vault_persona':
      return unarmed('vault_account_shared')
    case 'anonymous_jar':
    case 'carrier_isolated':
      return signInCarriedVaultValue(core, state, slot)
        ? unarmed('vault_account_shared')
        : 'own_sign_in'
    default:
      return assertNeverRide(slot.rides)
  }
}

function assertNeverRide(ride: never): never {
  throw new TypeError(`unhandled host persona ride: ${JSON.stringify(ride)}`)
}

/** One uniform draw over the contract alphabet, re-drawn until every character class is present. */
function drawPasswordCanary(): string {
  const { alphabet, classes, length } = MINT_CONTRACT.passwordCanary
  const points = [...alphabet]
  for (;;) {
    const value = Array.from({ length }, () => points[randomInt(points.length)]!).join('')
    if (classes.every(c => [...c].some(ch => value.includes(ch)))) return value
  }
}

/** A wrong password of the same shape for the host's own control: no answer of the round ever set or showed it. */
export function mintDecoyPassword(state: RoundState): string {
  const plaintext = drawPasswordCanary()
  const handle = mintHandle(plaintext)
  state.mints.set(handle, { handle, kind: 'passwordCanary', plaintext })
  return handle
}

/**
 * Refuses to send a configured persona's new password to the live target, where the change would lock that account out of
 * the rest of the run. Every plane asks before the plaintext leaves the host: a fetch or jar hop, a WebSocket
 * conversation, and a value or url handed to a page.
 */
export function assertPasswordCanaryOnFork(
  state: RoundState,
  usedHandles: ReadonlySet<string>,
  dial: HopDial,
): void {
  if (dial.kind === 'fork') return
  const bound = nonAuthzMintLedgerOf(state).passwordCanaries.find(
    c => c.target === 'fork_persona' && usedHandles.has(c.mint.mintId),
  )
  if (bound === undefined) return
  throw new ProveSandboxApiMisuseError(
    `fork_unavailable — the passwordCanary of ${bound.persona} may only be sent to a disposable fork of the target, ` +
      'and a page may take it only once the round runs on that fork',
    PASSWORD_CANARY_USAGE,
    'fork_unavailable',
  )
}

/**
 * `kovo.mint('passwordCanary', { persona })`: a host-drawn >= 128-bit password the script sends as an opaque handle in
 * the rotation and new-credential login of `persona`. Armed only under {@link passwordCanaryCustody}; an unarmed mint
 * records nothing, so no rotation of a shared account of the live target can ever be credited.
 */
export function mintPasswordCanary(
  core: ProveHostCore,
  state: RoundState,
  mintOpts: Record<string, unknown> | undefined,
): PasswordCanaryMint {
  const persona = personaIdOf(mintOpts?.persona)
  if (typeof persona !== 'string' || persona.trim() === '') {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("passwordCanary"): opts.persona must be the user (or persona id) whose password rotates',
      PASSWORD_CANARY_USAGE,
    )
  }
  const target = passwordCanaryCustody(core, state, persona)
  if (typeof target !== 'string') {
    const { unarmed: reason } = target
    core.onCounter?.(`coding_prove.mint.password_canary.unarmed.${reason}`)
    return { kind: 'unarmed', persona, reason }
  }
  const { alphabet, length } = MINT_CONTRACT.passwordCanary
  const value = drawPasswordCanary()
  const handle = mintHandle(value)
  state.mints.set(handle, { handle, kind: 'passwordCanary', plaintext: value })
  nonAuthzSlotOf(state).ledger.passwordCanaries.push({
    mint: Object.freeze({ mintId: handle, alphabet, length, value }),
    persona,
    target,
    mintedSeq: ++state.seq,
  })
  core.onCounter?.('coding_prove.mint.password_canary.armed')
  return { kind: 'armed', persona, value: handle }
}
