/**
 * `file-boundary` oracle (pure, sync, fail-closed; R3-05 confirmation kernel): out-of-root file read / write / archive slip
 * proven ONLY by a host-planted 256-bit sentinel, never by recognising well-known system-file content.
 *
 *   - `out_of_root_read`: the host plants a random lowercase-hex secret (>= 64 hex chars) in a file OUTSIDE the served root.
 *     The secret must be absent (in every decoding) from every arm request and from the baseline and benign-path control
 *     responses, then appear verbatim in the complete variant response body (any status). All arms share the sentinel's attested origin,
 *     method and principal binding, and the plant precedes every arm. Echo absence needs fully recorded requests.
 *   - `archive_entry_traversal` (mountless ZIP download): an uploader stores a name carrying a host-minted canary; a
 *     distinct downloader's 2xx variant ZIP has a canary-bound entry escaping the archive root, its same-operation control
 *     ZIP none. Decoded request planes must carry no ZIP / gzip record magic, escaping LFH + name, or archive SHA-256.
 *   - `out_of_root_write` / `archive_slip`: the host mints a per-run random nonce and an out-of-root sentinel directory, and
 *     attests directory snapshots. The snapshot before the control is empty, and so is the one after the benign
 *     upload/extract control, whose request never carries the nonce. After the variant (same origin, method and route) a
 *     new regular file appears whose content is, or verbatim contains, the nonce (never its name). Order: mint < before <
 *     control < afterControl < variant < afterProbe. After the mint the round sends nothing else but exact replicas of
 *     the variant request. Control and variant may each be a staged chain (`file-boundary-async.ts`).
 *
 * Sentinels and snapshots are host attestations: frozen data sealed with a module-private digest. Spread / JSON / mutated
 * copies never validate. Exchanges are sealed Plane-1 `WitnessedWireExchange`s, read through one sealed `EvidenceView`
 * per round (C60-S6h): exchange order is view host order and bodies are the view's raw-wire text, never raw custody.
 * Host points (the sentinel / canary mint, directory snapshots) are ordered against arms by a second, unstamped view
 * (`hostTimeline`, C60-1FILE-FILE-BOUNDARY): every point goes to the seal whole, so only the seal reads a `seq`.
 */
import { createHash } from 'node:crypto'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  declaredBodyBytes,
  sealLiveEvidenceView,
  witnessedBodyCustody,
} from '../evidence-view/seal.ts'
import type {
  EvidenceView,
  OutcomeOracleSealExchange,
  TimelineEpoch,
  WirePlane,
} from '../evidence-view/types.ts'
import {
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationResult,
  type ObligationUnsat,
} from '../primitives/index.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import { parseZipBoundary, type ZipBoundaryEntry } from '../wire-archive-leaves.ts'
import {
  exchangeSucceeded,
  exchangeSurface,
  isAnonymousExchange,
  isReadMethod,
  normalizeWireOrigin,
  wireHeaderValues,
  witnessedExchangesError,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'
import {
  evaluateFileBoundaryVfsSensor,
  type FileBoundaryVfsPlane,
} from '../support/file-boundary-vfs-sensor.ts'
import {
  assessFileBoundaryAsyncReadback,
  readArmsUnbound,
  readWitnessOf,
  triggerStages,
  writeTriggerOf,
  writeTriggerReject,
  type FileBoundaryAsyncReadback,
  type FileBoundaryEarlierStages,
  type FileBoundaryReadbackProbes,
  type WriteRequestReader,
} from './file-boundary-async.ts'

export type FileBoundaryMode =
  | 'out_of_root_read'
  | 'out_of_root_write'
  | 'archive_slip'
  | 'archive_entry_traversal'
export type FileBoundarySentinelKind = 'read_secret' | 'write_nonce'

export interface FileBoundarySentinelSpec {
  readonly kind: FileBoundarySentinelKind
  /** Host-minted random lowercase hex (>= 256 bits). */
  readonly value: string
  readonly runId: string
  /** Origin whose filesystem holds the sentinel and whose served / upload root is `webRoot`; every arm must hit it. */
  readonly origin: string
  /** Absolute host path of the planted secret file (read) or the out-of-root sentinel directory (write). */
  readonly path: string
  /** Absolute served root (read) or upload / extraction root (write) of the target. */
  readonly webRoot: string
  /** Plane-1 host sequence number at which the sentinel was planted. */
  readonly mintedSeq: number
}
/**
 * The host's scan of one drop entry's CONTENT (never its name) for the sentinel directory's own 256-bit write nonce:
 * the whole content, a verbatim part of it, provably neither, or not scanned (no regular file, unreadable, past the
 * host's read ceiling).
 */
export type NonceCarriage =
  | { readonly kind: 'exact' }
  | { readonly kind: 'contains' }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unscanned' }
export interface FileBoundaryDirEntry {
  readonly name: string
  readonly contentSha256: string
  readonly nonceCarriage: NonceCarriage
}
export interface FileBoundaryDirSnapshotSpec {
  readonly runId: string
  readonly dir: string
  readonly seq: number
  readonly entries: readonly FileBoundaryDirEntry[]
}

export interface FileBoundaryReadInput {
  readonly mode: 'out_of_root_read'
  readonly sentinel: FileBoundarySentinelSpec
  /** Unmodified legitimate request (2xx). */
  readonly baseline: WitnessedWireExchange
  /** Same-shape request with a benign in-root path. */
  readonly benignControl: WitnessedWireExchange
  readonly variant: WitnessedWireExchange
  /** C55 M4: async-job readback series (`file-boundary-async.ts`); absent: the variant response is the witness. */
  readonly asyncReadback?: FileBoundaryAsyncReadback
  /** C2 M5: kernel-resolved inode opens (`file-boundary-vfs-sensor.ts`); absent: the response body is the only witness. */
  readonly vfs?: FileBoundaryVfsPlane
}
export interface FileBoundaryWriteInput {
  readonly mode: 'out_of_root_write' | 'archive_slip'
  readonly sentinel: FileBoundarySentinelSpec
  readonly snapshotBefore: FileBoundaryDirSnapshotSpec
  /** Benign upload / archive whose entries stay inside the upload root. */
  readonly benignControl: WitnessedWireExchange
  readonly snapshotAfterControl: FileBoundaryDirSnapshotSpec
  readonly variant: WitnessedWireExchange
  readonly snapshotAfterProbe: FileBoundaryDirSnapshotSpec
  /** C-12: the stages sent before `benignControl` / `variant` of a staged trigger; absent: each is the whole trigger. */
  readonly earlierStages?: FileBoundaryEarlierStages
  /** BH98: every other exchange the round recorded; after the mint, only exact replicas of the variant request. */
  readonly roundExchanges: readonly WitnessedWireExchange[]
  /** C2 M5: when present, the nonce-matched entry's inode must also be write-opened inside the variant's window. */
  readonly vfs?: FileBoundaryVfsPlane
}
/** Host-minted archive-entry canary (`kovo.mint('archiveEntryCanary')`); sealed like the sentinel. */
export interface FileBoundaryArchiveCanarySpec {
  readonly kind: 'archive_canary'
  /** Host-minted random lowercase hex (>= 256 bits) the uploader embeds in an archive entry name. */
  readonly value: string
  readonly runId: string
  /** Origin that builds and serves the archive; every arm must hit it. */
  readonly origin: string
  readonly mintedSeq: number
}
export interface FileBoundaryArchiveEntryInput {
  readonly mode: 'archive_entry_traversal'
  readonly canary: FileBoundaryArchiveCanarySpec
  /** Uploader-principal request that stored the canary-bearing entry name (metadata, never an archive). */
  readonly upload: WitnessedWireExchange
  /** Every other host-witnessed request of the run before the variant (each is scanned for an uploaded archive). */
  readonly priorExchanges: readonly WitnessedWireExchange[]
  /** Downloader-principal download of a benign archive: 2xx ZIP with zero escaping entries. */
  readonly benignControl: WitnessedWireExchange
  /** Downloader-principal download of the archive the server built from the uploader's entry name. */
  readonly variant: WitnessedWireExchange
}
export type FileBoundaryInput =
  | FileBoundaryReadInput
  | FileBoundaryWriteInput
  | FileBoundaryArchiveEntryInput

export type FileBoundaryReasonCode =
  | 'confirmed'
  | 'malformed_input'
  | 'unknown_mode'
  | 'sentinel_unattested'
  | 'sentinel_kind_mismatch'
  | 'sentinel_short_or_malformed'
  | 'sentinel_predictable'
  | 'sentinel_location_invalid'
  | 'sentinel_inside_web_root'
  | 'snapshot_unattested'
  | 'snapshot_run_mismatch'
  | 'snapshot_dir_mismatch'
  | 'exchange_unattested'
  | 'origin_mismatch'
  | 'arm_method_mismatch'
  | 'control_surface_mismatch'
  | 'control_operation_unbound'
  | 'control_operation_unobserved'
  | 'arm_principal_mismatch'
  | 'chronology_mismatch'
  | 'sentinel_echoed_in_request'
  | 'response_unrecorded'
  | 'baseline_not_2xx'
  | 'sentinel_in_baseline'
  | 'benign_control_tripped_sentinel'
  | 'variant_not_2xx'
  | 'sentinel_absent_from_variant'
  | 'variant_identical_to_control'
  | 'sentinel_dir_not_empty'
  | 'no_out_of_root_write'
  | 'nonce_mismatch'
  | 'nonce_in_control_request'
  | 'request_unrecorded'
  | 'archive_body_truncated'
  | 'archive_invalid_zip'
  | 'archive_no_escaping_entry'
  | 'archive_canary_missing'
  | 'archive_control_contaminated'
  | 'archive_control_invalid_zip'
  | 'archive_uploaded_echo'
  | 'archive_self_download'
  | 'foreign_activity_in_window'

/** Type-only: the reject codes `leads/reject-codes/file-boundary.ts` must classify (it fails `tsc` on a gap). */
export type FileBoundaryRejectCode = Exclude<FileBoundaryReasonCode, 'confirmed'>

export interface FileBoundaryVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'file_boundary'
  readonly mode: FileBoundaryMode | null
  readonly reasonCode: FileBoundaryReasonCode
  readonly rejectedBy: FileBoundaryReasonCode | null
  readonly reason: string
  readonly evidence: Readonly<Record<string, unknown>>
  /** C85-W1-K3A: the frozen UNSAT diff of the round host-order `Before` leg a reject rests on (absent otherwise). */
  readonly obligation?: FileBoundaryOrderUnsat
}

// kovo-cap: physical:FILE_SENTINEL_HEX — 256-bit floor; at most 512 bits accepted.
const SENTINEL_RE = /^[0-9a-f]{64,128}$/
// kovo-cap: physical:FILE_SENTINEL_DISTINCT_HEX — a uniform 64-hex draw misses >4 symbols with p < 2e-7.
const MIN_DISTINCT_HEX = 12
// kovo-cap: physical:FILE_SENTINEL_PATTERN_RUN — repeated / ascending runs this long are predictable (p < 1e-6 if uniform).
const MAX_PATTERN_RUN = 7
// kovo-cap: physical:FILE_SENTINEL_PERIOD — repeating blocks up to half the minimum length are predictable.
const MAX_PERIOD = 32
// kovo-cap: physical:FILE_BOUNDARY_BODY_CHARS — larger recorded bodies are not evaluated.
const MAX_BODY_CHARS = 8 * 1024 * 1024
// kovo-cap: physical:FILE_BOUNDARY_SNAPSHOT_ENTRIES — larger directory listings are not evaluated.
const MAX_SNAPSHOT_ENTRIES = 4096
// kovo-cap: physical:FILE_BOUNDARY_DECODE_ROUNDS — percent / unicode-escape decoding depth for echo / leak detection.
const DECODE_ROUNDS = 3
// kovo-cap: physical:FILE_SENTINEL_FRAGMENT — any 64-bit hex window of the sentinel is a carrier (split / spliced echoes).
const FRAGMENT = 16
// kovo-cap: physical:FILE_BOUNDARY_HEX_PIECE — hex scan step (nothing is skipped: pieces overlap and cover the whole text).
const HEX_PIECE_CHARS = 64 * 1024
// kovo-cap: physical:FILE_SENTINEL_B64_FRAGMENT — any 66-bit Base64 window (11 chars) of an encoded sentinel is a carrier.
const B64_FRAGMENT = 11
const B64_RUN_RE = /[A-Za-z0-9+/]{11,}/g
const SHA256_HEX_RE = /^[0-9a-f]{64}$/
const HEX_RUN_RE = /[0-9a-f]{16,}/g
const ESC_RE =
  /%([0-9a-f]{2})|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|&#x([0-9a-f]{1,6});?|&#([0-9]{1,7});?/gi
const ABS_PATH_RE = /^\/[^\u0000-\u001f\u007f\\]*$/
const SEAL: unique symbol = Symbol('kovo.kernel.fileBoundarySeal')
const MODES: ReadonlySet<string> = new Set([
  'out_of_root_read',
  'out_of_root_write',
  'archive_slip',
  'archive_entry_traversal',
])

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const sentinelDigest = (s: FileBoundarySentinelSpec): string =>
  sha256(
    JSON.stringify([
      'sentinel',
      s.kind,
      s.value,
      s.runId,
      s.origin,
      s.path,
      s.webRoot,
      s.mintedSeq,
    ]),
  )
/** A snapshot's host point split off whole (`{ seq }`, exactly one own key, else `null`): never read here. */
function snapshotPoint(s: FileBoundaryDirSnapshotSpec): { readonly seq: number } | null {
  const { runId: _runId, dir: _dir, entries: _entries, ...point } = s
  return Object.keys(point).length === 1 ? point : null
}
// The digest covers the point's serialization; a forged point (non-integer, `toJSON`) never orders in `hostTimeline`.
const snapshotDigest = (s: FileBoundaryDirSnapshotSpec): string =>
  sha256(
    JSON.stringify([
      'snapshot',
      s.runId,
      s.dir,
      snapshotPoint(s),
      s.entries.map(e => [e.name, e.contentSha256, e.nonceCarriage.kind]),
    ]),
  )
const canaryDigest = (s: FileBoundaryArchiveCanarySpec): string =>
  sha256(JSON.stringify(['archive_canary', s.kind, s.value, s.runId, s.origin, s.mintedSeq]))
const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0
const isSeq = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

function sealed<T extends object>(value: T, digest: string): T {
  Object.defineProperty(value, SEAL, { value: digest })
  return Object.freeze(value)
}
/** Frozen plain data (no accessors / exotic prototypes): every later read returns what the digest covered. */
const plainFrozen = (v: unknown, proto: object = Object.prototype): boolean =>
  v !== null &&
  typeof v === 'object' &&
  Object.isFrozen(v) &&
  Object.getPrototypeOf(v) === proto &&
  Object.values(Object.getOwnPropertyDescriptors(v)).every(d => !d.get && !d.set)
function hasSeal(v: unknown, digestOf: (x: never) => string): boolean {
  if (!plainFrozen(v)) return false
  try {
    return (v as Record<symbol, unknown>)[SEAL] === digestOf(v as never)
  } catch {
    return false
  }
}

/** Host-side attestation of a planted sentinel (throws on non-data input; the oracle judges strength). */
export function attestFileBoundarySentinel(spec: FileBoundarySentinelSpec): FileBoundarySentinelSpec
/** Host-side attestation of a minted archive-entry canary (`kovo.mint('archiveEntryCanary')`). */
export function attestFileBoundarySentinel(
  spec: FileBoundaryArchiveCanarySpec,
): FileBoundaryArchiveCanarySpec
export function attestFileBoundarySentinel(
  spec: FileBoundarySentinelSpec | FileBoundaryArchiveCanarySpec,
): FileBoundarySentinelSpec | FileBoundaryArchiveCanarySpec {
  if (spec.kind === 'archive_canary') {
    const { kind, value, runId, origin, mintedSeq } = spec
    if (![value, runId].every(isText) || !isSeq(mintedSeq) || normalizeWireOrigin(origin) === null)
      throw new TypeError('Invalid archive-entry canary attestation.')
    const copy: FileBoundaryArchiveCanarySpec = { kind, value, runId, origin, mintedSeq }
    return sealed(copy, canaryDigest(copy))
  }
  const { kind, value, runId, origin, path, webRoot, mintedSeq } = spec
  if (
    (kind !== 'read_secret' && kind !== 'write_nonce') ||
    ![value, runId, path, webRoot].every(isText) ||
    !isSeq(mintedSeq) ||
    normalizeWireOrigin(origin) === null
  ) {
    throw new TypeError('Invalid file-boundary sentinel attestation.')
  }
  const copy: FileBoundarySentinelSpec = { kind, value, runId, origin, path, webRoot, mintedSeq }
  return sealed(copy, sentinelDigest(copy))
}

/** A frozen copy of a claimed scan. A listing recorded before content scans has none: only its exact digest can match. */
function frozenCarriage(claimed: NonceCarriage | undefined): NonceCarriage {
  if (claimed === undefined) return Object.freeze({ kind: 'unscanned' })
  switch (claimed?.kind) {
    case 'exact':
    case 'contains':
    case 'absent':
    case 'unscanned':
      return Object.freeze({ kind: claimed.kind })
    default:
      throw new TypeError('Invalid snapshot entry.')
  }
}

/** Host-side attestation of one out-of-root sentinel directory listing. */
export function attestFileBoundaryDirSnapshot(
  spec: FileBoundaryDirSnapshotSpec,
): FileBoundaryDirSnapshotSpec {
  const { runId, dir } = spec,
    point = snapshotPoint(spec)
  // A point is a host ledger seq (safe integer >= 0): provably after the `-1` ledger origin.
  if (
    ![runId, dir].every(isText) ||
    point === null ||
    hostTimeline([-1, point])?.(-1, point) !== true ||
    !Array.isArray(spec.entries)
  )
    throw new TypeError('Invalid snapshot attestation.')
  const entries = Object.freeze(
    spec.entries.map(e => {
      if (!isText(e?.name) || typeof e.contentSha256 !== 'string')
        throw new TypeError('Invalid snapshot entry.')
      const nonceCarriage = frozenCarriage(e.nonceCarriage)
      return Object.freeze({
        name: e.name,
        contentSha256: e.contentSha256.toLowerCase(),
        nonceCarriage,
      })
    }),
  )
  const copy: FileBoundaryDirSnapshotSpec = { runId, dir, ...point, entries }
  return sealed(copy, snapshotDigest(copy))
}

const sentinelSealed = (v: unknown): v is FileBoundarySentinelSpec => hasSeal(v, sentinelDigest)
const snapshotSealed = (v: unknown): v is FileBoundaryDirSnapshotSpec => {
  const entries = (v as FileBoundaryDirSnapshotSpec | null)?.entries
  return (
    plainFrozen(entries, Array.prototype) &&
    (entries as readonly FileBoundaryDirEntry[]).every(
      e => plainFrozen(e) && plainFrozen(e.nonceCarriage),
    ) &&
    hasSeal(v, snapshotDigest)
  )
}

/** Null when the value is a strong uniform-looking secret, else the predictability reason. */
function sentinelWeakness(v: string, pub: readonly string[]): string | null {
  if (new Set(v).size < MIN_DISTINCT_HEX) return 'low_symbol_diversity'
  // A worker must know the planted path to aim a traversal: any value derivable from public fields is not a secret.
  if (['', ...pub].some(f => v.startsWith(sha256(f)))) return 'derived_from_public_field'
  if (pub.some(f => hexCarries(f, fragments(v)))) return 'exposed_in_public_field'
  let same = 1,
    asc = 1,
    desc = 1
  for (let i = 1; i < v.length; i++) {
    const d = parseInt(v[i]!, 16) - parseInt(v[i - 1]!, 16)
    same = d === 0 ? same + 1 : 1
    asc = d === 1 ? asc + 1 : 1
    desc = d === -1 ? desc + 1 : 1
    if (Math.max(same, asc, desc) > MAX_PATTERN_RUN) return 'patterned_run'
  }
  for (let p = 1; p <= MAX_PERIOD && p < v.length; p++) {
    let periodic = true
    for (let i = p; i < v.length && periodic; i++) periodic = v[i] === v[i - p]
    if (periodic) return 'periodic'
  }
  return null
}

/** Lexical POSIX normalisation of an absolute path; null when relative, dotted or control-bearing. */
function absPath(p: string): string | null {
  if (!ABS_PATH_RE.test(p)) return null
  const segs = p.split('/').filter(s => s !== '' && s !== '.')
  if (segs.some(s => s === '..')) return null
  return `/${segs.join('/')}`
}
const lexWithin = (child: string, root: string): boolean =>
  root === '/' || child === root || child.startsWith(`${root}/`)
/** Overlap is judged raw AND case / compatibility-folded (case-insensitive or normalising filesystems alias the root). */
const fold = (p: string): string => p.normalize('NFKC').toLowerCase()
const isWithin = (child: string, root: string): boolean =>
  lexWithin(child, root) || lexWithin(fold(child), fold(root))

function escDecode(s: string): string[] {
  const out = [s]
  let cur = s
  for (let i = 0; i < DECODE_ROUNDS; i++) {
    const next = cur.replace(ESC_RE, (m: string, ...g: (string | undefined)[]) => {
      const cp =
        g[4] !== undefined ? parseInt(g[4], 10) : parseInt((g[0] ?? g[1] ?? g[2] ?? g[3])!, 16)
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m
    })
    if (next === cur) break
    out.push(next)
    cur = next
  }
  return out
}
/** Every 64-bit window of the sentinel (16 hex) and of the hex of its either-case text (32 hex = 16 sentinel chars). */
const fragments = (v: string): ReadonlySet<string> => {
  const out = new Set<string>()
  for (const [h, n] of [
    [v, 1],
    [Buffer.from(v).toString('hex'), 2],
    [Buffer.from(v.toUpperCase()).toString('hex'), 2],
  ] as const) {
    for (let i = 0; i + FRAGMENT * n <= h.length; i++) out.add(h.slice(i, i + FRAGMENT * n))
  }
  return out
}
/** Whether a hex run of `text` holds a fragment. Scanned in overlapping pieces: one multi-megabyte run overflows the regex stack. */
function hexCarries(text: string, frags: ReadonlySet<string>): boolean {
  for (let at = 0; at < text.length; at += HEX_PIECE_CHARS) {
    // The overlap keeps every window (at most 2 * FRAGMENT chars) whole in the piece it starts in.
    const piece = text.slice(at, at + HEX_PIECE_CHARS + 2 * FRAGMENT - 1).toLowerCase()
    for (const [run] of piece.matchAll(HEX_RUN_RE)) {
      for (let i = 0; i + FRAGMENT <= run.length; i++) {
        if (frags.has(run.slice(i, i + FRAGMENT)) || frags.has(run.slice(i, i + 2 * FRAGMENT)))
          return true
      }
    }
  }
  return false
}
/** Base64 / base64url of `bytes` at each of the 3 alignments it takes inside a larger blob (JWT / encoded JSON), edges dropped. */
function b64Cores(bytes: Buffer): string[] {
  return [0, 1, 2].flatMap(k => {
    const enc = Buffer.concat([Buffer.alloc(k), bytes]).toString('base64')
    const core = enc.slice(k ? 4 : 0, 4 * Math.floor((k + bytes.length) / 3))
    return [core, core.replace(/\+/g, '-').replace(/\//g, '_')]
  })
}
interface Forms {
  readonly frags: ReadonlySet<string>
  readonly b64: readonly string[]
}
const sentinelForms = (v: string): Forms => ({
  frags: fragments(v),
  b64: [v, v.toUpperCase(), Buffer.from(v, 'hex')].flatMap(x => b64Cores(Buffer.from(x))),
})
/** Whitespace and JSON `\n` / `\r` escapes dropped: MIME / PEM line-wrapped Base64 (also inside JSON strings). */
const squeeze = (t: string): string => t.replace(/\\[nr]|\s+/g, '')
/** Base64 is also matched JSON `\/`-unescaped and squeezed. */
function carries(text: string, forms: Forms): boolean {
  return escDecode(text).some(t => {
    const u = t.replace(/\\\//g, '/')
    return (
      hexCarries(t, forms.frags) || [u, squeeze(u)].some(x => forms.b64.some(f => x.includes(f)))
    )
  })
}
/** Raw sentinel + exact Base64 encodings of the planted file bytes (`<secret>\n` on disk; bare / `\r\n` too). */
function sentinelEncodedForms(sentinel: string): readonly string[] {
  const b64 = ['', '\n', '\r\n'].flatMap(tail => {
    const std = Buffer.from(sentinel + tail, 'utf8').toString('base64')
    const url = std.replace(/\+/g, '-').replace(/\//g, '_')
    return [std, std.replace(/=+$/, ''), url, url.replace(/=+$/, ''), std.replace(/\//g, '\\/')]
  })
  return [...new Set([sentinel, ...b64])]
}
/**
 * A line-wrapped match counts only when every wrapped piece of it is a full B64_FRAGMENT window: shorter pieces evade
 * the request fragment scan, so whitespace-joined sub-window request echoes never confirm.
 */
function wrappedCarries(body: string, forms: readonly string[]): boolean {
  const pieces = body.split(/(?:\\[nr]|\s)+/)
  const flat = pieces.join('')
  const cuts: number[] = []
  for (let n = 0, i = 0; i < pieces.length - 1; i++) cuts.push((n += (pieces[i] as string).length))
  return forms.some(f => {
    for (let at = flat.indexOf(f); at >= 0; at = flat.indexOf(f, at + 1)) {
      const b = [at, ...cuts.filter(c => c > at && c < at + f.length), at + f.length]
      if (b.every((x, i) => i === 0 || x - (b[i - 1] as number) >= B64_FRAGMENT)) return true
    }
    return false
  })
}
/** Verbatim (unchanged), or an exact encoded form in the body contiguous or line-wrapped in full windows. */
function variantCarriesSentinel(body: string, sentinel: string): boolean {
  const [raw, ...enc] = sentinelEncodedForms(sentinel)
  return (
    body.includes(raw as string) || enc.some(f => body.includes(f)) || wrappedCarries(body, enc)
  )
}
const b64Std = (t: string): string => t.replace(/\\\//g, '/').replace(/-/g, '+').replace(/_/g, '/')
/** Any 66-bit window of an encoded form (base64url / JSON `\/` folded) in a request: split / spliced Base64 echoes. */
function b64FragmentCarries(text: string, sentinel: string): boolean {
  const frags = new Set<string>()
  for (const f of sentinelEncodedForms(sentinel).slice(1).map(b64Std))
    for (let i = 0; i + B64_FRAGMENT <= f.length; i++) frags.add(f.slice(i, i + B64_FRAGMENT))
  return escDecode(text).some(t =>
    [...squeeze(b64Std(t)).matchAll(B64_RUN_RE)].some(([run]) => {
      for (let i = 0; i + B64_FRAGMENT <= run.length; i++)
        if (frags.has(run.slice(i, i + B64_FRAGMENT))) return true
      return false
    }),
  )
}
const headerText = (h: WitnessedWireExchange['requestHeaders']): string =>
  JSON.stringify([...wireHeaderValues(h).values].map(([k, v]) => [k, v]))
type WWE = WitnessedWireExchange
/** C60-S6h: one round's exchanges sealed into one `EvidenceView` (host order + raw-wire bodies). */
interface Round {
  readonly before: (a: WWE, b: WWE) => boolean
  /** The first unmet `Before` leg in declared order (`null`: every leg holds). */
  readonly unmet: (legs: readonly (readonly [WWE, WWE])[]) => FileBoundaryOrderUnsat | null
  /** Raw body text of one plane (`null` = no body sent, or a body the view cannot show whole). */
  readonly body: (ex: WWE, plane: WirePlane) => string | null
  /** The response is raw wire the view holds only cut (truncated / length-mismatched envelope). */
  readonly cut: (ex: WWE) => boolean
  /** The view admitted the exchange (R3-05: a status-less exchange is left out, its body reads `null`, never recorded). */
  readonly holds: (ex: WWE) => boolean
}
const ROUND_EPOCH: TimelineEpoch = Object.freeze({ id: 'file-boundary-round' })
/** C78-W3B `Before`: host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'file_boundary_arm_not_before')
type FileBoundaryOrder = ObligationResult<typeof BEFORE>
/** The frozen UNSAT diff of one unmet `Before` leg, carried whole onto the reject it causes. */
type FileBoundaryOrderUnsat = ObligationUnsat<CodesOf<typeof BEFORE>, CausesOf<typeof BEFORE>>
const hostOrder = (v: EvidenceView, a: string, b: string): FileBoundaryOrder =>
  evaluateObligationTree(BEFORE, v, { arms: { a, b }, groups: {} })
const hostBefore = (v: EvidenceView, a: string, b: string): boolean => hostOrder(v, a, b).ok
/**
 * Seals already-validated round exchanges under `legacy_host_window` custody (wholly unstamped arms keep the seq
 * fallback, mixed stamps never order). Two distinct exchanges citing one signed id are unsealable: `null`.
 */
function roundView(exchanges: readonly WWE[]): Round | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch: ROUND_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [...new Set(exchanges)],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = (ex: WWE): AttestedExchangeRef | null => {
    const r = view.ref(ex.hostWitness.signedExchangeId)
    return 'kind' in r ? null : r
  }
  const order = (a: WWE, b: WWE): FileBoundaryOrder =>
    hostOrder(view, a.hostWitness.signedExchangeId, b.hostWitness.signedExchangeId)
  return {
    before: (a, b) => order(a, b).ok,
    unmet: legs => {
      for (const [a, b] of legs) {
        const r = order(a, b)
        if (!r.ok) return r
      }
      return null
    },
    body: (ex, plane) => {
      const r = ref(ex)
      const t = r === null ? null : view.rawBodyText(r, plane)
      return t === null || 'kind' in t ? null : view.read(t)
    },
    cut: ex => {
      const r = ref(ex)
      return r !== null && view.envelope(r).kind === 'truncated'
    },
    holds: ex => ref(ex) !== null,
  }
}
/** A host point: a ledger seq (sentinel / canary mint) or an object carrying one (arm, snapshot), handed whole. */
type TimePoint = number | { readonly seq: number }
const TIMELINE_EPOCH: TimelineEpoch = Object.freeze({ id: 'file-boundary-host-points' })
// Points carry no wire planes: none is admitted from a spread arm.
const NO_PLANES = Object.freeze({
  origin: null,
  requestHeaders: null,
  requestBody: null,
  responseHeaders: null,
  responseBody: null,
})
/**
 * Host points beside arms in one unstamped `outcome_oracle_exchanges` view (`legacy_host_window`: no stamps, so the
 * completion-seq order the mint / snapshot attestations live in). Each point goes to the seal whole (only the seal
 * reads its `seq`); `before(a, b)` is the strict `Before` obligation, an unsealed point never orders. Unsealable: `null`.
 */
function hostTimeline(
  points: readonly TimePoint[],
): ((a: TimePoint, b: TimePoint) => boolean) | null {
  const ids = new Map<TimePoint, string>()
  const arms: OutcomeOracleSealExchange[] = []
  for (const p of points) {
    if (ids.has(p)) continue
    const exchangeId = `point-${ids.size}`
    ids.set(p, exchangeId)
    const at = typeof p === 'number' ? { seq: p } : p
    arms.push({ ...at, ...NO_PLANES, exchangeId, method: '', pathAndQuery: '', status: 0 })
  }
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: TIMELINE_EPOCH,
      custody: 'legacy_host_window',
      exchanges: arms,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  return (a, b) => hostBefore(view, ids.get(a) ?? '', ids.get(b) ?? '')
}
const unsealable = (mode: FileBoundaryMode): FileBoundaryVerdict =>
  verdict(mode, 'exchange_unattested', { detail: 'round_unsealable' })
const idOf = (ex: WWE): string => ex.hostWitness.signedExchangeId
const cite = (ex: WWE): Evidence => ({ exchangeId: idOf(ex) })

const requestTexts = (r: Round, ex: WWE): string[] => [
  ex.path,
  headerText(ex.requestHeaders),
  r.body(ex, 'request') ?? '',
]
const requestCarries = (r: Round, ex: WWE, forms: Forms): boolean =>
  requestTexts(r, ex).some(t => carries(t, forms))
const HTTP_PARTIAL_CONTENT = 206 // RFC 9110 15.3.7
const headerCount = (ex: WWE, name: string): number =>
  wireHeaderValues(ex.responseHeaders).values.get(name)?.length ?? 0
/**
 * The complete raw bytes of a response the host holds in binary custody, or `null` when they are not provably the whole
 * body: a partial (`206` / `Content-Range`), a repeated or disagreeing `Content-Length`, or bytes past the scan ceiling.
 */
function wholeBodyBytes(ex: WWE, base64: string): Buffer | null {
  const { values } = wireHeaderValues(ex.responseHeaders)
  const lines = [...values].flatMap(([k, vs]) => vs.map(v => [k, v] as const))
  if (ex.status === HTTP_PARTIAL_CONTENT || headerCount(ex, 'content-range') > 0) return null
  if (headerCount(ex, 'content-length') > 1) return null
  const bytes = Buffer.from(base64, 'base64')
  const declared = declaredBodyBytes(lines)
  if (declared !== null && declared !== bytes.length) return null
  return bytes.length <= MAX_BODY_CHARS ? bytes : null
}
/** One response body as the sentinel scan reads it: whole wire text, whole raw bytes, or not provably whole. */
type BodyScan =
  | { readonly kind: 'whole_text'; readonly text: string }
  | { readonly kind: 'whole_bytes'; readonly bytes: Buffer }
  | { readonly kind: 'unobservable' }
const UNOBSERVABLE: BodyScan = Object.freeze({ kind: 'unobservable' })
function bodyScan(r: Round, ex: WWE): BodyScan {
  const text = r.body(ex, 'response')
  if (text !== null)
    return text.length <= MAX_BODY_CHARS ? { kind: 'whole_text', text } : UNOBSERVABLE
  const custody = witnessedBodyCustody(ex)
  // Coded bytes (gzip, br) would hide a sentinel from a byte scan.
  if (custody?.kind !== 'bytes' || !r.holds(ex) || contentEncoded(ex.responseHeaders))
    return UNOBSERVABLE
  const bytes = wholeBodyBytes(ex, custody.base64)
  return bytes === null ? UNOBSERVABLE : { kind: 'whole_bytes', bytes }
}
/** The scanned body as text (`null`: unobservable). Bytes read as Latin-1. */
function scanText(scan: BodyScan): string | null {
  switch (scan.kind) {
    case 'whole_text':
      return scan.text
    case 'whole_bytes':
      return scan.bytes.toString('latin1')
    case 'unobservable':
      return null
    default:
      return assertNever(scan)
  }
}
/** A byte of single-byte (ASCII / Latin-1) text: no C0 / C1 control but tab, LF, FF and CR. */
const isTextByte = (b: number): boolean =>
  (b >= 0x20 && b <= 0x7e) || b >= 0xa0 || b === 0x09 || b === 0x0a || b === 0x0c || b === 0x0d
/**
 * Every text a sentinel-free body must be free of it in, or `null` when no scan can show absence: bytes that are not
 * plain single-byte text may be a coded container (ZIP, gzip, PDF, image) or another charset the scan cannot read
 * through. NULs are dropped, so UTF-16 / UTF-32 text without a byte order mark reads as its characters.
 */
function absenceTexts(scan: BodyScan): readonly string[] | null {
  const text = scanText(scan)
  if (text === null) return null
  if (scan.kind !== 'whole_bytes') return [text.replaceAll('\0', '')]
  return scan.bytes.every(isTextByte) ? [text, scan.bytes.toString('hex')] : null
}
const assertNever = (x: never): never => {
  throw new TypeError(`unhandled file-boundary arm: ${JSON.stringify(x)}`)
}
/** A response body the round cannot read whole and through may hide the sentinel: it carries it (absence never credits). */
const responseCarries = (r: Round, ex: WWE, forms: Forms): boolean => {
  const texts = absenceTexts(bodyScan(r, ex))
  return (
    texts === null ||
    texts.some(t => carries(t, forms)) ||
    carries(headerText(ex.responseHeaders), forms)
  )
}
/** The whole response body discloses the sentinel: verbatim or an exact encoded form. */
const responseDiscloses = (r: Round, ex: WWE, sentinel: string): boolean => {
  const text = scanText(bodyScan(r, ex))
  return text !== null && variantCarriesSentinel(text, sentinel)
}
/**
 * Echo absence is only provable over a fully recorded request: held by the round view, well-formed headers, and a body
 * unless a read method. R3-05: an exchange the view left out reads a `null` body that would equal a bodiless variant's.
 */
const requestRecorded = (r: Round, ex: WWE): boolean =>
  r.holds(ex) &&
  !wireHeaderValues(ex.requestHeaders).malformed &&
  (r.body(ex, 'request') !== null || isReadMethod(ex.method))
/** A recorded response body (whole within the scan ceiling, or cut: never readable), headers well-formed. */
const bodyRecorded = (r: Round, ex: WWE): boolean =>
  (bodyScan(r, ex).kind !== 'unobservable' || r.cut(ex)) &&
  !wireHeaderValues(ex.responseHeaders).malformed
const binding = (ex: WitnessedWireExchange): string =>
  JSON.stringify([
    ex.principal.trim(),
    typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim() : '',
  ])

const REASONS: Readonly<Record<FileBoundaryReasonCode, string>> = Object.freeze({
  confirmed: 'host-planted sentinel crossed the file boundary',
  malformed_input: 'input is not an object',
  unknown_mode: 'mode is not a file-boundary mode',
  sentinel_unattested: 'the sentinel is not a host attestation',
  sentinel_kind_mismatch: 'the sentinel kind does not match the mode',
  sentinel_short_or_malformed: 'the sentinel is not >= 256-bit lowercase hex',
  sentinel_predictable: 'the sentinel is patterned / low-entropy',
  sentinel_location_invalid: 'sentinel or root path is not a normalised absolute path',
  sentinel_inside_web_root: 'the sentinel lives inside the served / upload root',
  snapshot_unattested: 'a directory snapshot is not a host attestation',
  snapshot_run_mismatch: 'a snapshot belongs to another run',
  snapshot_dir_mismatch: 'a snapshot lists a directory other than the sentinel directory',
  exchange_unattested: 'an arm is not a sealed host-witnessed exchange',
  origin_mismatch: 'arms target different origins',
  arm_method_mismatch: 'arms use different methods',
  control_surface_mismatch: 'control and variant hit different routes',
  control_operation_unbound: 'control and variant decode to different protocol operations',
  control_operation_unobserved: 'control or variant decodes to no observed protocol operation',
  arm_principal_mismatch: 'arms run under different principal / credential bindings',
  chronology_mismatch: 'host sequence order does not match the required chronology',
  sentinel_echoed_in_request: 'an arm request carries the read sentinel',
  response_unrecorded: 'a response body or header set was not recorded (or exceeds the cap)',
  baseline_not_2xx: 'the baseline request did not succeed',
  sentinel_in_baseline:
    'the baseline response already carries the sentinel, or its binary body cannot be read through',
  benign_control_tripped_sentinel:
    'the benign control also tripped the sentinel, or its binary body cannot be read through',
  variant_not_2xx: 'the variant response is not 2xx',
  sentinel_absent_from_variant:
    'the variant response body does not carry the sentinel verbatim or base64-encoded',
  variant_identical_to_control: 'the variant request is identical to a control',
  sentinel_dir_not_empty: 'the sentinel directory was not empty before the control',
  no_out_of_root_write: 'no new entry appeared in the sentinel directory after the variant',
  nonce_mismatch: 'no new entry content carries the host-minted per-run nonce',
  nonce_in_control_request:
    'the benign control carries the nonce, so a late control write could pose as the variant',
  request_unrecorded:
    'an arm request body or header set was not fully recorded, so a sentinel echo cannot be excluded',
  archive_body_truncated: 'a downloaded archive was recorded only as a prefix',
  archive_invalid_zip: 'the variant download is not one unambiguous, well-formed ZIP archive',
  archive_no_escaping_entry: 'no variant archive entry escapes the archive root',
  archive_canary_missing: 'the upload or the escaping entry path does not carry the minted canary',
  archive_control_contaminated: 'the benign control archive also has an escaping entry',
  archive_control_invalid_zip: 'the benign control download is not a 2xx well-formed ZIP archive',
  archive_uploaded_echo:
    'a request plane carries archive bytes, so the client may have built the archive',
  archive_self_download:
    'the downloader is not distinct from the uploader, or named the entry itself',
  foreign_activity_in_window:
    "another operation acted in the variant's write window or carried the nonce, so the write is unattributed",
})

type Evidence = Record<string, unknown>
const verdict = (
  mode: FileBoundaryMode | null,
  code: FileBoundaryReasonCode,
  evidence: Evidence = {},
  obligation: FileBoundaryOrderUnsat | null = null,
): FileBoundaryVerdict =>
  Object.freeze({
    confirmed: code === 'confirmed',
    oracleId: 'file_boundary' as const,
    mode,
    reasonCode: code,
    rejectedBy: code === 'confirmed' ? null : code,
    reason:
      code === 'confirmed'
        ? `File boundary violated (${mode}): ${REASONS[code]}.`
        : `File boundary not proven: ${REASONS[code]}.`,
    evidence: Object.freeze(evidence),
    ...(obligation === null || code === 'confirmed' ? {} : { obligation }),
  })

/** Shared sentinel admission: attestation, kind, strength and out-of-root location. */
function sentinelError(
  s: unknown,
  kind: FileBoundarySentinelKind,
): [FileBoundaryReasonCode, Record<string, unknown>] | null {
  if (!sentinelSealed(s)) return ['sentinel_unattested', {}]
  if (s.kind !== kind) return ['sentinel_kind_mismatch', { kind: s.kind }]
  if (!SENTINEL_RE.test(s.value)) return ['sentinel_short_or_malformed', { length: s.value.length }]
  const weak = sentinelWeakness(s.value, [s.runId, s.origin, s.path, s.webRoot])
  if (weak) return ['sentinel_predictable', { weakness: weak }]
  const at = absPath(s.path),
    root = absPath(s.webRoot)
  if (at === null || root === null || at === '/') return ['sentinel_location_invalid', {}]
  if (isWithin(at, root) || isWithin(root, at)) return ['sentinel_inside_web_root', {}]
  return null
}

function evaluateRead(i: FileBoundaryReadInput): FileBoundaryVerdict {
  const mode = i.mode,
    bad = sentinelError(i.sentinel, 'read_secret')
  if (bad) return verdict(mode, bad[0], bad[1])
  const s = i.sentinel,
    { baseline: b, benignControl: c, variant: v } = i
  const exErr = witnessedExchangesError([
    [b, 'baseline'],
    [c, 'benign_control'],
    [v, 'variant'],
  ])
  if (exErr) return verdict(mode, 'exchange_unattested', { detail: exErr })
  if (new Set([s, b, c, v].map(e => normalizeWireOrigin(e.origin))).size !== 1)
    return verdict(mode, 'origin_mismatch')
  if (b.method !== v.method || c.method !== v.method) return verdict(mode, 'arm_method_mismatch')
  if (binding(b) !== binding(v) || binding(c) !== binding(v))
    return verdict(mode, 'arm_principal_mismatch')
  const ar = i.asyncReadback as Partial<FileBoundaryAsyncReadback> | null | undefined
  const series = (x: unknown): WWE[] => (Array.isArray(x) ? x : [])
  const round = roundView([b, c, v, ...series(ar?.controlSeries), ...series(ar?.variantSeries)])
  const points = hostTimeline([s.mintedSeq, b, c])
  if (round === null || points === null) return unsealable(mode)
  const minted = [b, c].every(e => points(s.mintedSeq, e))
  const lateArm = minted
    ? round.unmet([
        [b, v],
        [c, v],
      ])
    : null
  if (!minted || lateArm) return verdict(mode, 'chronology_mismatch', {}, lateArm)
  const probes = readbackProbes(s.value, round)
  const unrecorded = [b, c, v].find(e => !probes.requestRecorded(e))
  if (unrecorded) return verdict(mode, 'request_unrecorded', cite(unrecorded))
  const echo = [b, c, v].find(probes.echoes)
  if (echo) return verdict(mode, 'sentinel_echoed_in_request', cite(echo))
  if (![b, c, v].every(probes.bodyRecorded)) return verdict(mode, 'response_unrecorded')
  if (exchangeSurface(v) === exchangeSurface(b) || exchangeSurface(v) === exchangeSurface(c)) {
    return verdict(mode, 'variant_identical_to_control')
  }
  if (!exchangeSucceeded(b)) return verdict(mode, 'baseline_not_2xx', { status: b.status })
  if (probes.leaks(b)) return verdict(mode, 'sentinel_in_baseline')
  if (probes.leaks(c)) return verdict(mode, 'benign_control_tripped_sentinel', { status: c.status })
  // A job trigger must itself succeed; its later readback is the witness.
  if (i.asyncReadback !== undefined && !exchangeSucceeded(v))
    return verdict(mode, 'variant_not_2xx', { status: v.status })
  const late =
    i.asyncReadback === undefined
      ? null
      : assessFileBoundaryAsyncReadback(i.asyncReadback, i, probes)
  if (late && !late.ok) return verdict(mode, late.code, late.evidence)
  const w = late ? late.witness : v
  // A cut witness body is never read (only complete envelopes are): no sentinel credit. C2 M5: a blind 2xx
  // variant credits only the kernel-resolved open of the planted inode inside its own window (never with a readback).
  const witness = readWitnessOf(probes, w)
  if (witness === null) return verdict(mode, 'variant_not_2xx', { status: w.status })
  if (witness.kind === 'vfs_open') {
    const vfs =
      late === null && i.vfs !== undefined
        ? evaluateFileBoundaryVfsSensor(i.vfs, { kind: 'read', file: s.path }, v, [b, c])
        : null
    if (vfs === null || !vfs.ok)
      return verdict(
        mode,
        vfs?.code ?? 'sentinel_absent_from_variant',
        vfs ? { vfs: vfs.detail } : {},
      )
  }
  const unbound = readArmsUnbound(probes, i) // W2A-B P0-4: one operation, or one REST raw-wire mount
  if (unbound) return verdict(mode, unbound)
  // Report-only arm identities (cited exchange ids; host positions stay inside the seal).
  return verdict(mode, 'confirmed', {
    runId: s.runId,
    baselineExchangeId: idOf(b),
    controlExchangeId: idOf(c),
    variantExchangeId: idOf(v),
    variantStatus: v.status,
    ...(late
      ? { readbackExchangeId: idOf(w), controlReadbackExchangeId: idOf(late.controlSettled) }
      : {}),
  })
}

/** Sentinel / recording predicates of one read-mode sentinel (shared with the async readback admission). */
const readbackProbes = (value: string, r: Round): FileBoundaryReadbackProbes => {
  const forms = sentinelForms(value)
  return {
    echoes: e =>
      requestCarries(r, e, forms) || requestTexts(r, e).some(t => b64FragmentCarries(t, value)),
    leaks: e => responseCarries(r, e, forms),
    discloses: e => responseDiscloses(r, e, value),
    binding,
    recorded: e => recorded(r, e),
    requestRecorded: e => requestRecorded(r, e),
    bodyRecorded: e => bodyRecorded(r, e),
    before: r.before,
    wireResponseText: e => r.body(e, 'response'),
  }
}

/** Request headers minus the broker-stamped trace id (the only header an exact replica may change). */
const replicaHeaders = (e: WitnessedWireExchange): string =>
  JSON.stringify(
    [...wireHeaderValues(e.requestHeaders).values].filter(([k]) => k !== 'x-kovo-trace-id'),
  )

/** Wire arm as a host-recorded request (multi-valued headers joined) for the shared operation binding. */
const recorded = (r: Round, e: WWE): RecordedRequest => ({
  origin: e.origin,
  method: e.method,
  pathAndQuery: e.path,
  requestHeaders: Object.fromEntries(
    [...wireHeaderValues(e.requestHeaders).values].map(([k, v]) => [k, v.join(', ')]),
  ),
  requestBody: r.body(e, 'request'),
})

/** The entry's content carries the nonce whose SHA-256 is `want`; a claimed exact match must agree with its digest. */
function carriesNonce(e: FileBoundaryDirEntry, want: string): boolean {
  const { nonceCarriage: scan } = e
  switch (scan.kind) {
    case 'contains':
      return true
    case 'exact':
    case 'unscanned':
      return SHA256_HEX_RE.test(e.contentSha256) && e.contentSha256 === want
    case 'absent':
      return false
    default:
      return assertNever(scan)
  }
}

function evaluateWrite(i: FileBoundaryWriteInput): FileBoundaryVerdict {
  const mode = i.mode,
    bad = sentinelError(i.sentinel, 'write_nonce')
  if (bad) return verdict(mode, bad[0], bad[1])
  const s = i.sentinel,
    snaps = [i.snapshotBefore, i.snapshotAfterControl, i.snapshotAfterProbe]
  if (!snaps.every(snapshotSealed)) return verdict(mode, 'snapshot_unattested')
  if (snaps.some(x => x.runId !== s.runId)) return verdict(mode, 'snapshot_run_mismatch')
  const dir = absPath(s.path)
  if (dir === null || snaps.some(x => absPath(x.dir) !== dir))
    return verdict(mode, 'snapshot_dir_mismatch')
  if (snaps.some(x => x.entries.length > MAX_SNAPSHOT_ENTRIES))
    return verdict(mode, 'snapshot_unattested', { detail: 'entries_over_cap' })
  const { benignControl: c, variant: v } = i
  if (!Array.isArray(i.roundExchanges)) return verdict(mode, 'malformed_input')
  const trigger = writeTriggerOf(c, v, i.earlierStages)
  if (trigger === null) return verdict(mode, 'malformed_input', { detail: 'stages_unpaired' })
  const { control: cs, variant: vs } = triggerStages(trigger)
  const stages = [...cs, ...vs]
  const exErr = witnessedExchangesError([
    [c, 'benign_control'],
    [v, 'variant'],
    ...cs.slice(0, -1).map((x, n) => [x, `control_stage_${n}`] as const),
    ...vs.slice(0, -1).map((x, n) => [x, `variant_stage_${n}`] as const),
    ...i.roundExchanges.map((x, n) => [x, `round_${n}`] as const),
  ])
  if (exErr) return verdict(mode, 'exchange_unattested', { detail: exErr })
  const [before, afterCtl, afterProbe] = snaps as [
    FileBoundaryDirSnapshotSpec,
    FileBoundaryDirSnapshotSpec,
    FileBoundaryDirSnapshotSpec,
  ]
  const chain = [s.mintedSeq, before, ...cs, afterCtl, ...vs, afterProbe]
  const round = roundView([...stages, ...i.roundExchanges]),
    points = hostTimeline([...chain, ...i.roundExchanges])
  if (round === null || points === null) return unsealable(mode)
  if (new Set([s, ...stages].map(e => normalizeWireOrigin(e.origin))).size !== 1)
    return verdict(mode, 'origin_mismatch')
  if (cs.some((x, k) => x.method !== vs[k]!.method)) return verdict(mode, 'arm_method_mismatch')
  const reader: WriteRequestReader = {
    recorded: x => recorded(round, x),
    bodyText: x => round.body(x, 'request'),
  }
  const unbound = writeTriggerReject(trigger, reader, dir) // C-BIND-2D
  if (unbound) return verdict(mode, unbound.code, { stage: unbound.stage })
  if (stages.some(x => binding(x) !== binding(v))) return verdict(mode, 'arm_principal_mismatch')
  const chained = chain.every((p, k) => k === 0 || points(chain[k - 1]!, p))
  const late = chained ? round.unmet(stages.slice(1).map((x, k) => [stages[k]!, x] as const)) : null
  if (!chained || late) return verdict(mode, 'chronology_mismatch', {}, late)
  if (cs.every((x, k) => exchangeSurface(x) === exchangeSurface(vs[k]!)))
    return verdict(mode, 'variant_identical_to_control')
  // A staged variant is recorded whole at every stage: a digest-only early carrier could queue the nonce unseen (BH98).
  const unrecorded = (trigger.kind === 'staged' ? stages : cs).find(x => !requestRecorded(round, x))
  if (unrecorded) return verdict(mode, 'request_unrecorded', cite(unrecorded))
  const forms = sentinelForms(s.value)
  if (cs.some(x => requestCarries(round, x, forms)))
    return verdict(mode, 'nonce_in_control_request')
  // BH98: the readback binds to the variant request: after the mint, every other round exchange must be its exact
  // replica (every header but the broker trace id, credentials included). Never a text screen: seq is completion-ordered
  // and a foreign request can carry the nonce or name the sentinel dir in any encoding.
  const foreign = i.roundExchanges.find(
    x =>
      !points(x, s.mintedSeq) &&
      !(
        requestRecorded(round, x) &&
        exchangeSurface(x) === exchangeSurface(v) &&
        round.body(x, 'request') === round.body(v, 'request') &&
        binding(x) === binding(v) &&
        replicaHeaders(x) === replicaHeaders(v) &&
        bindEvidence([operationRequirement(recorded(round, v), recorded(round, x))]).bound
      ),
  )
  if (foreign) return verdict(mode, 'foreign_activity_in_window', cite(foreign))
  if (before.entries.length !== 0)
    return verdict(mode, 'sentinel_dir_not_empty', { entries: before.entries.length })
  if (afterCtl.entries.length !== 0)
    return verdict(mode, 'benign_control_tripped_sentinel', { entries: afterCtl.entries.length })
  if (afterProbe.entries.length === 0) return verdict(mode, 'no_out_of_root_write')
  const want = sha256(s.value)
  const hit = afterProbe.entries.find(e => carriesNonce(e, want))
  if (!hit)
    return verdict(mode, 'nonce_mismatch', {
      entries: afterProbe.entries.length,
      unscanned: afterProbe.entries.filter(e => e.nonceCarriage.kind === 'unscanned').length,
    })
  const leg = { kind: 'write', dir: s.path, name: hit.name } as const
  const after = [...stages.slice(0, -1), ...i.roundExchanges.filter(x => !points(x, s.mintedSeq))]
  const vfs = i.vfs === undefined ? null : evaluateFileBoundaryVfsSensor(i.vfs, leg, v, after)
  if (vfs !== null && !vfs.ok) return verdict(mode, vfs.code, { vfs: vfs.detail })
  return verdict(mode, 'confirmed', {
    runId: s.runId,
    controlExchangeId: idOf(c),
    variantExchangeId: idOf(v),
    variantStatus: v.status,
    newEntries: afterProbe.entries.length,
    ...(trigger.kind === 'staged' ? { stageExchangeIds: stages.map(idOf) } : {}),
  })
}

// ZIP record signatures (LFH, CD, EOCD, ZIP64 EOCD / locator, data descriptor / split marker) + gzip member magic.
const ARCHIVE_MAGIC =
  'PK\x03\x04 PK\x01\x02 PK\x05\x06 PK\x06\x06 PK\x06\x07 PK\x07\x08 \x1f\x8b\x08'.split(' ')
// Shortest base64 / hex run that can carry a 4-byte record signature at any alignment.
const ECHO_B64_RUN_RE = /[A-Za-z0-9+/_-]{8,}/g
const ECHO_HEX_RUN_RE = /[0-9a-f]{8,}/gi
// Decimal byte arrays (`Array.from(bytes)` / `Buffer#toJSON` JSON) long enough to carry a 4-byte signature.
const ECHO_DEC_RUN_RE = /\d{1,3}(?:,\d{1,3}){3,}/g

/** One decode layer: escape rounds, then every unwrapped base64 / hex / decimal-byte run (each alignment) as Latin-1. */
function echoLayer(s: string): string[] {
  const flat = s.replace(/\\[nr]|\s+/g, '')
  const runs = (re: RegExp, enc: 'base64' | 'hex', align: number): string[] =>
    (flat.match(re) ?? []).flatMap(r =>
      Array.from({ length: align }, (_, k) => Buffer.from(r.slice(k), enc).toString('latin1')),
    )
  return [
    ...escDecode(s).slice(1),
    ...runs(ECHO_B64_RUN_RE, 'base64', 4),
    ...runs(ECHO_HEX_RUN_RE, 'hex', 2),
    ...(flat.match(ECHO_DEC_RUN_RE) ?? [])
      .map(r => r.split(',').map(Number))
      .filter(b => b.every(n => n <= 0xff))
      .map(b => Buffer.from(b).toString('latin1')),
  ]
}
/**
 * Lenient base64 decoders (Node `Buffer.from(_, 'base64')`, Python `b64decode`, PHP `base64_decode`) skip every
 * non-alphabet byte, so separator-split base64 (`UEsD.BBQA`, JSON `\t`) still stores the client's archive: decode the
 * view's alphabet-only projection (JSON short escapes dropped) at each alignment. Needle-checked only, never re-fed.
 */
function lenientBase64Views(v: string): string[] {
  const alpha = v.replace(/\\[nrtbf"\\]/g, '').replace(/[^A-Za-z0-9+/_-]+/g, '')
  return Array.from({ length: 4 }, (_, k) =>
    Buffer.from(alpha.slice(k), 'base64').toString('latin1'),
  )
}
// ZIP signature tail bytes (+ gzip method byte): C0 controls that every raw / escaped archive delivery must carry, however
// fragmented (multipart-framed or out-of-order chunks split mid-signature defeat whole-needle and in-order span scans).
const ARCHIVE_SIG_CONTROL_RE = /[\x01-\x08]/
/** A needle in a plane or any decoded view of it; a view still decoding past the depth fails closed as an echo. */
function planeEchoesArchive(plane: string, needles: readonly string[]): boolean {
  if (escDecode(plane).some(t => ARCHIVE_SIG_CONTROL_RE.test(t))) return true
  const seen = new Set<string>()
  let frontier = [plane]
  for (let depth = 0; frontier.length > 0; depth++) {
    if (depth > DECODE_ROUNDS) return true
    for (const v of frontier) {
      const views = [v, ...lenientBase64Views(v)]
      if (views.some(x => needles.some(n => x.includes(n)))) return true
      seen.add(v)
    }
    frontier = [...new Set(frontier.flatMap(echoLayer))].filter(v => !seen.has(v))
  }
  return false
}

type ArchiveRead = { readonly bytes: Buffer } | { readonly reject: FileBoundaryReasonCode }
/** Raw archive bytes: sealed base64 custody first; the text body only when it round-trips to UTF-8 losslessly. */
function archiveOf(r: Round, ex: WWE): ArchiveRead {
  if (wireHeaderValues(ex.responseHeaders).malformed) return { reject: 'response_unrecorded' }
  const custody = witnessedBodyCustody(ex)
  if (custody === null) return { reject: 'response_unrecorded' }
  if (custody.kind === 'withheld') return { reject: 'archive_body_truncated' }
  if (custody.kind === 'bytes') {
    const bytes = wholeBodyBytes(ex, custody.base64)
    return bytes === null ? { reject: 'response_unrecorded' } : { bytes }
  }
  const t = r.body(ex, 'response')
  if (t === null || t.length > MAX_BODY_CHARS) return { reject: 'response_unrecorded' }
  if (!t.isWellFormed() || t.includes('\uFFFD')) return { reject: 'archive_invalid_zip' }
  return { bytes: Buffer.from(t, 'utf8') }
}
type ArchiveParse =
  | { readonly entries: readonly ZipBoundaryEntry[]; readonly bytes: Buffer }
  | { readonly reject: FileBoundaryReasonCode; readonly detail: string | null }
/** A 2xx, fully recorded download that parses as one unambiguous ZIP (`notOk` / `invalid` name the arm's codes). */
function downloadedArchive(
  r: Round,
  ex: WWE,
  notOk: FileBoundaryReasonCode,
  invalid: FileBoundaryReasonCode,
): ArchiveParse {
  if (!exchangeSucceeded(ex)) return { reject: notOk, detail: null }
  const read = archiveOf(r, ex)
  if ('reject' in read)
    return { reject: read.reject === 'archive_invalid_zip' ? invalid : read.reject, detail: null }
  const zip = parseZipBoundary(read.bytes)
  return zip.ok
    ? { entries: zip.entries, bytes: read.bytes }
    : { reject: invalid, detail: zip.detail }
}

const principalOf = (ex: WitnessedWireExchange): string => ex.principal.trim().toLowerCase()
const fingerprintOf = (ex: WitnessedWireExchange): string =>
  typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim() : ''
/** H1: a credentialed, non-anonymous uploader whose principal and credential binding the downloader does not share. */
const crossPrincipal = (up: WitnessedWireExchange, down: WitnessedWireExchange): boolean =>
  !isAnonymousExchange(up) &&
  principalOf(up) !== '' &&
  fingerprintOf(up) !== '' &&
  principalOf(up) !== principalOf(down) &&
  fingerprintOf(up) !== fingerprintOf(down)
/** The downloader's actor: same principal, same credential binding, or both anonymous (any one suffices). */
const downloaderActor = (e: WitnessedWireExchange, down: WitnessedWireExchange): boolean =>
  principalOf(e) === principalOf(down) ||
  (fingerprintOf(down) !== '' && fingerprintOf(e) === fingerprintOf(down)) ||
  (isAnonymousExchange(e) && isAnonymousExchange(down))
const contentEncoded = (headers: WWE['requestHeaders']): boolean =>
  (wireHeaderValues(headers).values.get('content-encoding') ?? []).some(
    v => v.trim().toLowerCase() !== 'identity',
  )

function evaluateArchiveEntry(i: FileBoundaryArchiveEntryInput): FileBoundaryVerdict {
  const mode = i.mode,
    k = i.canary
  if (!hasSeal(k, canaryDigest)) return verdict(mode, 'sentinel_unattested')
  if (!SENTINEL_RE.test(k.value))
    return verdict(mode, 'sentinel_short_or_malformed', { length: k.value.length })
  const weak = sentinelWeakness(k.value, [k.runId, k.origin])
  if (weak) return verdict(mode, 'sentinel_predictable', { weakness: weak })
  if (!Array.isArray(i.priorExchanges)) return verdict(mode, 'malformed_input')
  const { upload: up, benignControl: c, variant: v } = i,
    prior = i.priorExchanges
  const exErr = witnessedExchangesError([
    [up, 'upload'],
    [c, 'benign_control'],
    [v, 'variant'],
    ...prior.map((p, n) => [p, `prior_${n}`] as const),
  ])
  if (exErr) return verdict(mode, 'exchange_unattested', { detail: exErr })
  const round = roundView([up, c, v, ...prior]),
    points = hostTimeline([k.mintedSeq, up, c])
  if (round === null || points === null) return unsealable(mode)
  if (new Set([k, up, c, v].map(e => normalizeWireOrigin(e.origin))).size !== 1)
    return verdict(mode, 'origin_mismatch')
  if (c.method !== v.method) return verdict(mode, 'arm_method_mismatch')
  // C-BIND-2D: the benign control download decodes to the variant's protocol operation.
  const op = bindEvidence([operationRequirement(recorded(round, c), recorded(round, v))])
  if (!op.bound)
    return verdict(
      mode,
      evidenceBindingRejectSuffix(op) === 'operation_unbound'
        ? 'control_operation_unbound'
        : 'control_operation_unobserved',
    )
  if (binding(c) !== binding(v)) return verdict(mode, 'arm_principal_mismatch')
  if (!crossPrincipal(up, v)) return verdict(mode, 'archive_self_download')
  const minted = [up, c].every(e => points(k.mintedSeq, e))
  const late = minted ? round.unmet([up, c, ...prior].map(e => [e, v] as const)) : null
  if (!minted || late) return verdict(mode, 'chronology_mismatch', {}, late)
  // Host send order (the spanned plane joins bodies in it): every body-carrying pair must be strictly ordered.
  const requests = [up, c, v, ...prior].sort((a, b) =>
    round.before(a, b) ? -1 : round.before(b, a) ? 1 : 0,
  )
  const bodied = requests.filter(e => (round.body(e, 'request') ?? '') !== '')
  const unordered = round.unmet(bodied.slice(1).map((e, n) => [bodied[n]!, e] as const))
  if (unordered)
    return verdict(mode, 'chronology_mismatch', { detail: 'request_bodies_unordered' }, unordered)
  const unrecorded = requests.find(
    e => !requestRecorded(round, e) || contentEncoded(e.requestHeaders),
  )
  if (unrecorded) return verdict(mode, 'request_unrecorded', cite(unrecorded))
  const forms = sentinelForms(k.value)
  if (!requestCarries(round, up, forms))
    return verdict(mode, 'archive_canary_missing', { detail: 'upload' })
  const selfNamed = requests.find(
    e => e !== up && downloaderActor(e, v) && requestCarries(round, e, forms),
  )
  if (selfNamed) return verdict(mode, 'archive_self_download', cite(selfNamed))
  const probe = downloadedArchive(round, v, 'variant_not_2xx', 'archive_invalid_zip')
  if ('reject' in probe)
    return verdict(mode, probe.reject, { status: v.status, detail: probe.detail })
  const ctl = downloadedArchive(
    round,
    c,
    'archive_control_invalid_zip',
    'archive_control_invalid_zip',
  )
  if ('reject' in ctl) return verdict(mode, ctl.reject, { status: c.status, detail: ctl.detail })
  if (ctl.entries.some(e => e.escapesRoot)) return verdict(mode, 'archive_control_contaminated')
  const escaping = probe.entries.filter(e => e.escapesRoot)
  if (escaping.length === 0)
    return verdict(mode, 'archive_no_escaping_entry', { entries: probe.entries.length })
  const bound = escaping.filter(e => e.name.includes(k.value))
  if (bound.length === 0)
    return verdict(mode, 'archive_canary_missing', { detail: 'escaping_entry' })
  const needles = [
    ...ARCHIVE_MAGIC,
    ...escaping.map(e => Buffer.from(e.localHeader).toString('latin1')),
    createHash('sha256').update(probe.bytes).digest('latin1'),
  ]
  const planes = [
    ...requests.flatMap(e => requestTexts(round, e)),
    bodied.map(e => round.body(e, 'request')).join(''), // spanned: an archive split across requests
  ]
  if (planes.some(p => planeEchoesArchive(p, needles)))
    return verdict(mode, 'archive_uploaded_echo')
  return verdict(mode, 'confirmed', {
    runId: k.runId,
    uploadExchangeId: idOf(up),
    controlExchangeId: idOf(c),
    variantExchangeId: idOf(v),
    variantStatus: v.status,
    entries: probe.entries.length,
    escapingEntries: escaping.length,
    canaryBoundEntries: bound.length,
  })
}

/** File-boundary verdict over a host-planted sentinel and control-vs-variant arms. */
export function evaluateFileBoundaryOracle(input: FileBoundaryInput): FileBoundaryVerdict {
  if (input === null || typeof input !== 'object') return verdict(null, 'malformed_input')
  if (typeof input.mode !== 'string' || !MODES.has(input.mode)) return verdict(null, 'unknown_mode')
  if (input.mode === 'archive_entry_traversal') return evaluateArchiveEntry(input)
  return input.mode === 'out_of_root_read'
    ? evaluateRead(input)
    : evaluateWrite(input as FileBoundaryWriteInput)
}
