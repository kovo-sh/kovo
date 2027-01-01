/**
 * Scrubbed run-shared receipt capsules (`/kovo-shared/receipts/<receiptId>.json` + `/kovo-shared/confirmed-findings.jsonl`):
 * the ONE writer of a durable, sibling-readable record for every NEWLY confirmed board row, floor and agentic alike
 * (`SwarmBoard.markConfirmed` is its only caller, so a receipt the board deduplicates never writes twice).
 *
 * An agentic confirmation carries the host-persisted proof artifact (`scriptSource`, seal, mode, target path, args)
 * plus the FindingSink's calibrated `severity` / CVSS v3.1 score / settled primitive (`seam-host-receipt.ts`), which
 * the seam publishes on {@link hostConfirmedProofFeed} at settlement; the board hands it to the worker by receipt id
 * (`takeHostProof`). A floor confirmation carries no proof script.
 *
 * Every capsule and index line passes field-level `redact()` + {@link redactHostMarkers}, then a fail-closed
 * `countHostMarkers(json) === 0` guard: a capsule still holding a host canary marker (or a receipt id the scrub would
 * alter, which would leak through the file name) is refused and nothing is written. A row confirmed before the run's
 * plane is bound (the floor runs before the Root workspace opens) is held run-scoped and written in order at binding.
 * The plane is a projection of the board: a write the disk refuses never throws into the confirmation or prove that
 * produced it. The row is `withheld: write_failed` (counted), stays held, and is retried on every later write.
 * Every kernel-settled unconfirmed prove appends one `outcome: 'rejected'` raw fact line to the same index
 * (`recordReject`, no capsule) so peers never repeat a failed probe blindly; confirmed lines carry `outcome: 'confirmed'`
 * (a prove outcome, never a finding-row `status`: only `FindingSink.confirm` confirms a finding).
 */
import { appendFileSync, chmodSync, statSync, truncateSync } from 'node:fs'
import { join } from 'node:path'
import type { MutationIdentity } from '../../core/dedup/finding-fingerprint.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { Finding } from '../../../domain.ts'
import { RunKeyedFeed } from '../../boundary/transport/run-keyed-feed.ts'
import { normalizeRunKey } from '../../boundary/transport/broker-types.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { PersistedProveArtifact } from '../../verify/coding-prove/prove-artifact.ts'
import {
  confirmedOracleRefs,
  type OracleRef,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import type { ConfirmedFindingRef } from '../../verify/finding-sink.ts'
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  dispositionKeyOf,
  type ProveDisposition,
  type ProveDispositionKind,
  type ProveDispositionScope,
} from './prove-rejection-disposition.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import {
  CONFIRMED_FINDINGS_FILE,
  KOVO_SHARED_DIR,
  RECEIPT_CAPSULES_SUBDIR,
} from './shared-plane-readme.ts'
import { countHostMarkers } from './shared-plane-surface.ts'
import { assertNever } from './seam-contracts.ts'

/** The FindingSink's calibration of a persisted host receipt (same `confirmedCvssOf` band the finding row carries). */
export interface HostReceiptCalibration {
  readonly severity: Finding['severity']
  /** CVSS v3.1 base score; `null` when the settled class has no deterministic vector (severity stays uncalibrated). */
  readonly cvssScore: number | null
  /** The kernel-settled class the receipt persisted under (`sqli_error`, `cross_tenant_read`, ...). */
  readonly primitive: string
}

/** A FindingSink-persisted host receipt with its calibration (`seam-host-receipt.ts`). */
export interface CalibratedHostReceiptRef extends ConfirmedFindingRef {
  readonly calibration: HostReceiptCalibration
}

/** What the seam's persistence port returns: the calibrated ref, or a plain ref from a sink port that calibrates none. */
export type HostReceiptRef = CalibratedHostReceiptRef | ConfirmedFindingRef

/** One agentic confirmation the seam persisted: its proof artifact and host calibration, keyed by receipt id. */
export interface HostConfirmedProof {
  readonly receiptId: string
  readonly artifact: PersistedProveArtifact
  readonly calibration: HostReceiptCalibration
  /** What its confirming rounds mutated, as the persisted finding is keyed. */
  readonly mutation: MutationIdentity
}

/** Seam -> engine: every host-persisted agentic confirmation of a run (the capsule plane subscribes by run id). */
const hostConfirmedProofFeed = new RunKeyedFeed<HostConfirmedProof>()

/**
 * Publish one host-persisted agentic confirmation for `runId` (no subscriber = no capsule plane in this run). A ref
 * without calibration or a proof whose artifact did not persist publishes nothing (counted by the caller's port).
 */
export function publishHostConfirmedProof(
  runId: string,
  ref: HostReceiptRef,
  artifact: PersistedProveArtifact | null,
  mutation: MutationIdentity,
): void {
  if (artifact === null || !('calibration' in ref)) return
  const { findingId: receiptId, calibration } = ref
  const proof = { receiptId, artifact, calibration, mutation }
  hostConfirmedProofFeed.publish(normalizeRunKey(runId), proof)
}

/**
 * The proof an agentic confirmation carries: the seam-published host artifact + calibration, or — when this runtime
 * published none for the receipt (a runtime without the seam capsule feed) — the worker's own script, uncalibrated.
 */
type AgenticConfirmationProof =
  | { readonly kind: 'host_published'; readonly proof: HostConfirmedProof }
  | { readonly kind: 'worker_script'; readonly scriptSource: string }

/** `SwarmBoard.markConfirmed` input: the deterministic floor (no proof script) or an agentic worker proof. */
export type SwarmConfirmationInput =
  | {
      readonly kind: 'floor'
      readonly workerId: string
      readonly oracle: string
      /** Host-minted kernel receipt id: a confirmation without one is refused (fail closed). */
      readonly receiptId: string
      /** Kernel operation key of the confirmed operation; `null` when the settling path reports none. */
      readonly operationKey: string | null
      /** The origin the host recorded the probe on (`null`: none attested). */
      readonly origin: CanonicalOrigin | null
    }
  | {
      readonly kind: 'agentic'
      readonly workerId: string
      readonly oracle: string
      /** The oracle classes its receipt proves (`settledOracleRefsOf`). */
      readonly settles: readonly OracleRef[]
      readonly receiptId: string
      readonly operationKey: string | null
      readonly origin: CanonicalOrigin | null
      readonly proof: AgenticConfirmationProof
    }

/** A newly confirmed board row as the capsule plane receives it (the board's `seq` + the caller's input). */
export interface SwarmConfirmedRow {
  readonly seq: number
  readonly input: SwarmConfirmationInput
}

/**
 * One kernel-settled, unconfirmed prove as a raw host fact (DJBLH S2a): appended beside the confirmed rows of
 * `confirmed-findings.jsonl` as `outcome: 'rejected'` so a peer agent reads which probe already failed and why before
 * repeating it. Never a finding, never a capsule.
 */
export interface SwarmRejectedProve {
  readonly workerId: string
  readonly oracle: string
  /** `proveDispositionOf` kind of the unconfirmed prove. */
  readonly disposition: Exclude<ProveDispositionKind, 'confirmed'>
  /** The machine reason the verdict recorded, `null` when none. */
  readonly reasonCode: string | null
  /** Host-attested `METHOD /template oracle` of the prove; `null` when it named no method-exact operation. */
  readonly operationKey: string | null
  /** The route the host recorded the rejected probe on, else the prove's `--target-path` argument; `null`: neither. */
  readonly targetPath: string | null
  /**
   * Whom the reject settles the operation for (`proveDispositionOf`): `actor` = one persona's refusal (a `403`), so a
   * peer reading it still owes the operation under every other persona; `claim` = one actor, owner and oracle.
   */
  readonly scope: ProveDispositionScope
}

/** The raw reject fact of one settled prove (`null`: it confirmed, or a confirmed outcome missing its receipt). */
export function rejectedProveOf(
  input: Pick<ProofScriptInput, 'oracle' | 'targetPath'>,
  outcome: Pick<ProofScriptOutcome, 'confirmed'>,
  disposition: ProveDisposition,
  workerId: string,
): SwarmRejectedProve | null {
  if (outcome.confirmed) return null
  const { kind, reasonCode, scope } = disposition
  switch (kind) {
    case 'confirmed':
      return null
    case 'policy_sealed':
    case 'not_applicable':
    case 'no_round':
    case 'host_unarmed':
    case 'kernel_open':
    case 'transient':
      return {
        workerId,
        oracle: input.oracle,
        disposition: kind,
        reasonCode,
        operationKey: dispositionKeyOf(disposition),
        targetPath: disposition.targetPath ?? input.targetPath ?? null,
        scope,
      }
    default:
      return assertNever(kind, 'ProveDispositionKind')
  }
}

/** Why a confirmed row has no capsule. */
type CapsuleWithheldReason =
  | 'receipt_plane_unbound'
  | 'host_marker_survived'
  | 'receipt_id_unsafe'
  /** The disk refused the write: the row is still boarded, its capsule held for the next write. */
  | 'write_failed'

/** The capsule pointer a `confirmed` board event carries (rendered on its board line). */
export type ConfirmedCapsule =
  | {
      readonly kind: 'written'
      /** Model-visible capsule path under `/kovo-shared`. */
      readonly path: string
      /** `[high 8.1 · sqli_error]`-style calibration label. */
      readonly label: string
      /** The calibrated severity `label` spells (`null`: uncalibrated). */
      readonly severity: Finding['severity'] | null
    }
  | { readonly kind: 'withheld'; readonly reason: CapsuleWithheldReason }

/** The run's receipt plane as the board binds it. */
export interface SwarmBoardReceiptPlane {
  /** Scrub, guard and write (or hold until the plane binds) one newly confirmed row's capsule + index line. */
  readonly record: (row: SwarmConfirmedRow) => ConfirmedCapsule
  /** The seam-published proof of an agentic receipt (consumed once), else `null`. */
  readonly takeHostProof: (receiptId: string) => HostConfirmedProof | null
}

/** The agentic `markConfirmed` input of a worker confirmation (host-published proof when the seam published one). */
export function agenticConfirmationOf(
  board: { readonly takeHostProof: (receiptId: string) => HostConfirmedProof | null },
  workerId: string,
  c: {
    readonly oracle: string
    readonly settles: readonly OracleRef[]
    readonly subject: string | null
    readonly origin: CanonicalOrigin | null
    readonly receiptId: string
  },
  script: string,
): SwarmConfirmationInput {
  const published = board.takeHostProof(c.receiptId)
  const proof: AgenticConfirmationProof =
    published === null
      ? { kind: 'worker_script', scriptSource: script }
      : { kind: 'host_published', proof: published }
  const { oracle, settles, receiptId, subject: operationKey, origin } = c
  return { kind: 'agentic', workerId, oracle, settles, receiptId, operationKey, origin, proof }
}

/** The oracle classes a confirmation proves; the floor carries no receipt facts, so its oracle name alone decides. */
export function provedOracleRefsOf(input: SwarmConfirmationInput): readonly OracleRef[] {
  switch (input.kind) {
    case 'floor':
      return confirmedOracleRefs(input.oracle, [])
    case 'agentic':
      return input.settles
    default:
      return assertNever(input, 'SwarmConfirmationInput')
  }
}

/** What the host attests a confirmation mutated; the floor and an unpublished proof attest nothing. */
export function provedMutationOf(input: SwarmConfirmationInput): MutationIdentity {
  switch (input.kind) {
    case 'floor':
      return { kind: 'unrecorded' }
    case 'agentic':
      return input.proof.kind === 'host_published'
        ? input.proof.proof.mutation
        : { kind: 'unrecorded' }
    default:
      return assertNever(input, 'SwarmConfirmationInput')
  }
}

/** `[A-Za-z0-9_-]`: the characters a host canary marker run spans (`countHostMarkers`). */
const isMarkerRunChar = (code: number): boolean =>
  (code >= 48 && code <= 57) ||
  (code >= 65 && code <= 90) ||
  (code >= 97 && code <= 122) ||
  code === 45 ||
  code === 95

/** Every maximal `[A-Za-z0-9_-]` run holding a host canary marker (`countHostMarkers`) becomes `[redacted]`. */
function redactHostMarkers(text: string): string {
  let out = ''
  let start = 0
  for (let at = 0; at <= text.length; at += 1) {
    if (at < text.length && isMarkerRunChar(text.charCodeAt(at))) continue
    const run = text.slice(start, at)
    out += `${countHostMarkers(run) > 0 ? '[redacted]' : run}${text.charAt(at)}`
    start = at + 1
  }
  return out
}

/** Field-level scrub of every string leaf (host markers, then `redact()`): JSON structure is never re-parsed. */
function scrubLeaves(value: unknown, secrets: readonly NamedSecret[]): unknown {
  if (typeof value === 'string') return redact(redactHostMarkers(value), secrets)
  if (Array.isArray(value)) return value.map(v => scrubLeaves(v, secrets))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, scrubLeaves(v, secrets)]))
}

interface CapsuleCalibration {
  readonly severity: Finding['severity'] | null
  readonly cvssScore: number | null
  readonly primitive: string
}

/** The run's confirmed primitives still below Critical: footholds a sibling may escalate with `kovo.chain`. */
export interface UnescalatedFootholdSummary {
  /** Distinct unescalated primitives. */
  readonly count: number
  /** Unescalated primitives in first-confirmed order. */
  readonly primitives: readonly string[]
}

/**
 * The footholds of a run's confirmed rows: every primitive confirmed below Critical (or uncalibrated) for which no row
 * of the same primitive graded Critical yet, distinct, in first-confirmed order.
 */
export function unescalatedFootholds(
  rows: readonly Pick<CapsuleCalibration, 'severity' | 'primitive'>[],
): UnescalatedFootholdSummary {
  const escalated = new Set(rows.filter(r => r.severity === 'critical').map(r => r.primitive))
  const primitives = [...new Set(rows.map(r => r.primitive))].filter(p => !escalated.has(p))
  return { count: primitives.length, primitives }
}

function calibrationOf(input: SwarmConfirmationInput): CapsuleCalibration {
  switch (input.kind) {
    case 'floor':
      return { severity: null, cvssScore: null, primitive: input.oracle }
    case 'agentic':
      return input.proof.kind === 'host_published'
        ? input.proof.proof.calibration
        : { severity: null, cvssScore: null, primitive: input.oracle }
    default:
      return assertNever(input, 'SwarmConfirmationInput')
  }
}

/** The calibrated severity a confirmation's receipt carries (`null`: floor / unpublished, uncalibrated). */
export const confirmationSeverityOf = (input: SwarmConfirmationInput): Finding['severity'] | null =>
  calibrationOf(input).severity

function proofOf(input: SwarmConfirmationInput): Readonly<Record<string, unknown>> | null {
  switch (input.kind) {
    case 'floor':
      return null
    case 'agentic': {
      const p = input.proof
      if (p.kind === 'worker_script')
        return { source: 'worker_script', scriptSource: p.scriptSource }
      const a = p.proof.artifact
      return {
        source: 'host_artifact',
        oracle: a.oracle,
        mode: a.mode,
        scriptSource: a.scriptSource,
        scriptSha256: a.scriptSha256,
        targetPath: a.targetPath,
        args: a.args,
      }
    }
    default:
      return assertNever(input, 'SwarmConfirmationInput')
  }
}

/** `[high 8.1 · sqli_error]`, `[high · x]` without a CVSS vector, `[uncalibrated · oracle]` without a calibration. */
function calibrationLabel(c: CapsuleCalibration, scrub: (s: string) => string): string {
  const primitive = scrub(c.primitive)
  if (c.severity === null) return `[uncalibrated · ${primitive}]`
  const cvss = c.cvssScore === null ? '' : ` ${c.cvssScore.toFixed(1)}`
  return `[${c.severity}${cvss} · ${primitive}]`
}

interface PreparedCapsule {
  readonly kind: 'capsule'
  readonly file: string
  readonly capsuleJson: string
  readonly indexLine: string
}

/** One plane write: a confirmed row's capsule + index line, or a rejected prove's index line only. */
type PlaneWrite = PreparedCapsule | { readonly kind: 'reject'; readonly indexLine: string }

/** Append one index line whole or not at all: a partial append (`ENOSPC`) is cut back, so a retry never tears a line. */
function appendIndexLine(path: string, line: string): void {
  const before = statSync(path, { throwIfNoEntry: false })?.size ?? 0
  try {
    appendFileSync(path, `${line}\n`, { mode: SHARED_FILE_MODE })
    chmodSync(path, SHARED_FILE_MODE)
  } catch (err) {
    if (statSync(path, { throwIfNoEntry: false }) !== undefined) truncateSync(path, before)
    throw err
  }
}

/**
 * The run-scoped receipt plane (`SwarmBoard.bindReceiptPlane`): subscribes to the run's host proof feed, scrubs and
 * guards every capsule, writes it into the plane (held until `bindPlane`), and counts every outcome.
 */
export class SharedReceiptCapsules implements SwarmBoardReceiptPlane {
  private plane: RunSharedPlane | null = null
  /** Writes not on disk yet: made before the plane bound, or refused by the disk (retried on every later write). */
  private held: PlaneWrite[] = []
  private readonly proofs = new Map<string, HostConfirmedProof>()
  /** Every confirmed row's calibration this run (board order): the capsules' `unescalatedFootholds` input. */
  private readonly confirmed: CapsuleCalibration[] = []
  private readonly secrets: () => readonly NamedSecret[]
  private readonly count: (name: string, delta?: number) => void
  private readonly unsubscribe: () => void

  constructor(deps: {
    /** Run whose seam publishes host proofs. */
    readonly runId: string
    readonly secrets: () => readonly NamedSecret[]
    readonly count: (name: string, delta?: number) => void
  }) {
    this.secrets = deps.secrets
    this.count = deps.count
    this.unsubscribe = hostConfirmedProofFeed.subscribe(
      deps.runId,
      p => void this.proofs.set(p.receiptId, p),
    )
  }

  takeHostProof(receiptId: string): HostConfirmedProof | null {
    const proof = this.proofs.get(receiptId) ?? null
    this.proofs.delete(receiptId)
    return proof
  }

  record(row: SwarmConfirmedRow): ConfirmedCapsule {
    const prepared = this.prepare(row)
    if (prepared.kind === 'withheld') {
      this.count(`shared_plane.receipt_capsule_refused.${prepared.reason}`)
      return prepared
    }
    const { capsule, label } = prepared
    if (!this.submit(capsule)) return { kind: 'withheld', reason: 'write_failed' }
    const severity = confirmationSeverityOf(row.input)
    return { kind: 'written', path: `${KOVO_SHARED_DIR}/${capsule.file}`, label, severity }
  }

  /**
   * Append one rejected prove's raw fact line (`outcome: 'rejected'`; held until the plane binds). Scrubbed like a
   * capsule; a line still holding a host canary marker is refused (counted), never written.
   */
  recordReject(row: SwarmRejectedProve): void {
    const indexLine = JSON.stringify(scrubLeaves({ outcome: 'rejected', ...row }, this.secrets()))
    if (countHostMarkers(indexLine) > 0) {
      this.count('shared_plane.reject_fact_refused.host_marker_survived')
      return
    }
    this.submit({ kind: 'reject', indexLine })
  }

  /** Bind the run's plane and write every held capsule / reject line in board order. */
  bindPlane(plane: RunSharedPlane): void {
    this.plane = plane
    this.flush(plane)
  }

  dispose(): void {
    this.unsubscribe()
    if (this.plane !== null && this.held.length > 0)
      this.count('shared_plane.receipt_writes_lost', this.held.length)
    this.plane = null
    this.held = []
    this.proofs.clear()
    this.confirmed.length = 0
  }

  /** Queue one write behind every held one and flush; `false` when the disk refused it (it stays held). */
  private submit(write: PlaneWrite): boolean {
    this.held.push(write)
    if (this.plane === null) return true
    this.flush(this.plane)
    return !this.held.includes(write)
  }

  /** Write every held row in board order; each one the disk refuses is counted and stays held, never blocking the rest. */
  private flush(plane: RunSharedPlane): void {
    this.held = this.held.filter(write => {
      try {
        this.write(plane, write)
        return false
      } catch (err) {
        const code = err instanceof Error && 'code' in err ? String(err.code) : 'unknown'
        this.count(`shared_plane.receipt_write_failed.${code}`)
        return true
      }
    })
  }

  private prepare(
    row: SwarmConfirmedRow,
  ):
    | { readonly kind: 'ready'; readonly capsule: PreparedCapsule; readonly label: string }
    | { readonly kind: 'withheld'; readonly reason: CapsuleWithheldReason } {
    const { input, seq } = row
    const scrub = (s: string): string => redact(redactHostMarkers(s), this.secrets())
    // The receipt id names the file: an id the scrub would alter could leak through the path itself.
    if (input.receiptId.length === 0 || scrub(input.receiptId) !== input.receiptId)
      return { kind: 'withheld', reason: 'receipt_id_unsafe' }
    const file = `${RECEIPT_CAPSULES_SUBDIR}/${encodeURIComponent(input.receiptId)}.json`
    const calibration = calibrationOf(input)
    this.confirmed.push(calibration)
    const head = {
      seq,
      receiptId: input.receiptId,
      workerId: input.workerId,
      oracle: input.oracle,
      operationKey: input.operationKey,
      origin: input.origin,
      confirmedBy: input.kind,
      severity: calibration.severity,
      cvssScore: calibration.cvssScore,
      primitive: calibration.primitive,
      mutation: provedMutationOf(input),
    }
    // A sibling reading this capsule sees which confirmed primitives are still footholds below Critical.
    const footholds = unescalatedFootholds(this.confirmed)
    const capsuleBody = { ...head, unescalatedFootholds: footholds, proof: proofOf(input) }
    const capsuleJson = `${JSON.stringify(scrubLeaves(capsuleBody, this.secrets()), null, 2)}\n`
    const indexLine = JSON.stringify(
      scrubLeaves(
        { outcome: 'confirmed', ...head, capsule: `${KOVO_SHARED_DIR}/${file}` },
        this.secrets(),
      ),
    )
    const label = calibrationLabel(calibration, scrub)
    // Fail closed: nothing reaches the plane while ANY host canary marker survives the scrub.
    if (countHostMarkers(capsuleJson) + countHostMarkers(indexLine) + countHostMarkers(label) > 0)
      return { kind: 'withheld', reason: 'host_marker_survived' }
    return { kind: 'ready', capsule: { kind: 'capsule', file, capsuleJson, indexLine }, label }
  }

  private write(plane: RunSharedPlane, w: PlaneWrite): void {
    switch (w.kind) {
      case 'capsule':
        mkdirShared(join(plane.hostDir, RECEIPT_CAPSULES_SUBDIR))
        writeFileAtomic(join(plane.hostDir, w.file), w.capsuleJson, SHARED_FILE_MODE)
        appendIndexLine(join(plane.hostDir, CONFIRMED_FINDINGS_FILE), w.indexLine)
        this.count('shared_plane.receipt_capsule_written')
        return
      case 'reject':
        mkdirShared(plane.hostDir)
        appendIndexLine(join(plane.hostDir, CONFIRMED_FINDINGS_FILE), w.indexLine)
        this.count('shared_plane.reject_fact_written')
        return
      default:
        assertNever(w, 'PlaneWrite')
    }
  }
}
