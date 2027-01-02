/**
 * The persisted, versioned proof-script artifact of a confirmed `coding-prove` finding (Gate-6 retest input).
 *
 * A host-confirmed 2-round proof script is persisted alongside its finding so the finding can be re-executed
 * later (`retestProveScript`) against a patched target. The artifact NEVER carries a minted plaintext: `mintSpecs`
 * records only the host dialect mint kinds the confirming settlement consumes, so a retest re-mints fresh custody
 * every round. `roleBindings` pins the persona identities (id / tenant / role, never credentials) the confirmation
 * ran under; a retest whose personas drifted is inconclusive, never `fixed`.
 *
 * `scriptSha256` always seals the ORIGINAL (pre-redaction) script. A `sealed` artifact replays `scriptSource`, which must
 * hash to it; a `redacted_display_only` artifact had a replay input (script, args, target path or role bindings) changed
 * by persistence custody, so its `scriptSource` is display text only and a retest refuses it (`inconclusive`).
 */
import { createHash } from 'node:crypto'
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  AntiForgeryWrite,
  SettledProofClaim,
} from '../../core/ports/kovo-scan-runtime-proof.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from './prove-dialects-catalog.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import { resolveOracleRoute, routeSettlesNonAuthz } from './prove-oracle-routing.ts'

export const PROVE_ARTIFACT_VERSION = 2

/** Replay custody of a stored artifact: replay the sealed script verbatim, or never (redacted display copy). */
export type ProveArtifactReplay = 'sealed' | 'redacted_display_only'

/**
 * What confirmed a `query_differential` finding: `wire_windows` (both rounds settled on their response windows, which any
 * retest replays), `statement_journal` (a round settled on the DB servers' statement journal, which a trial lab lacks), or
 * `unrecorded` (another oracle, a row persisted before this field, or a caller that named no receipt).
 */
export type ProveArtifactQueryEvidence = 'wire_windows' | 'statement_journal' | 'unrecorded'

/** A lab DB plane a confirming round settled on. A trial lab reads neither, so a retest's wire alone cannot refute it. */
export type ProveArtifactLabPlane = 'statement_journal' | 'db_snapshots'

/** The scan's writes that asked for an anti-forgery token; `unrecorded`: a proof saved before this field. */
export type ProveArtifactAntiForgeryWrites = readonly AntiForgeryWrite[] | 'unrecorded'

/** One host dialect the confirming settlement routes through, with the mint kinds it consumes. */
export interface ProveArtifactMintSpec {
  readonly dialectId: string
  readonly mintKinds: readonly string[]
}

/** A persona identity the confirmation ran under (no credential material). */
export interface ProveArtifactPersonaBinding {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  /** Vault-attested parent tenant at confirmation; omitted when none (pre-existing artifacts carry none). */
  readonly parentTenant?: string
}

export interface ProveArtifactRoleBindings {
  /** Host-supplied `intra_tenant_rbac` role premise of the confirming input (`null` when absent). */
  readonly rolePremise: Readonly<Record<string, unknown>> | null
  readonly personas: readonly ProveArtifactPersonaBinding[]
}

export interface PersistedProveArtifact {
  readonly version: number
  readonly oracle: string
  readonly mode: string | null
  /** The replay source when `replay` is `sealed`; display-only redacted text when `redacted_display_only`. */
  readonly scriptSource: string
  /** SHA-256 of the original, pre-redaction script (never re-minted over a redacted copy). */
  readonly scriptSha256: string
  readonly replay: ProveArtifactReplay
  /** Read-only `kovo.args` of the confirming input, re-injected verbatim at retest. */
  readonly args: Readonly<Record<string, unknown>> | null
  readonly mintSpecs: readonly ProveArtifactMintSpec[]
  readonly targetOrigin: string
  readonly targetPath: string | null
  readonly roleBindings: ProveArtifactRoleBindings
  readonly queryEvidence: ProveArtifactQueryEvidence
  /** The lab DB planes the confirming rounds settled on (empty: the wire alone confirmed). */
  readonly confirmingLabPlanes: readonly ProveArtifactLabPlane[]
  /**
   * The claims of a universal proof its finding holds; a retest judges these alone. Empty: a named oracle, or a universal
   * row persisted before this field (a retest cannot tell whose confirmation it then sees, so none reads `reproduced`).
   */
  readonly settledClaims: readonly SettledProofClaim[]
  /** Which writes of the confirming Round 1 carried an anti-forgery token that Kovo added (yes or no, never the token). */
  readonly antiForgeryWrites: ProveArtifactAntiForgeryWrites
  /** Epoch ms. */
  readonly createdAt: number
}

/**
 * A stored artifact read against the current script version: `current` validated in full; `retired_v1` was written for
 * a retired script API, so it can only be re-proved, never replayed; `invalid` is malformed or from an unknown version.
 */
export type ArtifactVersionCheck =
  | { readonly kind: 'current'; readonly artifact: PersistedProveArtifact }
  | {
      readonly kind: 'retired_v1'
      readonly version: number
      readonly reason: 'inconclusive: v1 script, re-prove'
    }
  | { readonly kind: 'invalid'; readonly reasonCode: string; readonly message: string }

export class ProveArtifactValidationError extends Error {
  readonly reasonCode: string
  constructor(reasonCode: string, message: string) {
    super(`${reasonCode}: ${message}`)
    this.name = 'ProveArtifactValidationError'
    this.reasonCode = reasonCode
  }
}

function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

/** The catalog dialects the oracle route + mode settle through (route-canonical match; mode-exact when given). */
function proveArtifactMintSpecs(oracle: string, mode: string | null): ProveArtifactMintSpec[] {
  const route = resolveOracleRoute(oracle)
  if (!route) return []
  const effectiveMode = mode ?? route.defaultMode ?? null
  return DEFAULT_PROVE_DIALECTS_CATALOG.dialects
    .filter(d => resolveOracleRoute(d.oracle)?.canonical === route.canonical)
    .filter(d => effectiveMode === null || d.mode === effectiveMode)
    .map(d => ({ dialectId: d.id, mintKinds: [...d.mintKinds] }))
}

/** Whether a receipt's `plane` names a settlement on the lab DB's signed row snapshots. */
const isSnapshotPlane = (plane: unknown): boolean =>
  plane === 'db_row_diff' || plane === 'db_row_read' || plane === 'db_row_insert'

/** The lab planes the confirming rounds' receipts name: one round on a plane makes the proof depend on it. */
function confirmingLabPlanesOf(receipt: ProofScriptOutcome['receipt']): ProveArtifactLabPlane[] {
  const onSnapshots = [receipt?.['round1'], receipt?.['round2']].some(
    r => isPlainObject(r) && isSnapshotPlane(r['plane']),
  )
  return [
    ...(queryEvidenceOf(receipt) === 'statement_journal' ? (['statement_journal'] as const) : []),
    ...(onSnapshots ? (['db_snapshots'] as const) : []),
  ]
}

/**
 * The confirming rounds' `queryEvidence` receipt fields: one journal round makes the proof journal-dependent. A proof
 * that Round 1 decided alone has no second round to read.
 */
function queryEvidenceOf(receipt: ProofScriptOutcome['receipt']): ProveArtifactQueryEvidence {
  const rounds = [receipt?.['round1'], receipt?.['round2']]
    .filter(isPlainObject)
    .map(r => r['queryEvidence'])
  if (rounds.includes('statement_journal')) return 'statement_journal'
  return rounds.length > 0 && rounds.every(r => r === 'wire_windows')
    ? 'wire_windows'
    : 'unrecorded'
}

/** Build the artifact of a host-confirmed proof script (pure; `createdAt` is injected by the caller). */
export function buildPersistedProveArtifact(input: {
  readonly proof: ProofScriptInput
  readonly targetOrigin: string
  readonly personas: readonly CodingProvePersonaInfo[]
  /** The confirming outcome's receipt; absent reads `unrecorded` (an SQL retest then fails closed). */
  readonly receipt?: ProofScriptOutcome['receipt']
  /** The confirming outcome's claim; absent on a universal proof, no retest confirmation reads `reproduced`. */
  readonly settledClaim?: ProofScriptOutcome['settledClaim']
  /** The confirming outcome's token writes; absent reads `unrecorded`. */
  readonly antiForgeryWrites?: ProofScriptOutcome['antiForgeryWrites']
  readonly createdAt: number
}): PersistedProveArtifact {
  const { proof } = input
  const mode = proof.mode ?? null
  return validatePersistedProveArtifact({
    version: PROVE_ARTIFACT_VERSION,
    oracle: proof.oracle,
    mode,
    scriptSource: proof.script,
    scriptSha256: sha256Hex(proof.script),
    replay: 'sealed',
    args: proof.args ? { ...proof.args } : null,
    mintSpecs: proveArtifactMintSpecs(proof.oracle, mode),
    targetOrigin: input.targetOrigin,
    targetPath: proof.targetPath ?? null,
    roleBindings: {
      rolePremise: proof.rolePremise ? { ...proof.rolePremise } : null,
      personas: input.personas.map((p: CodingProvePersonaInfo) => ({
        id: p.id,
        tenant: p.tenant,
        role: p.role,
        authenticated: p.authenticated,
        ...(p.parentTenant ? { parentTenant: p.parentTenant } : {}),
      })),
    },
    queryEvidence: queryEvidenceOf(input.receipt),
    confirmingLabPlanes: confirmingLabPlanesOf(input.receipt),
    settledClaims: input.settledClaim === undefined ? [] : [input.settledClaim],
    antiForgeryWrites: input.antiForgeryWrites ?? 'unrecorded',
    createdAt: input.createdAt,
  })
}

/**
 * The artifact of a finding that holds two claims of one proof: a retest judges both, and trusts a refutation only over the
 * evidence each of them rests on.
 */
export const foldedProveArtifact = (
  held: PersistedProveArtifact,
  next: PersistedProveArtifact,
): PersistedProveArtifact => ({
  ...held,
  settledClaims: [...held.settledClaims, ...next.settledClaims],
  queryEvidence: held.queryEvidence === next.queryEvidence ? held.queryEvidence : 'unrecorded',
  confirmingLabPlanes: [...new Set([...held.confirmingLabPlanes, ...next.confirmingLabPlanes])],
})

/** The retired one-cell narrowing key rows persisted before it was deleted (read-only: never written again). */
const LEGACY_MATRIX_CELL_KEY = 'matrixCell'

const ARTIFACT_KEYS: ReadonlySet<string> = new Set([
  'version',
  'oracle',
  'mode',
  'scriptSource',
  'scriptSha256',
  'replay',
  'args',
  'mintSpecs',
  'targetOrigin',
  'targetPath',
  'roleBindings',
  'queryEvidence',
  'confirmingLabPlanes',
  'settledClaims',
  'antiForgeryWrites',
  LEGACY_MATRIX_CELL_KEY,
  'createdAt',
])

function fail(reasonCode: string, message: string): never {
  throw new ProveArtifactValidationError(reasonCode, message)
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function nullableString(v: unknown, field: string): string | null {
  if (v === null) return null
  if (typeof v === 'string') return v
  return fail('prove_artifact_field_invalid', `${field} must be a string or null`)
}

function nullableRecord(v: unknown, field: string): Readonly<Record<string, unknown>> | null {
  if (v === null) return null
  if (isPlainObject(v)) return v
  return fail('prove_artifact_field_invalid', `${field} must be an object or null`)
}

function parseMintSpecs(v: unknown): ProveArtifactMintSpec[] {
  if (!Array.isArray(v)) fail('prove_artifact_field_invalid', 'mintSpecs must be an array')
  return v.map((s: unknown, i) => {
    if (!isPlainObject(s) || typeof s['dialectId'] !== 'string' || !Array.isArray(s['mintKinds'])) {
      return fail(
        'prove_artifact_field_invalid',
        `mintSpecs[${i}] must be { dialectId, mintKinds }`,
      )
    }
    const kinds = s['mintKinds'] as unknown[]
    if (!kinds.every(k => typeof k === 'string')) {
      fail('prove_artifact_field_invalid', `mintSpecs[${i}].mintKinds must be strings`)
    }
    return { dialectId: s['dialectId'], mintKinds: kinds as string[] }
  })
}

function parseRoleBindings(v: unknown): ProveArtifactRoleBindings {
  if (!isPlainObject(v) || !Array.isArray(v['personas'])) {
    return fail('prove_artifact_field_invalid', 'roleBindings must be { rolePremise, personas }')
  }
  const personas = (v['personas'] as unknown[]).map((p, i) => {
    if (
      !isPlainObject(p) ||
      typeof p['id'] !== 'string' ||
      typeof p['authenticated'] !== 'boolean'
    ) {
      return fail('prove_artifact_field_invalid', `roleBindings.personas[${i}] is malformed`)
    }
    const parentTenant =
      p['parentTenant'] === undefined
        ? null
        : nullableString(p['parentTenant'], `roleBindings.personas[${i}].parentTenant`)
    return {
      id: p['id'],
      tenant: nullableString(p['tenant'], `roleBindings.personas[${i}].tenant`),
      role: nullableString(p['role'], `roleBindings.personas[${i}].role`),
      authenticated: p['authenticated'],
      ...(parentTenant ? { parentTenant } : {}),
    }
  })
  return { rolePremise: nullableRecord(v['rolePremise'], 'roleBindings.rolePremise'), personas }
}

/**
 * A stored artifact's retired one-cell replay narrowing: absent or `null` replays the whole script as confirmed; a
 * stored cell names a narrowing no round can reproduce any more, so that artifact fails closed (never a wider replay).
 */
function assertNoLegacyMatrixCell(v: unknown): void {
  if (v === undefined || v === null) return
  fail(
    'prove_artifact_field_invalid',
    'matrixCell: a one-cell replay narrowing is retired; re-prove the finding',
  )
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/

function parseReplay(v: unknown): ProveArtifactReplay {
  if (v === 'sealed' || v === 'redacted_display_only') return v
  return fail('prove_artifact_field_invalid', 'replay must be "sealed" or "redacted_display_only"')
}

/** A row persisted before the field existed carries none: `unrecorded`. */
function parseQueryEvidence(v: unknown): ProveArtifactQueryEvidence {
  if (v === undefined) return 'unrecorded'
  if (v === 'wire_windows' || v === 'statement_journal' || v === 'unrecorded') return v
  return fail('prove_artifact_field_invalid', 'queryEvidence names no known evidence kind')
}

/**
 * Whether a row persisted before `confirmingLabPlanes` may have been confirmed on the lab's row snapshots, which only
 * AuthZ settlements read. The row stores the CALLED oracle, not the one that settled: a universal call (no route) settles
 * through any candidate, and an RBAC call may be re-proved as a tenancy proof. So only a route declared non-AuthZ, or
 * two rounds that recorded response windows (a query differential's), rule the snapshots out.
 */
function mayRestOnSnapshots(oracle: string, evidence: ProveArtifactQueryEvidence): boolean {
  const route = resolveOracleRoute(oracle)
  return evidence !== 'wire_windows' && (route === null || !routeSettlesNonAuthz(route))
}

/** A row persisted before the field existed names no plane: it reads as every plane it may rest on (fail closed). */
function parseConfirmingLabPlanes(
  v: unknown,
  oracle: string,
  evidence: ProveArtifactQueryEvidence,
): readonly ProveArtifactLabPlane[] {
  if (v === undefined) {
    return [
      ...(evidence === 'statement_journal' ? (['statement_journal'] as const) : []),
      ...(mayRestOnSnapshots(oracle, evidence) ? (['db_snapshots'] as const) : []),
    ]
  }
  const isPlane = (p: unknown): p is ProveArtifactLabPlane =>
    p === 'statement_journal' || p === 'db_snapshots'
  if (Array.isArray(v) && v.every(isPlane) && new Set(v).size === v.length) return v
  return fail(
    'prove_artifact_field_invalid',
    'confirmingLabPlanes must list distinct known lab planes',
  )
}

/** A row persisted before the field existed carries none: no claim is known. */
function parseSettledClaims(v: unknown): readonly SettledProofClaim[] {
  if (v === undefined) return []
  if (!Array.isArray(v))
    return fail('prove_artifact_field_invalid', 'settledClaims must be an array')
  return v.map((c: unknown, i) => {
    const as = isPlainObject(c) ? c['settledAs'] : null
    if (isPlainObject(c) && typeof c['oracle'] === 'string' && isPlainObject(as)) {
      const { oracle } = c
      if (as['kind'] === 'chain_composite')
        return { oracle, settledAs: { kind: 'chain_composite' as const } }
      const mode = as['mode']
      if (as['kind'] === 'mode' && (mode === null || typeof mode === 'string'))
        return { oracle, settledAs: { kind: 'mode' as const, mode } }
    }
    return fail('prove_artifact_field_invalid', `settledClaims[${i}] is malformed`)
  })
}

/** A row persisted before the field existed carries none: `unrecorded`. */
function parseAntiForgeryWrites(v: unknown): ProveArtifactAntiForgeryWrites {
  if (v === undefined || v === 'unrecorded') return 'unrecorded'
  if (!Array.isArray(v))
    return fail('prove_artifact_field_invalid', 'antiForgeryWrites must be an array')
  return v.map((w: unknown, i) => {
    if (isPlainObject(w)) {
      const { persona, method, isBound } = w
      if (typeof persona === 'string' && typeof method === 'string' && typeof isBound === 'boolean')
        return { persona, method, isBound }
    }
    return fail('prove_artifact_field_invalid', `antiForgeryWrites[${i}] is malformed`)
  })
}

/** Fail-closed structural validation (unknown version / key / field shape, or a tampered script seal). */
export function validatePersistedProveArtifact(raw: unknown): PersistedProveArtifact {
  return validateArtifactAtVersion(raw, PROVE_ARTIFACT_VERSION)
}

/**
 * Classify a stored artifact before anything is allocated or sent for it. Only a whole version in
 * `[1, currentVersion)` is retired; a missing, fractional, non-numeric or newer version is `invalid`.
 */
export function checkPersistedProveArtifactVersion(
  raw: unknown,
  currentVersion: number = PROVE_ARTIFACT_VERSION,
): ArtifactVersionCheck {
  const version = isPlainObject(raw) ? raw['version'] : undefined
  if (
    typeof version === 'number' &&
    Number.isInteger(version) &&
    version >= 1 &&
    version < currentVersion
  ) {
    return { kind: 'retired_v1', version, reason: 'inconclusive: v1 script, re-prove' }
  }
  try {
    return { kind: 'current', artifact: validateArtifactAtVersion(raw, currentVersion) }
  } catch (err) {
    if (!(err instanceof ProveArtifactValidationError)) throw err
    return { kind: 'invalid', reasonCode: err.reasonCode, message: err.message }
  }
}

function validateArtifactAtVersion(raw: unknown, currentVersion: number): PersistedProveArtifact {
  if (!isPlainObject(raw)) fail('prove_artifact_not_object', 'artifact must be a JSON object')
  if (raw['version'] !== currentVersion) {
    fail('prove_artifact_version_unsupported', `unsupported version ${String(raw['version'])}`)
  }
  const unknown = Object.keys(raw).filter(k => !ARTIFACT_KEYS.has(k))
  if (unknown.length > 0) fail('prove_artifact_unknown_key', unknown.sort().join(', '))
  assertNoLegacyMatrixCell(raw[LEGACY_MATRIX_CELL_KEY])
  const { oracle, scriptSource, scriptSha256, targetOrigin, createdAt } = raw
  if (typeof oracle !== 'string' || !oracle.trim()) {
    fail('prove_artifact_field_invalid', 'oracle must be a non-empty string')
  }
  if (typeof scriptSource !== 'string' || !scriptSource.trim()) {
    fail('prove_artifact_field_invalid', 'scriptSource must be a non-empty string')
  }
  const replay = parseReplay(raw['replay'])
  if (typeof scriptSha256 !== 'string' || !SHA256_HEX_RE.test(scriptSha256)) {
    fail('prove_artifact_field_invalid', 'scriptSha256 must be a lowercase SHA-256 hex digest')
  }
  // A redacted display copy cannot match the original's seal by construction; only a `sealed` source is replayed.
  if (replay === 'sealed' && scriptSha256 !== sha256Hex(scriptSource)) {
    fail('prove_artifact_script_seal_mismatch', 'scriptSha256 does not match scriptSource')
  }
  if (typeof targetOrigin !== 'string' || !URL.canParse(targetOrigin)) {
    fail('prove_artifact_field_invalid', 'targetOrigin must be an absolute URL')
  }
  if (typeof createdAt !== 'number' || !Number.isFinite(createdAt)) {
    fail('prove_artifact_field_invalid', 'createdAt must be a finite epoch-ms number')
  }
  const queryEvidence = parseQueryEvidence(raw['queryEvidence'])
  return {
    version: currentVersion,
    oracle,
    mode: nullableString(raw['mode'], 'mode'),
    scriptSource,
    scriptSha256,
    replay,
    args: nullableRecord(raw['args'], 'args'),
    mintSpecs: parseMintSpecs(raw['mintSpecs']),
    targetOrigin,
    targetPath: nullableString(raw['targetPath'], 'targetPath'),
    roleBindings: parseRoleBindings(raw['roleBindings']),
    queryEvidence,
    confirmingLabPlanes: parseConfirmingLabPlanes(
      raw['confirmingLabPlanes'],
      oracle,
      queryEvidence,
    ),
    settledClaims: parseSettledClaims(raw['settledClaims']),
    antiForgeryWrites: parseAntiForgeryWrites(raw['antiForgeryWrites']),
    createdAt,
  }
}

/**
 * Persistence custody: every free-form field (script source, `kovo.args`, target path, role premise, persona
 * bindings) passes the canonical structural redaction before it can reach `finding_prove_artifacts`, so a persona
 * password, auth header, bearer/JWT token or credential-named value never persists in plaintext. The seal is NEVER
 * re-minted: `scriptSha256` stays over the original script. When redaction changed any replay input, the stored copy
 * is `redacted_display_only` (a replay of `[redacted]` placeholders could read as a false `fixed`); a well-formed
 * script that inlines no credential (proof custody re-mints per round) is unchanged and stays `sealed`.
 */
function redactPersistedProveArtifact(artifact: PersistedProveArtifact): PersistedProveArtifact {
  const replayInputs = (a: PersistedProveArtifact) =>
    JSON.stringify([a.scriptSource, a.args, a.targetPath, a.roleBindings, a.antiForgeryWrites])
  const scrubbed: PersistedProveArtifact = {
    ...artifact,
    scriptSource: redact(artifact.scriptSource),
    args: redactJsonValue(artifact.args),
    targetPath: artifact.targetPath === null ? null : redact(artifact.targetPath),
    roleBindings: redactJsonValue(artifact.roleBindings),
    antiForgeryWrites: redactJsonValue(artifact.antiForgeryWrites),
  }
  const unchanged = replayInputs(scrubbed) === replayInputs(artifact)
  return validatePersistedProveArtifact({
    ...scrubbed,
    replay: unchanged ? artifact.replay : 'redacted_display_only',
  })
}

/** Canonical JSON (custody-scrubbed; fixed key order via the validator's own projection). */
function serializePersistedProveArtifact(artifact: PersistedProveArtifact): string {
  return JSON.stringify(redactPersistedProveArtifact(validatePersistedProveArtifact(artifact)))
}

/** The storage row (`finding_prove_artifacts`) of a validated artifact: canonical JSON + version + createdAt. */
export function proveArtifactStorageRow(artifact: PersistedProveArtifact): {
  readonly version: number
  readonly artifactJson: string
  readonly createdAt: number
} {
  return {
    version: artifact.version,
    artifactJson: serializePersistedProveArtifact(artifact),
    createdAt: artifact.createdAt,
  }
}
