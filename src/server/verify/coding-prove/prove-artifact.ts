/**
 * The persisted, versioned proof-script artifact of a confirmed `coding-prove` finding (Gate-6 retest input).
 *
 * A host-confirmed 2-round proof script is persisted alongside its finding so the finding can be re-executed
 * later (`retestProveScript`) against a patched target. The artifact NEVER carries a minted plaintext: `mintSpecs`
 * records only the host dialect mint kinds the confirming settlement consumes, so a retest re-mints fresh custody
 * every round. `roleBindings` pins the persona identities (id / tenant / role, never credentials) the confirmation
 * ran under; a retest whose personas drifted is inconclusive, never `fixed`.
 *
 * `scriptSha256` seals `scriptSource`: a stored artifact whose source no longer hashes to it fails validation.
 */
import { createHash } from 'node:crypto'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from './prove-dialects-catalog.ts'
import type { CodingProvePersonaInfo } from './prove-host.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'

export const PROVE_ARTIFACT_VERSION = 1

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
}

export interface ProveArtifactRoleBindings {
  /** Host-supplied `intra_tenant_rbac` role premise of the confirming input (`null` when absent). */
  readonly rolePremise: Readonly<Record<string, unknown>> | null
  readonly personas: readonly ProveArtifactPersonaBinding[]
}

export interface PersistedProveArtifact {
  readonly version: typeof PROVE_ARTIFACT_VERSION
  readonly oracle: string
  readonly mode: string | null
  readonly scriptSource: string
  readonly scriptSha256: string
  /** Read-only `kovo.args` of the confirming input, re-injected verbatim at retest. */
  readonly args: Readonly<Record<string, unknown>> | null
  readonly mintSpecs: readonly ProveArtifactMintSpec[]
  readonly targetOrigin: string
  readonly targetPath: string | null
  readonly roleBindings: ProveArtifactRoleBindings
  /** Epoch ms. */
  readonly createdAt: number
}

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

/** Build the artifact of a host-confirmed proof script (pure; `createdAt` is injected by the caller). */
export function buildPersistedProveArtifact(input: {
  readonly proof: ProofScriptInput
  readonly targetOrigin: string
  readonly personas: readonly CodingProvePersonaInfo[]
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
    args: proof.args ? { ...proof.args } : null,
    mintSpecs: proveArtifactMintSpecs(proof.oracle, mode),
    targetOrigin: input.targetOrigin,
    targetPath: proof.targetPath ?? null,
    roleBindings: {
      rolePremise: proof.rolePremise ? { ...proof.rolePremise } : null,
      personas: input.personas.map(p => ({
        id: p.id,
        tenant: p.tenant,
        role: p.role,
        authenticated: p.authenticated,
      })),
    },
    createdAt: input.createdAt,
  })
}

const ARTIFACT_KEYS: ReadonlySet<string> = new Set([
  'version',
  'oracle',
  'mode',
  'scriptSource',
  'scriptSha256',
  'args',
  'mintSpecs',
  'targetOrigin',
  'targetPath',
  'roleBindings',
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
    return {
      id: p['id'],
      tenant: nullableString(p['tenant'], `roleBindings.personas[${i}].tenant`),
      role: nullableString(p['role'], `roleBindings.personas[${i}].role`),
      authenticated: p['authenticated'],
    }
  })
  return { rolePremise: nullableRecord(v['rolePremise'], 'roleBindings.rolePremise'), personas }
}

/** Fail-closed structural validation (unknown version / key / field shape, or a tampered script seal). */
export function validatePersistedProveArtifact(raw: unknown): PersistedProveArtifact {
  if (!isPlainObject(raw)) fail('prove_artifact_not_object', 'artifact must be a JSON object')
  if (raw['version'] !== PROVE_ARTIFACT_VERSION) {
    fail('prove_artifact_version_unsupported', `unsupported version ${String(raw['version'])}`)
  }
  const unknown = Object.keys(raw).filter(k => !ARTIFACT_KEYS.has(k))
  if (unknown.length > 0) fail('prove_artifact_unknown_key', unknown.sort().join(', '))
  const { oracle, scriptSource, scriptSha256, targetOrigin, createdAt } = raw
  if (typeof oracle !== 'string' || !oracle.trim()) {
    fail('prove_artifact_field_invalid', 'oracle must be a non-empty string')
  }
  if (typeof scriptSource !== 'string' || !scriptSource.trim()) {
    fail('prove_artifact_field_invalid', 'scriptSource must be a non-empty string')
  }
  if (typeof scriptSha256 !== 'string' || scriptSha256 !== sha256Hex(scriptSource)) {
    fail('prove_artifact_script_seal_mismatch', 'scriptSha256 does not match scriptSource')
  }
  if (typeof targetOrigin !== 'string' || !URL.canParse(targetOrigin)) {
    fail('prove_artifact_field_invalid', 'targetOrigin must be an absolute URL')
  }
  if (typeof createdAt !== 'number' || !Number.isFinite(createdAt)) {
    fail('prove_artifact_field_invalid', 'createdAt must be a finite epoch-ms number')
  }
  return {
    version: PROVE_ARTIFACT_VERSION,
    oracle,
    mode: nullableString(raw['mode'], 'mode'),
    scriptSource,
    scriptSha256,
    args: nullableRecord(raw['args'], 'args'),
    mintSpecs: parseMintSpecs(raw['mintSpecs']),
    targetOrigin,
    targetPath: nullableString(raw['targetPath'], 'targetPath'),
    roleBindings: parseRoleBindings(raw['roleBindings']),
    createdAt,
  }
}

/**
 * Persistence custody: every free-form field (script source, `kovo.args`, target path, role premise, persona
 * bindings) passes the canonical structural redaction before it can reach `finding_prove_artifacts`, so a persona
 * password, auth header, bearer/JWT token or credential-named value never persists in plaintext. The seal is
 * re-minted over the scrubbed source: retest replays exactly what was stored (a literal credential the script
 * inlined replays as its placeholder; proof custody re-mints per round, so a well-formed script is unchanged).
 */
function redactPersistedProveArtifact(artifact: PersistedProveArtifact): PersistedProveArtifact {
  const scriptSource = redact(artifact.scriptSource)
  return validatePersistedProveArtifact({
    ...artifact,
    scriptSource,
    scriptSha256: sha256Hex(scriptSource),
    args: redactJsonValue(artifact.args),
    targetPath: artifact.targetPath === null ? null : redact(artifact.targetPath),
    roleBindings: redactJsonValue(artifact.roleBindings),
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
