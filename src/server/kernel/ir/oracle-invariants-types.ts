/**
 * k0 leaf for the shared impact-model types of `oracle-invariants.ts` (C63-W1-0-BREAK-TYPE-SCC-LEAVES).
 * Kernel modules that only need these shapes import them here, not from the k2 `oracle-invariants.ts` monolith,
 * so type-only edges stop feeding the kernel file SCC. `oracle-invariants.ts` re-exports every name unchanged.
 * Pure declarations: no imports, no runtime values.
 */

export type RoleName = 'viewer' | 'member' | 'admin' | 'owner'

export type AmbientAuth = 'cookie' | 'bearer' | 'header' | 'unknown'

/**
 * ORACLE-SHAPE-10: host-attested privilege tier of a (possibly custom) app role. The label is opaque and never parsed
 * for privilege; ranks compare only between actors attested on the same `ladder` (larger `tier` = more privileged).
 */
export type HostAttestedTier = Readonly<{ ladder: string; label: string; tier: number }>

export interface ActorIdentity {
  handle: string | null
  role: RoleName | null
  tenant: string | null
  /** Additional/all tenant memberships when a persona belongs to multiple tenants. */
  tenants?: readonly string[]
  /** Host-attested custom-role privilege tier (ORACLE-SHAPE-10); absent = only the builtin `role` ladder applies. */
  attestedTier?: HostAttestedTier | null
  auth: AmbientAuth
  sameSite: string | null
}

/**
 * Structured pre-redaction credential fingerprint (`H-17` / `R2-H-12`).
 * Carries `(kind, fieldPath)` and optional owner attribution so header-sourced and rotating
 * CSRF/session cookie fingerprints can be excluded and genuine principal_b secrets matched across
 * authorization boundaries.
 */
export interface StructuredSecretFingerprint {
  /** First 12+ hex chars of SHA-256(rawSecretValue). */
  sha256Prefix: string
  /** Match kind (`named_secret`, `credential`, `jwt`, `private_key`, `credential_header`, `bearer`, `key_value`). */
  kind?: string | null
  /** Observation location (`headers.<name>` or a JSON body path such as `body.items[0].apiKey`). */
  fieldPath?: string | null
  /** Owning persona handle when attributed to a known persona secret. */
  ownerPersona?: string | null
  /** Owning tenant when attributed to a known tenant secret. */
  ownerTenant?: string | null
}

export interface ImpactStep {
  id: string
  /** Chain arm from the spec/claim (`control`, `probe`, `setup`, `cleanup`). */
  arm: 'control' | 'probe' | 'setup' | 'cleanup'
  method: string
  route?: string
  /** Exact request target, used for a parameter/body precondition differential. */
  pathAndQuery?: string
  status: number | null
  actor: ActorIdentity
  json?: unknown
  body?: string
  /** Request body actually sent by the probe (used to distinguish injected fields from echoes). */
  requestJson?: unknown
  /** Raw non-JSON request body (e.g. form-urlencoded, XML, multipart) for echo-stripping and differentials. */
  requestBody?: string
  requestHeaders?: Record<string, string> | null
  responseHeaders?: Record<string, string> | null
  /** Pre-redaction credential fingerprints (sha256 prefixes only) observed in this exchange. */
  secretMatches?: readonly string[]
  /** Structured pre-redaction credential fingerprints `(kind, fieldPath, ownerPersona)` for H-17/R2-H-12. */
  structuredSecretMatches?: readonly StructuredSecretFingerprint[]
  /** Host-recorded wall-clock duration (timing-differential evidence). */
  durationMs?: number
  /** Host-recorded wall-clock start/end timestamps (ms) for cited-window interval overlap (`R3-05`). */
  startedAt?: number
  endedAt?: number
  /** HostFactLog monotonic sequence number for cited-window completeness checks (`R4-C-4`). */
  seq?: number
  /** Evidence role the recipe asked this exchange to fill (`benign_baseline`, `tautology`, `contradiction`, `denied_control`, ...).
   *  Optional: the shared oracles infer what they can from arm/status/shape, and use the role only to pair the status-differential triangle. */
  evidenceRole?: string
  /** Host-recorded exchange origin; control vs. probe differentials require normalized origin parity (D2=B). */
  origin?: string
}

export interface ImpactAssessment {
  required: boolean
  satisfied: boolean
  reason: string
  evidence?: Record<string, unknown>
}

/** Runtime-registered canary / secret marker entry for generic owner/tenant disclosure matching. */
export interface RegisteredCanaryMarker {
  value: string
  tenant?: string | null
}
