/**
 * P2-2B offline-only `schemaVersion: 1` -> `schemaVersion: 3` causal upcaster for recorded Proof-GT cassettes.
 *
 * P2-2B-3 retired the legacy `browser_exec` capsule family from production replay (and P2-2B-5 retires `oob_custody`
 * the same way): the single reader `readKernelInputSnapshot` refuses a `schemaVersion: 1` capsule carrying
 * `browserExec` with `invalid_capsule`, and it keeps doing so — this module never touches `src/**`. Recorded cassettes
 * predating the retirement are translated here, offline, into the `kernel.evaluateCausalProof` request the prove host's
 * causal producer would arm, through the ONE canonical legacy-to-causal translation the retirement pinned:
 *  - `browserExec` -> `legacyBrowserPinRequest` (`legacy-browser-exec-causal.ts`);
 *  - `oobCustody`  -> the key-safe MAC custody hydrated under the public replay key (`hydrateOobMacCustody`, moved
 *    here offline-only when P2-2B-5 deleted `kis-oob-custody-capsule.ts`), then `oobBoundaryPinCausalRequest`
 *    (`legacy-oob-boundary-causal.ts`).
 * Fail closed: a record that is not exactly one well-formed legacy family, an unknown codec, or custody the host producer
 * would never arm (missing twin, run-foreign nonce, unattested document, missing stored write, ...) returns `null`, so
 * the caller keeps its `invalid_capsule` refusal. Nothing missing is invented: no seal, nonce, binding, peer
 * attestation, or control is supplied that the recorded legacy input did not carry. The capsule keeps the recorded
 * live verdict; replay re-judges the translated request on the untouched causal kernel.
 *
 * P2-2C P-2e adds the offline `tenancy_canary` causal evaluation (`tenancyCausalReplayOfSnapshot`): a recorded v1
 * tenancy capsule's hydrated input runs through the ONE lossless mapper (`legacy-tenancy-canary-causal.ts`) into
 * `evaluateTenancyCanaryEffect`. No causal capsule family carries that effect, so it is evaluated directly rather than
 * upcast into a `schemaVersion: 3` capsule. `compute_expr` / `query_differential` never persisted a `schemaVersion: 1`
 * capsule (their settlements capture `causal_authz` capsules only), so a v1 record claiming either oracle has no
 * recorded shape to translate and stays refused (`null`) rather than being given an invented one.
 */
import {
  captureCausalProofSnapshot,
  hydrateTenancyCanaryInput,
  inlineKernelInputSnapshot,
  kernelFamilyOf,
  KIS_RECORD_CODEC,
  type KernelInputSnapshotV1,
  type KisKernelResult,
  type KisPersona,
  replayKernelRecord,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisCausalProofInput } from '../../src/server/verify/replay/kis-causal-capsule.ts'
import { createHash, createHmac } from 'node:crypto'
import { createKernel } from '../../src/server/kernel/index.ts'
import { legacyBrowserPinRequest } from './legacy-browser-exec-causal.ts'
import {
  replayTenancyCanaryInput,
  type TenancyCausalReplay,
} from './legacy-tenancy-canary-causal.ts'
import {
  oobBoundaryPinCausalRequest,
  type OobBoundaryPinInput,
} from './legacy-oob-boundary-causal.ts'

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v)

/** The kernel-format custody token scheme (`kovo-oob1.<issuedAtMs>.<b64url HMAC>`). */
export const OOB_TOKEN_SCHEME = 'kovo-oob1'

/** One recorded token's MAC verdict under the live key: the arm binding it verified for, or none. */
export type LegacyOobMacVerdict =
  | {
      readonly kind: 'signed'
      readonly token: string
      readonly exchangeId: string
      readonly origin: string
      readonly issuedAtMs: number
    }
  | { readonly kind: 'unsigned'; readonly token: string }

/** The recorded v1 `oobCustody` capsule: the retired K4 input minus `hmacKey`, plus its key-safe MAC custody. */
export type LegacyOobCustodyCapsule = Omit<OobBoundaryPinInput, 'hmacKey'> & {
  readonly hmacKey?: never
  readonly macCustody: {
    readonly keyClass: 'strong' | 'weak'
    readonly verdicts: readonly LegacyOobMacVerdict[]
  }
}

// kovo-cap: physical:KIS_OOB_REPLAY_KEY_BYTES — 32-byte public replay key (sha256 of a fixed label; never a secret).
const REPLAY_KEY = createHash('sha256').update('kovo-kis-oob-replay-key/v1').digest()
// kovo-cap: physical:KIS_OOB_REPLAY_KEY_BYTES — an all-zero key the verifier classes `oob_weak_key` (weak live keys).
const WEAK_REPLAY_KEY = new Uint8Array(32)

/** Parse gate: a recorded capsule carries MAC custody and no key material at all (fail closed otherwise). */
function isLegacyOobCustodyCapsule(v: unknown): v is LegacyOobCustodyCapsule {
  if (!isRec(v) || Object.hasOwn(v, 'hmacKey') || !isRec(v.macCustody)) return false
  const m = v.macCustody
  if ((m.keyClass !== 'strong' && m.keyClass !== 'weak') || !Array.isArray(m.verdicts)) return false
  return m.verdicts.every(
    x =>
      isRec(x) &&
      typeof x.token === 'string' &&
      (x.kind === 'unsigned' ||
        (x.kind === 'signed' &&
          typeof x.exchangeId === 'string' &&
          typeof x.origin === 'string' &&
          Number.isSafeInteger(x.issuedAtMs))),
  )
}

/** The kernel-format token for a recorded binding under the replay key (the message the verifier re-derives). */
function resign(v: Extract<LegacyOobMacVerdict, { kind: 'signed' }>, runId: string): string {
  let origin = ''
  try {
    origin = new URL(v.origin).origin
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
  }
  const issuedAt = String(v.issuedAtMs).padStart(13, '0')
  const sig = createHmac('sha256', REPLAY_KEY)
    .update([OOB_TOKEN_SCHEME, runId, v.exchangeId, origin, issuedAt].join('\0'))
    .digest('base64url')
  return `${OOB_TOKEN_SCHEME}.${issuedAt}.${sig}`
}

/** Deep copy rewriting every string leaf (and `Set` member) that exactly equals a re-signed token. */
function rewriteTokens<T>(value: T, map: ReadonlyMap<string, string>): T {
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return map.get(v) ?? v
    if (v instanceof Set) return new Set([...v].map(walk))
    if (Array.isArray(v)) return v.map(walk)
    if (isRec(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]))
    return v
  }
  return walk(value) as T
}

/**
 * Hydrate: the retired K4 input under the public replay key, every signed token re-signed for its recorded binding;
 * an `unsigned` token stays verbatim (it fails the replay key exactly as it failed the live one).
 */
function hydrateOobMacCustody(capsule: LegacyOobCustodyCapsule): OobBoundaryPinInput {
  const { macCustody, ...rest } = capsule
  const map = new Map<string, string>()
  for (const v of macCustody.verdicts)
    if (v.kind === 'signed') map.set(v.token, resign(v, rest.runId))
  const hmacKey = macCustody.keyClass === 'strong' ? REPLAY_KEY : WEAK_REPLAY_KEY
  return { ...rewriteTokens(rest, map), hmacKey }
}

/** The legacy families this upcaster translates, read off the raw (possibly codec-stamped) capsule's top level. */
export type LegacyV1Family = 'browser_exec' | 'oob_custody'

/** `browser_exec` / `oob_custody` when `raw` is a `schemaVersion: 1` capsule of exactly that retired family, else `null`. */
export function legacyV1FamilyOf(raw: unknown): LegacyV1Family | null {
  if (!isRec(raw) || raw.schemaVersion !== 1) return null
  const browser = raw.browserExec !== undefined
  const oob = raw.oobCustody !== undefined
  if (browser && !oob && raw.oracle === 'browser_exec') return 'browser_exec'
  if (oob && !browser && raw.oracle === 'oob_custody') return 'oob_custody'
  return null
}

/** The plain capsule value: plain legacy JSON verbatim, a `kis-tagged/v1` record decoded; any other codec refused. */
function decodedCapsule(raw: Rec): Rec | null {
  if (raw.codec === undefined) return raw
  if (raw.codec !== KIS_RECORD_CODEC) return null
  let v: unknown
  try {
    v = replayKernelRecord(raw)
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  if (!isRec(v)) return null
  const { codec: _codec, ...rest } = v
  return rest
}

function causalRequestOf(family: LegacyV1Family, v: Rec): KisCausalProofInput | null {
  if (family === 'browser_exec') {
    if (!isRec(v.browserExec)) return null
    const arming = legacyBrowserPinRequest(v.browserExec)
    return arming.kind === 'armed' ? arming.request : null
  }
  if (!isLegacyOobCustodyCapsule(v.oobCustody)) return null
  return oobBoundaryPinCausalRequest(hydrateOobMacCustody(v.oobCustody))
}

function recordedVerdictOf(v: Rec): KisKernelResult | null {
  const r = v.verdict
  if (!isRec(r) || typeof r.confirmed !== 'boolean' || typeof r.reason !== 'string') return null
  const optStr = (x: unknown): x is string | null => x === null || typeof x === 'string'
  if (!optStr(r.reasonCode) || !optStr(r.rejectedBy)) return null
  return {
    confirmed: r.confirmed,
    reasonCode: r.reasonCode,
    rejectedBy: r.rejectedBy,
    reason: r.reason,
  }
}

function personasOf(v: Rec): KisPersona[] | null {
  if (!Array.isArray(v.personas)) return null
  return v.personas.every(p => isRec(p) && typeof p.handle === 'string')
    ? (v.personas as KisPersona[])
    : null
}

const kernel = createKernel()

/**
 * Translate one recorded `schemaVersion: 1` `browserExec` / `oobCustody` capsule (plain or `kis-tagged/v1`) into the
 * self-contained JSON value of its `schemaVersion: 3` causal capsule (readable by `readKernelInputSnapshot` with no
 * `kis_exchanges` backing), or `null` when it is not exactly one well-formed legacy family the host would arm.
 */
export function upcastLegacyV1SnapshotForOfflineReplay(raw: unknown): unknown | null {
  const family = legacyV1FamilyOf(raw)
  if (family === null || !isRec(raw)) return null
  const v = decodedCapsule(raw)
  if (v === null || legacyV1FamilyOf(v) !== family) return null
  const verdict = recordedVerdictOf(v)
  const personas = personasOf(v)
  if (verdict === null || personas === null) return null
  const request = causalRequestOf(family, v)
  if (request === null) return null
  const opId = typeof v.opId === 'string' ? v.opId : null
  const failedStage = typeof v.failedStage === 'string' ? v.failedStage : null
  const captured = captureCausalProofSnapshot(request, kernel.evaluateCausalProof(request), {
    opId,
    failedStage,
    personas,
  })
  // The recorded live verdict stays the capsule's baseline; replay re-judges `causal` on the untouched kernel.
  const snapshot: KernelInputSnapshotV1 = {
    ...captured,
    outcome: verdict.confirmed ? 'confirmed' : 'rejected',
    reasonCode: verdict.reasonCode,
    verdict,
  }
  return inlineKernelInputSnapshot(snapshot)
}

/**
 * The `tenancy_canary` causal-effect verdict of one hydrated `schemaVersion: 1` tenancy-family exchange capsule (the
 * legacy `evaluateTenancyCanary` family: `tenancy_canary` / `matrix_sweep`), or `null` for any other capsule family
 * (causal, scenario, `header_contract`, flow, RBAC). Pure and offline: the effect judges the same hydrated input the
 * legacy replay judges, through the shared lossless mapper (typed `unmapped` whenever an arm is missing).
 */
export function tenancyCausalReplayOfSnapshot(
  s: KernelInputSnapshotV1,
): TenancyCausalReplay | null {
  if (s.schemaVersion !== 1 || s.causal !== undefined || s.scenario !== undefined) return null
  if (s.headerContract !== undefined || kernelFamilyOf(s.oracle) !== 'tenancy_canary') return null
  return replayTenancyCanaryInput(hydrateTenancyCanaryInput(s))
}
