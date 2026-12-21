/**
 * P2-2B offline-only `schemaVersion: 1` -> `schemaVersion: 3` causal upcaster for recorded Proof-GT cassettes.
 *
 * P2-2B-3 retired the legacy `browser_exec` capsule family from production replay (and P2-2B-5 retires `oob_custody`
 * the same way): the single reader `readKernelInputSnapshot` refuses a `schemaVersion: 1` capsule carrying
 * `browserExec` with `invalid_capsule`, and it keeps doing so — this module never touches `src/**`. Recorded cassettes
 * predating the retirement are translated here, offline, into the `kernel.evaluateCausalProof` request the prove host's
 * causal producer would arm, through the ONE canonical legacy-to-causal translation the retirement pinned:
 *  - `browserExec` -> `legacyBrowserPinRequest` (`tests/helpers/browser-exec-legacy-pin.ts`);
 *  - `oobCustody`  -> the key-safe MAC custody hydrated under the public replay key
 *    (`hydrateOobCustodyMacCustody`), then `oobBoundaryPinCausalRequest` (`tests/helpers/oob-boundary-causal-replay.ts`).
 * Fail closed: a record that is not exactly one well-formed legacy family, an unknown codec, or custody the host producer
 * would never arm (missing twin, run-foreign nonce, unattested document, missing stored write, ...) returns `null`, so
 * the caller keeps its `invalid_capsule` refusal. Nothing missing is invented: no seal, nonce, binding, peer
 * attestation, or control is supplied that the recorded legacy input did not carry. The capsule keeps the recorded
 * live verdict; replay re-judges the translated request on the untouched causal kernel.
 */
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
  KIS_RECORD_CODEC,
  type KernelInputSnapshotV1,
  type KisKernelResult,
  type KisPersona,
  replayKernelRecord,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisCausalProofInput } from '../../src/server/verify/replay/kis-causal-capsule.ts'
import {
  hydrateOobCustodyMacCustody,
  isKisOobCustodyCapsule,
} from '../../src/server/verify/replay/kis-oob-custody-capsule.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import { legacyBrowserPinRequest } from '../../tests/helpers/browser-exec-legacy-pin.ts'
import {
  type OobBoundaryPinInput,
  oobBoundaryPinCausalRequest,
} from '../../tests/helpers/oob-boundary-causal-replay.ts'

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v)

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
  if (!isKisOobCustodyCapsule(v.oobCustody)) return null
  const input = hydrateOobCustodyMacCustody(v.oobCustody)
  return oobBoundaryPinCausalRequest(input as unknown as OobBoundaryPinInput)
}

function recordedVerdictOf(v: Rec): KisKernelResult | null {
  const r = v.verdict
  if (!isRec(r) || typeof r.confirmed !== 'boolean' || typeof r.reason !== 'string') return null
  const optStr = (x: unknown): x is string | null => x === null || typeof x === 'string'
  if (!optStr(r.reasonCode) || !optStr(r.rejectedBy)) return null
  return { confirmed: r.confirmed, reasonCode: r.reasonCode, rejectedBy: r.rejectedBy, reason: r.reason }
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
