/**
 * P2-2B-5: builds a recorded `schemaVersion: 1` `oobCustody` capsule (the retired `captureOobCustodySnapshot` shape)
 * from a legacy `oobBoundaryPins` input, so the offline upcaster (`scripts/lib/proof-gt-legacy-v1-upcast.mts`) is
 * tested against what production recorded before `kis-oob-custody-capsule.ts` was deleted: `hmacKey` dropped, one MAC
 * verdict per named token judged by the kernel's own verifier, plus the key's strength class.
 */
import { verifySignedOobCustodyToken } from '../../src/server/kernel/oracles/flow-canary.ts'
import type { OobBoundaryPinInput } from '../../scripts/lib/legacy-oob-boundary-causal.ts'
import {
  OOB_TOKEN_SCHEME,
  type LegacyOobCustodyCapsule,
  type LegacyOobMacVerdict,
} from '../../scripts/lib/proof-gt-legacy-v1-upcast.mts'

type Arm = OobBoundaryPinInput['probe']
const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const armsOf = (input: OobBoundaryPinInput): Arm[] =>
  [input.probe, input.inertControl].filter((a): a is Arm => isRec(a))

/** Every string token the input names (arm tokens, collector hits, receipts, the replay ledger). */
function tokensOf(input: OobBoundaryPinInput): string[] {
  const out = new Set<string>()
  const add = (v: unknown) => {
    if (typeof v === 'string' && v) out.add(v)
  }
  for (const arm of armsOf(input)) {
    add(arm.token)
    for (const h of arm.oobHits) if (isRec(h)) add(h.token)
  }
  for (const t of input.consumedTokens ?? []) add(t)
  const b = input.boundary
  if (b) {
    if (b.readback) add(b.readback.receipt.token)
    for (const r of b.imdsReceipts ?? []) add(r.token)
    const d = b.directInternalControl
    if (d) {
      add(d.sentinelToken)
      for (const r of d.listenerReceipts) add(r.token)
    }
  }
  return [...out]
}

const issuedAtOf = (token: string): number | null => {
  const parts = token.split('.')
  const at = parts.length === 3 && parts[0] === OOB_TOKEN_SCHEME ? Number(parts[1]) : Number.NaN
  return Number.isSafeInteger(at) ? at : null
}

const verify = (
  token: string,
  runNonce: string,
  arm: Pick<Arm, 'exchangeId' | 'origin'>,
  key: unknown,
  at: number,
) =>
  verifySignedOobCustodyToken(token, {
    runNonce,
    probeExchangeId: arm.exchangeId,
    targetOrigin: arm.origin,
    hmacKey: key as OobBoundaryPinInput['hmacKey'],
    receivedAtMs: at,
    consumedTokens: new Set<string>(),
  })

/** Capture: drop `hmacKey`, keep one MAC verdict per named token. */
function sealMacCustody(input: OobBoundaryPinInput): LegacyOobCustodyCapsule {
  const { hmacKey, ...rest } = input
  const verdicts = tokensOf(input).map((token): LegacyOobMacVerdict => {
    const issuedAtMs = issuedAtOf(token)
    const arm =
      issuedAtMs === null
        ? undefined
        : armsOf(input).find(a => verify(token, input.runId, a, hmacKey, issuedAtMs).ok)
    return arm && issuedAtMs !== null
      ? { kind: 'signed', token, exchangeId: arm.exchangeId, origin: arm.origin, issuedAtMs }
      : { kind: 'unsigned', token }
  })
  const probe = `${OOB_TOKEN_SCHEME}.${'0'.repeat(13)}.${'A'.repeat(43)}`
  const keyCode = verify(
    probe,
    'kis-key-class',
    { exchangeId: 'kis-key-class', origin: 'http://kis-key-class.invalid' },
    hmacKey,
    0,
  )
  const keyClass = keyCode.reasonCode === 'oob_weak_key' ? 'weak' : 'strong'
  return { ...rest, macCustody: { keyClass, verdicts } }
}

/** The retired `schemaVersion: 1` `oob_custody` capsule shape, as recorded (plain JSON). */
export function legacyOobCapsule(
  input: OobBoundaryPinInput,
  verdict: { readonly confirmed: boolean; readonly reasonCode: string },
): Record<string, unknown> {
  const reasonCode = verdict.confirmed ? null : verdict.reasonCode
  return {
    schemaVersion: 1,
    oracle: 'oob_custody',
    opId: null,
    outcome: verdict.confirmed ? 'confirmed' : 'rejected',
    reasonCode,
    failedStage: null,
    facts: [],
    personas: [],
    claims: {
      probe: input.probe.exchangeId,
      controls: input.inertControl ? [input.inertControl.exchangeId] : [],
      anonControls: [],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: verdict.confirmed,
      reasonCode,
      rejectedBy: reasonCode,
      reason: 'recorded',
    },
    oobCustody: sealMacCustody(input),
  }
}
