/**
 * Producer-side copy of a kernel-confirmed finding (C27 W1 CVSS cut-over, layer `verify`).
 *
 * `FindingSink.confirm` is the ONE severity / CVSS v3.1 writer: it calibrates every confirmed outcome through
 * `confirmedCvssOf` (below) over the host-verified receipt. Producers still owe a schema-valid `severity` on the replay
 * spec and finding copy they hand the sink; they read it here, from the SAME engine over the SAME receipt provenance
 * (verified class, terminal method, `requiredRole` / `resourceTenant`, host-custody `secret_disclosed`), so a persisted
 * replay spec never disagrees with its finding row and no producer hardcodes, guesses, or trusts a worker band.
 */
import type { Finding, HttpMethod } from '../../domain.ts'
import type { RoleName } from '../oracle-invariants.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import { deriveVerifiedCvss31, type VerifiedCvss31 } from './cvss-v31.ts'

/** Band of a confirmed class with no registered CVSS v3.1 profile; the sink keeps it and attaches no score. */
export const UNCALIBRATED_CONFIRMED_SEVERITY: Finding['severity'] = 'medium'

type ReceiptProvenance = Partial<
  Pick<
    ReplayProofReceiptRow['receipt'],
    'target' | 'requiredRole' | 'resourceTenant' | 'oracleEvents'
  >
>

export interface ConfirmedSeverityInput {
  /** Outcome class (the receipt's verified class wins, exactly as in `FindingSink.confirm`). */
  readonly vulnClass: string
  /** Confirmed terminal method; absent when the producer claims no state-changing effect (scored as a read). */
  readonly method?: string
  readonly receipt?: {
    readonly receipt?: ReceiptProvenance
    readonly verification?: Partial<
      Pick<ReplayProofReceiptRow['verification'], 'confirmed' | 'vulnClass'>
    >
  }
  /** Host-built receipt (kernel / matrix custody): only then may its `secret_disclosed` event mark sensitive data. */
  readonly hostCustody: boolean
}

/** Deterministic CVSS v3.1 of a confirmed outcome, or `null` when its verified class has no calibrated profile. */
export function confirmedCvssOf(input: ConfirmedSeverityInput): VerifiedCvss31 | null {
  const provenance: ReceiptProvenance = input.receipt?.receipt ?? {}
  const verification = input.receipt?.verification
  const sensitive =
    input.hostCustody &&
    verification?.confirmed === true &&
    (provenance.oracleEvents ?? []).includes('secret_disclosed')
  return deriveVerifiedCvss31({
    vulnClass: verification?.vulnClass || input.vulnClass,
    method: provenance.target?.method || input.method || 'GET',
    authenticatedActor: Boolean(provenance.requiredRole || provenance.resourceTenant),
    crossTenant: Boolean(provenance.resourceTenant),
    ...(sensitive ? { effectDataClass: 'sensitive' as const } : {}),
  })
}

/** Severity band a producer hands `FindingSink.confirm` (identical to the band the sink calibrates). */
export function calibratedConfirmedSeverity(input: ConfirmedSeverityInput): Finding['severity'] {
  return confirmedCvssOf(input)?.severity ?? UNCALIBRATED_CONFIRMED_SEVERITY
}

/**
 * Host-resolved actor of the confirming probe exchange (fact-log persona provenance, never worker prose). `attested`
 * persists its privilege as the receipt's `requiredRole`, so `confirmedCvssOf` scores an authenticated actor `PR:L`;
 * `unattested` (anonymous, or no host-resolved privilege) persists none and scores `PR:N`.
 */
export type KernelCustodyActor =
  | { readonly kind: 'attested'; readonly privilege: RoleName }
  | { readonly kind: 'unattested' }

/** Host custody verdict of one confirmed operation, as a kernel producer records it. */
export interface KernelCustodyReceiptInput {
  readonly vulnClass: string
  readonly target: ReplayProofReceiptRow['receipt']['target']
  readonly exchangeIds: readonly string[]
  /** Host-recorded OOB callback events the kernel cited (empty only when the confirmation cited none). */
  readonly oobEventIds: readonly string[]
  readonly actor: KernelCustodyActor
  readonly confirmed: boolean
  readonly rule: string
  /** Redacted kernel reason (also the receipt's claimed delta). */
  readonly reason: string
  readonly observed: string
}

/** Host-built receipt row of a kernel custody verdict (no browser custody; expected outcome `confirmed`). */
export function kernelCustodyReceiptRow(input: KernelCustodyReceiptInput): ReplayProofReceiptRow {
  const { vulnClass, reason } = input
  return {
    receipt: {
      vulnClass,
      target: input.target,
      exchangeIds: [...input.exchangeIds],
      oobEventIds: [...input.oobEventIds],
      browserTraceIds: [],
      claimedDelta: reason,
      ...custodyActorProvenance(input.actor),
    },
    verification: {
      confirmed: input.confirmed,
      vulnClass,
      rule: input.rule,
      reason,
      observed: input.observed,
      expected: 'confirmed',
    },
  }
}

function custodyActorProvenance(
  actor: KernelCustodyActor,
): Pick<ReplayProofReceiptRow['receipt'], 'requiredRole'> {
  switch (actor.kind) {
    case 'attested':
      return { requiredRole: actor.privilege }
    case 'unattested':
      return {}
    default: {
      const unknown: never = actor
      throw new Error(`Unknown kernel custody actor: ${JSON.stringify(unknown)}`)
    }
  }
}

/** Copy of a confirmed single-operation proof (the probe plus its same-request control replay step). */
export interface ConfirmedProbeSpecInput {
  readonly origin: string
  readonly method: HttpMethod
  readonly pathAndQuery: string
  readonly stepDescription: string
  readonly title: string
  readonly category: DeclarativeReplaySpec['category']
  readonly cwe: string
  readonly severity: Finding['severity']
  readonly severityRationale: string
  readonly impact: string
  readonly remediation: string
  readonly recheckInstructions: string
}

/** Two-step `http_chain` replay spec of a host-confirmed single-operation proof (shared by kernel custody producers). */
export function buildConfirmedProbeReplaySpec(
  input: ConfirmedProbeSpecInput,
): DeclarativeReplaySpec {
  const { origin, method, pathAndQuery } = input
  const step = {
    id: 'proof_1',
    role: 'probe' as const,
    description: input.stepDescription,
    request: { origin, method, pathAndQuery, followRedirects: false },
  }
  return {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin,
    title: input.title,
    category: input.category,
    cwe: input.cwe,
    severity: input.severity,
    severityRationale: input.severityRationale,
    impact: input.impact,
    remediation: input.remediation,
    recheckInstructions: input.recheckInstructions,
    steps: [step, { ...step, id: 'proof_2', role: 'control' as const }],
  }
}
