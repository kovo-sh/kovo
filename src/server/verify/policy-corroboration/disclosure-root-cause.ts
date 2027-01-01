/**
 * One unguarded route that answers several methods is one defect: a `GET` and a `POST` of one route that disclose the same
 * host mints to the same actors through the same cited lines are one root cause, so one conviction row. Which lines expose the data is known only once
 * a reviewer cited them and the host resolved them, so this is asked as a conviction settles, never before a review.
 *
 * Anything less than an exact match keeps its own row: another mint, another span, another origin, contract or actor scope (a
 * tenant filter leaves a role gap open), another route or protocol operation (a guard on one leaves the other open, even
 * behind one shared loader), a signed-in and a signed-out reader, two requests of one method, an operation the host could
 * not decode, or a disclosure that the probe's own decoded answer does not show.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { leadOperationKeyCovers, splitLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import { counterpartyMintsOf } from './readback-delta.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import type { JudgedAssessment } from './verdict.ts'
import { reviewTermsOf, type ReviewQuestion, type RoledCitation } from './verdict-facts-shared.ts'
import { isAnonymousKisFact, responseLeavesOf } from './wire-facts.ts'

const sealOf = (parts: readonly unknown[]): string =>
  createHash('sha256').update(JSON.stringify(parts)).digest('hex')

/**
 * A digest of the other principals' host mints the probe's own answer showed, and whether its sender was signed in; never a
 * mint itself. `none`: the effect is no such disclosure, or only raw bytes, a later read or a delivery shows it.
 */
export function disclosedMintSealOf(
  snapshot: KernelInputSnapshotV1,
  effect: LiveEffectWitness,
): string {
  if (effect.kind !== 'disclosure') return 'none'
  switch (effect.carrier.kind) {
    case 'opaque_bytes':
    case 'later_read_leaves':
    case 'sealed_delivery':
      return 'none'
    case 'decoded_leaves': {
      const probe = snapshot.facts.find(f => f.exchangeId === effect.probeExchangeId)
      const shown = probe === undefined ? null : responseLeavesOf(probe)
      if (probe === undefined || (shown?.kind !== 'json' && shown?.kind !== 'markup')) return 'none'
      const mints = counterpartyMintsOf(snapshot, probe, shown.leaves)
      return mints.length === 0
        ? 'none'
        : sealOf([isAnonymousKisFact(snapshot, probe), [...new Set(mints)].toSorted()])
    }
    default:
      return assertNever(effect.carrier, 'MintCarrier')
  }
}

/** The root cause of one convicted disclosure; `none`: it is known by its own lead alone. */
export function disclosureRootCauseOf(
  {
    lead,
    question,
    disclosedMintSeal,
  }: {
    readonly lead: Pick<StoredVerificationLead, 'origin' | 'operationKey'>
    readonly question: ReviewQuestion
    readonly disclosedMintSeal: string
  },
  { citedSpans }: Pick<JudgedAssessment, 'citedSpans'>,
  /** The reply's citations, which the verified spans of a conviction follow one by one. */
  citations: readonly Pick<RoledCitation, 'role'>[],
): string {
  const { operationKey } = lead
  // An undecoded key does not even cover itself: two such requests may be two operations.
  if (disclosedMintSeal === 'none' || !leadOperationKeyCovers(operationKey, operationKey))
    return 'none'
  const { contract, actor } = reviewTermsOf(question)
  const exposing = citedSpans.flatMap((s, i) =>
    citations[i]?.role === 'unguarded_path'
      ? [JSON.stringify([s.path, s.startLine, s.endLine, s.spanSha256])]
      : [],
  )
  return exposing.length === 0
    ? 'none'
    : sealOf([
        normalizeOrigin(lead.origin),
        splitLeadOperationKey(operationKey).path,
        contract,
        actor,
        disclosedMintSeal,
        [...new Set(exposing)].toSorted(),
      ])
}

/** A recorded conviction that stands for a root cause. */
export interface StandingRootCause {
  readonly rootCause: string
  readonly leadId: string
  readonly method: string
}

/** Whether a conviction is a row of its own, or the root cause another lead's row already stands for. */
export type RootCauseStanding =
  | { readonly kind: 'own'; readonly rootCause: string }
  | { readonly kind: 'folded'; readonly rootCause: string; readonly reviewedAs: string }

/** The root causes the run's convictions stand for: those of earlier closes, then each one this pass records. */
export function createRootCauses(recorded: readonly StandingRootCause[]) {
  const standing = [...recorded]
  return {
    standingOf: (
      rootCause: string,
      { id, method }: Pick<StoredVerificationLead, 'id' | 'method'>,
    ): RootCauseStanding => {
      const same = rootCause === 'none' ? [] : standing.filter(s => s.rootCause === rootCause)
      // A lead whose own row stands keeps it, whatever else shares its cause.
      const other = same.some(s => s.leadId === id)
        ? undefined
        : same.find(s => s.method.toUpperCase() !== method.toUpperCase())
      return other === undefined
        ? { kind: 'own', rootCause }
        : { kind: 'folded', rootCause, reviewedAs: other.leadId }
    },
    recorded: (rootCause: string, lead: Pick<StoredVerificationLead, 'id' | 'method'>): void => {
      if (rootCause !== 'none') standing.push({ rootCause, leadId: lead.id, method: lead.method })
    },
  }
}
export type RootCauses = ReturnType<typeof createRootCauses>
