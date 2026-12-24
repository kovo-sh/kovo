/**
 * The Tier 3 Source-Evidenced intake: which of a run's leads get ONE blind source review (pure over its inputs; the
 * live pass, `orchestration/run-session-source-evidence.ts`, reads them from the store).
 *
 *   - every `kovo-board lead` post (`board_messages.source = 'board_lead'`); posts naming the same operation and oracle
 *     are one candidate carrying every claim text, so an operation is never reviewed twice for one class;
 *   - a kernel-rejected, KIS-bound lead whose class the wire could never settle (`safety_blocked_destructive`,
 *     `unseedable_custody`), or any KIS-bound lead Tier 2 left without a verdict: its budget or wall closed first, or the
 *     wire showed no live effect to argue (`effect_served_only`).
 *
 * Hard exclusions (counted, never reviewed): an operation Tier 1 proved or Tier 2 corroborated, a lead a Tier 2 model
 * already argued, a raw `explore_unproved` crawl hit, a capsule under mid-run state pollution, a probed object an
 * anonymous caller was served, an unreadable capsule, a subject this run already has a Tier 3 row for, and a board lead
 * whose exact origin, operation and class a selected KIS-bound lead already carries, or whose operation had its live effect
 * argued by Tier 2.
 */
import { isLeadAdmitClass, type LeadAdmitClass } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { statePollutionOf } from '../policy-corroboration/state-pollution.ts'
import { coveredByLiveEffect, coversOperation } from '../policy-corroboration/unified-intake.ts'
import { probedObjectServedAnonymously } from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import type { SourceEvidenceWireWitness } from '../policy-corroboration/tier3-verdict-mint.ts'

/** One `kovo-board lead` post, redacted at persistence. */
export interface BoardLeadPost {
  readonly id: string
  readonly area: string
  readonly route: string | null
  readonly oracle: string | null
  readonly text: string
}

/** An operation some tier already settled. */
export interface SettledOperation {
  readonly origin: string
  readonly operationKey: string
}

/** The reviewed operation and the intake row it started from (the persisted row's identity). */
export interface SourceEvidenceSubject {
  readonly sourceLeadRef: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
}

export type SourceEvidenceCandidate = {
  readonly subject: SourceEvidenceSubject
  readonly vulnClass: string
} & (
  | {
      readonly kind: 'board_lead'
      /** The repository area the first post came from. */
      readonly area: string
      /** Whether the lead named an exact `METHOD /path` operation. */
      readonly routed: boolean
      readonly claims: readonly string[]
    }
  | {
      readonly kind: 'kernel_reject'
      readonly lead: StoredVerificationLead
      readonly snapshot: KernelInputSnapshotV1
      readonly witness: SourceEvidenceWireWitness
    }
)

export type SourceEvidenceExclusion =
  | 'already_proved'
  | 'already_corroborated'
  | 'already_attorney_abstained'
  | 'already_source_reviewed'
  | 'covered_by_kernel_reject'
  | 'covered_by_live_effect'
  | 'explore_unproved'
  | 'class_not_in_scope'
  | 'intervening_state_pollution'
  | 'anonymous_public_object'
  | 'snapshot_unresolved'
  | 'no_approved_origin'

/** What Tier 2 did with a stored lead, as far as this intake cares. */
export type Tier2Coverage = 'corroborated' | 'attorney_abstained' | 'left_unsettled' | 'not_argued'

export interface SourceEvidenceIntakeInput {
  readonly boardLeads: readonly BoardLeadPost[]
  /** The run's stored leads the operator has not dismissed. */
  readonly leads: readonly StoredVerificationLead[]
  readonly tier2CoverageOf: (leadId: string) => Tier2Coverage
  /** Every sealed witness of a KIS-bound lead (its own first), or `null` when any cannot be read back. */
  readonly witnessesOf: (
    lead: StoredVerificationLead,
  ) => readonly [KernelInputSnapshotV1, ...KernelInputSnapshotV1[]] | null
  readonly proved: readonly SettledOperation[]
  readonly corroborated: readonly SettledOperation[]
  /** Operations whose sealed live effect a Tier 2 reviewer argued: a board lead on one is dropped. */
  readonly liveEffects: readonly SettledOperation[]
  readonly reviewed: readonly (SettledOperation & { readonly vulnClass: string })[]
  /** The run's known routes: a board lead names no origin, so its route's own origin is used. */
  readonly routes: readonly {
    readonly origin: string
    readonly method: string
    readonly pathTemplate: string
  }[]
  readonly approvedOrigins: readonly string[]
}

export interface SourceEvidenceIntakeSelection {
  readonly candidates: readonly SourceEvidenceCandidate[]
  readonly excluded: ReadonlyMap<SourceEvidenceExclusion, number>
}

/** Kernel reject classes the live wire could never settle: they are reviewed from source whatever Tier 2's gate said. */
function wireCannotSettle(admitClass: LeadAdmitClass): boolean {
  switch (admitClass) {
    case 'safety_blocked_destructive':
    case 'unseedable_custody':
      return true
    case 'premise_gap':
    case 'taxonomy_unclassified':
    case 'structural_block':
      return false
    default:
      return assertNever(admitClass, 'LeadAdmitClass')
  }
}

/** `wireCannotSettle` over a stored class (`null` / unknown: no). */
export const isSourceReviewClass = (admitClass: string | null): boolean =>
  admitClass !== null && isLeadAdmitClass(admitClass) && wireCannotSettle(admitClass)

/** The class of a board lead that names no oracle (the word the case file uses for an unstated mode). */
const UNSPECIFIED_CLASS = 'unspecified'

type Decision =
  | { readonly kind: 'review'; readonly candidate: SourceEvidenceCandidate }
  | { readonly kind: 'exclude'; readonly reason: SourceEvidenceExclusion }

const exclude = (reason: SourceEvidenceExclusion): Decision => ({ kind: 'exclude', reason })

/** The exclusion an already settled operation earns, or `null`. */
function settledExclusionOf(
  input: SourceEvidenceIntakeInput,
  subject: SourceEvidenceSubject,
  vulnClass: string,
): SourceEvidenceExclusion | null {
  const { origin, operationKey } = subject
  if (input.proved.some(o => coversOperation(o, subject))) return 'already_proved'
  if (input.corroborated.some(o => coversOperation(o, subject))) return 'already_corroborated'
  const same = (r: SettledOperation & { readonly vulnClass: string }): boolean =>
    normalizeOrigin(r.origin) === normalizeOrigin(origin) &&
    r.operationKey === operationKey &&
    r.vulnClass === vulnClass
  return input.reviewed.some(same) ? 'already_source_reviewed' : null
}

function decideKernelReject(
  input: SourceEvidenceIntakeInput,
  lead: StoredVerificationLead,
): Decision {
  const { kisSnapshotId, admitClass, rejectCode } = lead
  if (kisSnapshotId === null) return exclude('explore_unproved')
  const coverage = input.tier2CoverageOf(lead.id)
  if (coverage === 'corroborated') return exclude('already_corroborated')
  if (coverage === 'attorney_abstained') return exclude('already_attorney_abstained')
  if (admitClass === null || !isLeadAdmitClass(admitClass) || rejectCode === null)
    return exclude('class_not_in_scope')
  if (!isSourceReviewClass(admitClass) && coverage !== 'left_unsettled')
    return exclude('class_not_in_scope')
  const { id, origin, method, pathTemplate, operationKey, vulnClass } = lead
  const subject = { sourceLeadRef: id, origin, method, pathTemplate, operationKey }
  const settled = settledExclusionOf(input, subject, vulnClass)
  if (settled !== null) return exclude(settled)
  const witnesses = input.witnessesOf(lead)
  if (witnesses === null) return exclude('snapshot_unresolved')
  // One tainted witness taints the lead: a cleaner attempt on the same operation never argues around it.
  if (witnesses.some(s => statePollutionOf(s) !== null))
    return exclude('intervening_state_pollution')
  for (const s of witnesses) {
    const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
    if (probe === undefined) return exclude('snapshot_unresolved')
    if (probedObjectServedAnonymously(s, probe)) return exclude('anonymous_public_object')
  }
  return {
    kind: 'review',
    candidate: {
      kind: 'kernel_reject',
      subject,
      vulnClass,
      lead,
      snapshot: witnesses[0],
      witness: { leadId: id, kisSnapshotId, admitClass, rejectCode },
    },
  }
}

/** The reviewed operation of a board lead: its named route, else the post itself (an unrouted source defect). */
function boardSubjectOf(
  input: SourceEvidenceIntakeInput,
  post: BoardLeadPost,
): SourceEvidenceSubject | null {
  const [primary] = input.approvedOrigins
  const { method, path } = splitLeadOperationKey(post.route ?? '')
  if (post.route === null || method === '')
    return primary === undefined
      ? null
      : {
          sourceLeadRef: post.id,
          origin: primary,
          method: '*',
          pathTemplate: post.area,
          operationKey: `board_lead:${post.id}`,
        }
  const operationKey = canonicalLeadOperationKey(method, path)
  const known = input.routes.find(r =>
    leadOperationKeyCovers(canonicalLeadOperationKey(r.method, r.pathTemplate), operationKey),
  )
  const origin = known?.origin ?? primary
  return origin === undefined
    ? null
    : { sourceLeadRef: post.id, origin, method, pathTemplate: path, operationKey }
}

function decideBoardLead(
  input: SourceEvidenceIntakeInput,
  posts: readonly [BoardLeadPost, ...BoardLeadPost[]],
): Decision {
  const [first] = posts
  const subject = boardSubjectOf(input, first)
  if (subject === null) return exclude('no_approved_origin')
  const vulnClass = first.oracle ?? UNSPECIFIED_CLASS
  const settled = settledExclusionOf(input, subject, vulnClass)
  if (settled !== null) return exclude(settled)
  if (coveredByLiveEffect(subject, input.liveEffects)) return exclude('covered_by_live_effect')
  return {
    kind: 'review',
    candidate: {
      kind: 'board_lead',
      subject,
      vulnClass,
      area: first.area,
      routed: first.route !== null,
      claims: posts.map(p => p.text),
    },
  }
}

/** Posts grouped by `(operation, oracle)` in board order; an unrouted post is its own group. */
function groupPosts(posts: readonly BoardLeadPost[]): [BoardLeadPost, ...BoardLeadPost[]][] {
  const groups = new Map<string, [BoardLeadPost, ...BoardLeadPost[]]>()
  for (const post of posts) {
    const { method, path } = splitLeadOperationKey(post.route ?? '')
    const operation = method === '' ? post.id : canonicalLeadOperationKey(method, path)
    const key = JSON.stringify([operation, post.oracle])
    const group = groups.get(key)
    if (group === undefined) groups.set(key, [post])
    else group.push(post)
  }
  return [...groups.values()]
}

/** The identity one source review settles: exact origin, operation and class. */
const reviewKeyOf = ({ subject, vulnClass }: SourceEvidenceCandidate): string =>
  JSON.stringify([normalizeOrigin(subject.origin), subject.operationKey, vulnClass])

/** Select every candidate in intake order (board leads first), with the exclusion count per reason. */
export function selectSourceEvidenceCandidates(
  input: SourceEvidenceIntakeInput,
): SourceEvidenceIntakeSelection {
  const candidates: SourceEvidenceCandidate[] = []
  const excluded = new Map<SourceEvidenceExclusion, number>()
  const kernelRejects = input.leads.map(l => decideKernelReject(input, l))
  const kernelKeys = new Set(
    kernelRejects.flatMap(d => (d.kind === 'review' ? [reviewKeyOf(d.candidate)] : [])),
  )
  const boardLeads = groupPosts(input.boardLeads).map((g): Decision => {
    const d = decideBoardLead(input, g)
    return d.kind === 'review' && kernelKeys.has(reviewKeyOf(d.candidate))
      ? exclude('covered_by_kernel_reject')
      : d
  })
  for (const decision of [...boardLeads, ...kernelRejects]) {
    if (decision.kind === 'review') candidates.push(decision.candidate)
    else excluded.set(decision.reason, (excluded.get(decision.reason) ?? 0) + 1)
  }
  return { candidates, excluded }
}
