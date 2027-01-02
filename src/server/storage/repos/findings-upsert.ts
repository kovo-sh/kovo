/**
 * Findings repository, layer 4 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * finding record writes — `updateProposedFinding`, chain-duplicate lookup, and `upsertFindingRecord`.
 */
import { and, eq } from 'drizzle-orm'
import type { CodeLocation, Finding, VerificationTier } from '../../../domain.ts'
import {
  chainFindingDedupKey,
  findingStatusOrder,
  type FindingProvenance,
  type FindingVerificationClass,
} from '../../../report-summary.ts'
import { canonicalAliasOrigin, type OriginPolicy } from '../../core/dedup/composite-chain-dedup.ts'
import {
  FindingCodec,
  type RawFindingRow,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { computeFindingFingerprint, isOriginWideCwe } from '../../core/dedup/finding-fingerprint.ts'
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import * as tables from '../schema.ts'
import {
  assertConfirmedVerificationClass,
  verificationClassForFinding,
  type Run,
} from '../store-session.ts'
import { FindingsMutationsRepository, isConfirmedFloorFinding } from './findings-mutations.ts'

/** Statuses a merge may never implicitly move an existing `confirmed` row to (explicit demotion only). */
const IMPLICIT_CONFIRMED_DOWNGRADES: Readonly<Partial<Record<Finding['status'], true>>> = {
  pending: true,
  needs_review: true,
  inconclusive: true,
  static_verified: true,
}

/**
 * True when a write would silently downgrade a `confirmed` row. Upserts/merges are monotone; demoting a confirmed
 * claim goes only through the explicit, evented `finding.confirmation_conflict` mutation.
 */
export function isImplicitConfirmedDowngrade(
  existingStatus: Finding['status'] | undefined,
  incomingStatus: Finding['status'] | undefined,
): boolean {
  return (
    existingStatus === 'confirmed' &&
    Object.hasOwn(IMPLICIT_CONFIRMED_DOWNGRADES, incomingStatus ?? '')
  )
}

export abstract class FindingsUpsertRepository extends FindingsMutationsRepository {
  updateProposedFinding(
    run: Run,
    findingId: string,
    patch: {
      finding?: Partial<Finding>
      replaySpecId?: string
      sourceOrigins?: string[]
      verificationTier?: VerificationTier | null
      fingerprintHash?: string | null
      supersededByFindingId?: string | null
      counterevidence?: string | null
      confidenceRationale?: string | null
      severityChangeConditions?: string | null
      codeLocations?: CodeLocation[] | null
      parentFindingIds?: string[] | null
      verificationClass?: FindingVerificationClass
    },
  ): Finding {
    this.assertTenantRun(run.id)
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.findings)
          .where(and(eq(tables.findings.runId, run.id), eq(tables.findings.id, findingId)))
          .get()
        if (!existing) throw new Error('Finding not found.')

        // Floor-confirmed rows are immutable: later agent passes may add evidence elsewhere but can
        // never overwrite, downgrade or reclassify the floor's own runtime confirmation.
        // Pending or static_verified floor rows remain monotonically upgradable once runtime proof arrives.
        const title = hideSecrets(existing.finding.title, []) // hidden when the finding was stored
        const id = hideSecrets(existing.id, [])
        if (isConfirmedFloorFinding(existing)) {
          this.session.event(
            run.id,
            'finding.floor_preserved',
            hiddenText`Rejected update of floor-confirmed finding "${title}" (${id}); floor rows are immutable.`,
            { findingId: existing.id, provenance: 'floor' },
          )
          return existing.finding
        }

        const freshRun = this.session.db
          .select({ scopeRevision: tables.runs.scopeRevision })
          .from(tables.runs)
          .where(eq(tables.runs.id, run.id))
          .get()
        const currentScopeRevision = Math.max(
          run.scopeRevision,
          freshRun?.scopeRevision ?? run.scopeRevision,
        )

        const isExistingConfirmed = existing.finding.status === 'confirmed'
        const rawIncomingFinding: Partial<Finding> = patch.finding ? { ...patch.finding } : {}
        if (isImplicitConfirmedDowngrade(existing.finding.status, rawIncomingFinding.status)) {
          // Monotonicity: never implicitly downgrade a runtime-confirmed finding (static/pending/review/inconclusive).
          this.session.event(
            run.id,
            'finding.downgrade_blocked',
            hiddenText`Kept confirmed status of "${title}" (${id}); implicit downgrades are refused.`,
            { findingId: existing.id, refusedStatus: rawIncomingFinding.status },
          )
          delete rawIncomingFinding.status
        }
        const staysConfirmed =
          isExistingConfirmed &&
          (rawIncomingFinding.status === undefined || rawIncomingFinding.status === 'confirmed')
        if (isExistingConfirmed) {
          // H-4 / H-18: Never allow post-confirmation updates to mutate confirmed finding identity/severity/category.
          delete rawIncomingFinding.cwe
          delete rawIncomingFinding.origin
          delete rawIncomingFinding.title
          delete rawIncomingFinding.category
          delete rawIncomingFinding.severity
          delete rawIncomingFinding.fingerprintHash
          if (staysConfirmed && existing.replaySpecId) {
            delete rawIncomingFinding.replaySpecId
          }
        }
        const effectiveReplaySpecId =
          staysConfirmed && existing.replaySpecId
            ? existing.replaySpecId
            : (patch.replaySpecId ?? existing.replaySpecId)
        const mergedFinding: Finding = {
          ...existing.finding,
          ...rawIncomingFinding,
          id: existing.id,
          ...(effectiveReplaySpecId !== undefined && effectiveReplaySpecId !== null
            ? { replaySpecId: effectiveReplaySpecId }
            : {}),
          ...(patch.verificationTier != null ? { verificationTier: patch.verificationTier } : {}),
          ...(!isExistingConfirmed && patch.fingerprintHash !== undefined
            ? { fingerprintHash: patch.fingerprintHash }
            : {}),
          ...(patch.supersededByFindingId !== undefined
            ? { supersededByFindingId: patch.supersededByFindingId }
            : {}),
          ...(patch.counterevidence !== undefined
            ? { counterevidence: patch.counterevidence }
            : {}),
          ...(patch.confidenceRationale !== undefined
            ? { confidenceRationale: patch.confidenceRationale }
            : {}),
          ...(patch.severityChangeConditions !== undefined
            ? { severityChangeConditions: patch.severityChangeConditions }
            : {}),
          ...(patch.codeLocations != null ? { codeLocations: patch.codeLocations } : {}),
          evidenceIds: [
            ...new Set([...existing.finding.evidenceIds, ...(patch.finding?.evidenceIds ?? [])]),
          ],
          exchangeIds: [
            ...new Set([
              ...(existing.finding.exchangeIds ?? []),
              ...(patch.finding?.exchangeIds ?? []),
            ]),
          ],
          chainFactIds: [
            ...new Set([
              ...(existing.finding.chainFactIds ?? []),
              ...(patch.finding?.chainFactIds ?? []),
            ]),
          ],
          scopeRevision: Math.max(existing.finding.scopeRevision, currentScopeRevision),
        }
        // An explicit `null` patch clears the stored value.
        if (patch.verificationTier === null) delete mergedFinding.verificationTier
        if (patch.codeLocations === null) delete mergedFinding.codeLocations

        const cleanOrigins = [
          ...new Set([
            ...existing.sourceOrigins,
            ...(patch.sourceOrigins ?? []),
            ...(mergedFinding.origin ? [mergedFinding.origin] : []),
          ]),
        ]

        const parentFindingIds =
          patch.parentFindingIds !== undefined
            ? patch.parentFindingIds
              ? [...new Set(patch.parentFindingIds)]
              : null
            : existing.parentFindingIds
        if (mergedFinding.status === 'confirmed') {
          if (
            mergedFinding.verificationTier === 'static_verified' ||
            mergedFinding.verificationTier === undefined
          ) {
            mergedFinding.verificationTier =
              existing.findingKind === 'baseline_check' ? 'baseline_confirmed' : 'runtime_confirmed'
          }
          if (
            existing.finding.status === 'static_verified' &&
            rawIncomingFinding.runtimeProofGap === undefined
          ) {
            mergedFinding.runtimeProofGap = null
          }
        }
        const verificationClass = verificationClassForFinding(
          mergedFinding,
          patch.verificationClass,
          this.replaySpecOobBinding(run.id, effectiveReplaySpecId),
        )
        assertConfirmedVerificationClass(mergedFinding.status, verificationClass)
        if (mergedFinding.status === 'confirmed') {
          this.assertConfirmationEvidence(run.id, {
            findingId: existing.id,
            replaySpecId: effectiveReplaySpecId,
            verification: mergedFinding.verification,
            findingKind: existing.findingKind,
            verificationTier: mergedFinding.verificationTier ?? existing.verificationTier,
            provenance: isConfirmedFloorFinding(existing) ? 'floor' : null,
            status: existing.finding.status,
          })
        }
        const persistedFinding = {
          ...FindingCodec.withOperatorTriage(mergedFinding, existing.finding),
          provenance: existing.provenance,
          ...(parentFindingIds?.length ? { parentFindingIds } : {}),
          verificationStatus: verificationClass,
        } as Finding

        const nextVerificationTier =
          mergedFinding.status === 'confirmed'
            ? (mergedFinding.verificationTier ?? 'runtime_confirmed')
            : patch.verificationTier !== undefined
              ? patch.verificationTier
              : (mergedFinding.verificationTier ?? existing.verificationTier)
        const nextFingerprintHash =
          !isExistingConfirmed && patch.fingerprintHash !== undefined
            ? patch.fingerprintHash
            : (mergedFinding.fingerprintHash ?? existing.fingerprintHash)
        const nextSupersededBy =
          patch.supersededByFindingId !== undefined
            ? patch.supersededByFindingId
            : (mergedFinding.supersededByFindingId ?? existing.supersededByFindingId)
        const nextCounterevidence =
          patch.counterevidence !== undefined
            ? patch.counterevidence
            : (mergedFinding.counterevidence ?? existing.counterevidence)
        const nextConfidenceRationale =
          patch.confidenceRationale !== undefined
            ? patch.confidenceRationale
            : (mergedFinding.confidenceRationale ?? existing.confidenceRationale)
        const nextSeverityConditions =
          patch.severityChangeConditions !== undefined
            ? patch.severityChangeConditions
            : (mergedFinding.severityChangeConditions ?? existing.severityChangeConditions)
        const nextCodeLocations =
          patch.codeLocations !== undefined
            ? patch.codeLocations
            : (mergedFinding.codeLocations ?? existing.codeLocations)

        const encoded = FindingCodec.toUpdateColumns({
          finding: persistedFinding,
          replaySpecId: effectiveReplaySpecId ?? null,
          provenance: existing.provenance,
          parentFindingIds: parentFindingIds?.length ? parentFindingIds : null,
          verificationClass,
          sourceOrigins: cleanOrigins,
          verificationTier: nextVerificationTier,
          fingerprintHash: nextFingerprintHash,
          supersededByFindingId: nextSupersededBy,
          counterevidence: nextCounterevidence,
          confidenceRationale: nextConfidenceRationale,
          severityChangeConditions: nextSeverityConditions,
          codeLocations: nextCodeLocations,
        })

        FindingCodec.updateRow(this.session.client, run.id, existing.id, encoded)

        const nextTitle = hideSecrets(mergedFinding.title, []) // the patch may bring a new one
        this.session.event(
          run.id,
          'finding.updated',
          hiddenText`Updated finding "${nextTitle}" (${mergedFinding.status}).`,
          {
            findingId: mergedFinding.id,
            status: encoded.status,
            severity: encoded.severity,
            verificationTier: encoded.verification_tier ?? null,
            verificationClass: encoded.verification_class,
          },
        )
        return encoded.canonical
      },
      { behavior: 'immediate' },
    )
  }

  findDuplicateChainFinding(
    runId: string,
    goalRevision: number,
    candidate: Pick<Finding, 'origin' | 'cwe' | 'category' | 'title' | 'fingerprintHash'> & {
      endpoint?: string | null
      method?: string | null
      param?: string | null
      graphqlField?: string | null
    },
    excludeId?: string,
    originPolicy: OriginPolicy = this.resolveRunOriginPolicy(runId), // P2 Fix 2a: transcript-witnessed proxy aliases (default: the run's broker_exchanges-witnessed policy)
  ) {
    const originWide = isOriginWideCwe(candidate.cwe, candidate.category)
    const legacyKey = chainFindingDedupKey(candidate)
    const candidateHash =
      candidate.fingerprintHash ??
      (candidate.endpoint
        ? computeFindingFingerprint({
            origin: canonicalAliasOrigin(candidate.origin, originPolicy),
            cwe: candidate.cwe ?? null,
            category: candidate.category ?? null,
            endpoint: candidate.endpoint,
            method: candidate.method ?? null,
            param: candidate.param ?? null,
            graphqlField: candidate.graphqlField ?? null,
          }).hash
        : null)
    const candidateOrigin = candidate.origin.trim().toLowerCase(),
      candidateCwe = (candidate.cwe ?? '').trim().toUpperCase()
    const rows = this.session.db
      .select()
      .from(tables.findings)
      .where(
        and(
          eq(tables.findings.runId, runId),
          eq(tables.findings.goalRevision, goalRevision),
          eq(tables.findings.findingKind, 'multi_step_chain'),
        ),
      )
      .all()
    const matches = rows.filter(row => {
      if (row.id === excludeId || row.supersededByFindingId || row.finding.supersededByFindingId)
        return false
      if (
        originWide &&
        row.finding.origin.trim().toLowerCase() === candidateOrigin &&
        (row.finding.cwe ?? '').trim().toUpperCase() === candidateCwe
      )
        return true
      const rowHash = row.fingerprintHash ?? row.finding.fingerprintHash ?? null
      if (candidateHash && rowHash) return candidateHash === rowHash
      return !candidateHash && !rowHash && chainFindingDedupKey(row.finding) === legacyKey
    })
    if (!matches.length) return undefined
    return matches.sort(
      (a, b) => findingStatusOrder[a.finding.status] - findingStatusOrder[b.finding.status],
    )[0]
  }

  /** Persist or update a baseline or OOB-confirmed finding through the repository boundary. */
  upsertFindingRecord(input: {
    runId: string
    assetId: string
    goalRevision: number
    findingId: string
    existingId?: string | null
    checkId: string
    caseId: string
    findingKind: 'baseline_check' | 'multi_step_chain'
    replaySpecId?: string | null
    sourceOrigins: string[]
    verificationTier: VerificationTier | null
    provenance?: FindingProvenance
    verificationClass: FindingVerificationClass
    finding: Finding
  }): TriagedFinding {
    this.assertTenantRun(input.runId)
    return this.session.transaction(
      () => {
        const provenance = input.provenance ?? 'agent_only'
        const verificationClass = verificationClassForFinding(
          input.finding,
          input.verificationClass,
          this.replaySpecOobBinding(input.runId, input.replaySpecId),
        )
        assertConfirmedVerificationClass(input.finding.status, verificationClass)
        if (input.finding.status === 'confirmed') {
          this.assertConfirmationEvidence(input.runId, {
            findingId: input.findingId,
            replaySpecId: input.replaySpecId ?? null,
            verification: input.finding.verification,
            findingKind: input.findingKind,
            verificationTier: input.verificationTier,
            provenance,
            status: input.finding.status,
          })
        }
        if (input.existingId) {
          const priorRaw = this.session.client
            .prepare('SELECT * FROM findings WHERE run_id = ? AND id = ?')
            .get(input.runId, input.existingId) as RawFindingRow | undefined
          if (!priorRaw) {
            // `findings.id` is a global key: an id owned by another run is refused (never touched), an unknown id throws.
            const owned = this.session.client
              .prepare('SELECT 1 FROM findings WHERE id = ?')
              .get(input.existingId)
            if (!owned) throw new Error('Finding not found.')
            this.session.event(
              input.runId,
              'finding.cross_run_update_refused',
              hiddenText`Refused update of finding ${hideSecrets(input.existingId, [])}: it belongs to another run; writes are run-scoped.`,
              { findingId: input.existingId },
            )
            return FindingCodec.toUpdateColumns({
              finding: input.finding,
              verificationTier: input.verificationTier,
              verificationClass,
            }).canonical
          }
          const prior = FindingCodec.fromRow(priorRaw)
          const title = hideSecrets(prior.title, []) // hidden when the finding was stored
          const id = hideSecrets(prior.id, [])
          // Floor-confirmed rows are immutable to non-floor writers (same guard as `updateProposedFinding`).
          if (isConfirmedFloorFinding(prior) && provenance !== 'floor') {
            this.session.event(
              input.runId,
              'finding.floor_preserved',
              hiddenText`Rejected update of floor-confirmed finding "${title}" (${id}); floor rows are immutable.`,
              { findingId: prior.id, provenance: 'floor' },
            )
            return prior
          }
          if (isImplicitConfirmedDowngrade(prior.status, input.finding.status)) {
            this.session.event(
              input.runId,
              'finding.downgrade_blocked',
              hiddenText`Kept confirmed status of "${title}" (${id}); implicit downgrades are refused.`,
              { findingId: prior.id, refusedStatus: input.finding.status },
            )
            return prior
          }
          const encoded = FindingCodec.toUpdateColumns({
            finding: FindingCodec.withOperatorTriage(input.finding, prior),
            verificationTier: input.verificationTier,
            verificationClass,
          })
          FindingCodec.updateRow(this.session.client, input.runId, prior.id, encoded)
          return encoded.canonical
        }
        const encoded = FindingCodec.toRow({
          id: input.findingId,
          runId: input.runId,
          assetId: input.assetId,
          goalRevision: input.goalRevision,
          checkId: input.checkId,
          caseId: input.caseId,
          findingKind: input.findingKind,
          replaySpecId: input.replaySpecId ?? null,
          provenance,
          parentFindingIds: null,
          verificationClass,
          sourceOrigins: input.sourceOrigins,
          verificationTier: input.verificationTier,
          fingerprintHash: null,
          supersededByFindingId: null,
          counterevidence: null,
          confidenceRationale: null,
          severityChangeConditions: null,
          codeLocations: null,
          finding: input.finding,
        })
        FindingCodec.insertRow(this.session.client, encoded)
        return encoded.canonical
      },
      { behavior: 'immediate' },
    )
  }
}
