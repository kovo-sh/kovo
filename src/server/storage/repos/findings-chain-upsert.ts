/**
 * Chain-finding upserts behind `FindingsRepository.upsertChainFinding` (`./findings.ts`): duplicate
 * merge onto the canonical row, floor-row immutability, monotonic provenance (`floor` /
 * `chain_from_floor` / `agent_only`), the confirmed-evidence chokepoint, and row persistence.
 * Facade collaborators arrive via `FindingsFacadeHost`.
 */
import { and, eq, inArray, ne } from 'drizzle-orm'
import type { Finding, VerificationTier } from '../../../domain.ts'
import { chainFindingDedupKey, type FindingProvenance } from '../../../report-summary.ts'
import {
  mergeChainFindingWithCompositeUpgrade,
  type OriginPolicy,
} from '../../core/dedup/composite-chain-dedup.ts'
import {
  resolveFindingChainPromotion,
  withAssessmentSnapshot,
} from '../../core/dedup/finding-chain-promotion.ts'
import {
  FindingCodec,
  type OperatorTriage,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import {
  asStoredFinding,
  storedFindingIdOf,
  type StoredFindingId,
} from '../../core/ids/finding-id.ts'
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import * as tables from '../schema.ts'
import {
  InvariantError,
  assertConfirmedVerificationClass,
  verificationClassForFinding,
  type FindingProvenanceOptions,
  type Run,
} from '../store-session.ts'
import { rekeyFindingProveArtifact } from './finding-prove-artifacts.ts'
import { isConfirmedFloorFinding } from './findings-mutations.ts'
import { isImplicitConfirmedDowngrade } from './findings-upsert.ts'
import type { FindingsFacadeHost } from './findings-host.ts'

/**
 * Resolve monotonic provenance for a persisted finding:
 *  - `floor` rows stay `floor`,
 *  - `chain_from_floor` requires >=1 confirmed floor parent AND a distinct dedupe key,
 *  - everything else is `agent_only`.
 */
/** Drops `cwe`/`category` so a merge can take them wholly from the canonical row. */
function withoutIdentityKeys(finding: Finding): Omit<Finding, 'cwe' | 'category'> {
  const { cwe: _cwe, category: _category, ...rest } = finding
  return rest
}

function resolveFindingProvenance(
  host: FindingsFacadeHost,
  runId: string,
  finding: Finding,
  targetRow: typeof tables.findings.$inferSelect | undefined,
  requested: FindingProvenance | undefined,
  parentFindingIds: readonly string[] | null | undefined,
): FindingProvenance {
  if (isConfirmedFloorFinding(targetRow)) return 'floor'
  if (requested === 'floor') return 'floor'
  if (requested === 'chain_from_floor' || (parentFindingIds?.length ?? 0) > 0) {
    return chainFromFloorIsValid(host, runId, finding, parentFindingIds)
      ? 'chain_from_floor'
      : 'agent_only'
  }
  return 'agent_only'
}

function chainFromFloorIsValid(
  host: FindingsFacadeHost,
  runId: string,
  finding: Finding,
  parentFindingIds: readonly string[] | null | undefined,
): boolean {
  const ids = [
    ...new Set((parentFindingIds ?? []).filter(id => typeof id === 'string' && id.length > 0)),
  ]
  if (!ids.length) return false
  const rows = host.session.db
    .select()
    .from(tables.findings)
    .where(and(eq(tables.findings.runId, runId), inArray(tables.findings.id, ids)))
    .all()
  const floorParents = rows.filter(
    row =>
      row.provenance === 'floor' &&
      row.verificationClass === 'runtime_confirmed' &&
      row.finding.status === 'confirmed',
  )
  if (!floorParents.length) return false
  // A chain must prove a distinct downstream target/privilege boundary: the dedupe key must
  // differ from EVERY floor parent; matching any one of them means it is that finding re-discovered.
  const incomingKey = finding.fingerprintHash ?? chainFindingDedupKey(finding)
  return floorParents.every(parent => {
    const parentKey =
      parent.fingerprintHash ??
      parent.finding.fingerprintHash ??
      chainFindingDedupKey(parent.finding)
    return parentKey !== incomingKey
  })
}

export function upsertChainFindingWith(
  host: FindingsFacadeHost,
  run: Run,
  assetId: string,
  finding: Finding,
  replaySpecId: string,
  sourceOrigins: string[],
  options: FindingProvenanceOptions & { originPolicy?: OriginPolicy } = {},
): TriagedFinding & { readonly id: StoredFindingId } {
  const originPolicy = host.resolveRunOriginPolicy(run.id, options.originPolicy) // asserts the tenant run; derived before the tx so pending exchanges flush
  return host.session.transaction(
    () => {
      const byId = host.session.db
        .select()
        .from(tables.findings)
        .where(eq(tables.findings.id, finding.id))
        .get()
      // `findings.id` is a global key: an id owned by another run is never merged, updated or deleted from here.
      if (byId && byId.runId !== run.id) {
        throw new InvariantError(
          'invariant.cross_run_finding_id',
          `Invariant: finding id ${finding.id} belongs to another run; chain upserts are run-scoped.`,
        )
      }
      const dupRow = host.findDuplicateChainFinding(
        run.id,
        run.goalRevision,
        finding,
        byId?.id,
        originPolicy,
      )

      // When a finding updates by ID and a separate duplicate row already exists for the same (origin, cwe),
      // merge into the canonical duplicate row (especially if confirmed) and remove the redundant row.
      // A4: keep resolveProofChainShape single-hop proofs kind-less; legacy callers default to chain
      const incomingKind: Finding['findingKind'] =
        finding.findingKind ??
        (((ev?: { multiStepChain?: unknown; hopCount?: unknown }) =>
          ev?.multiStepChain === false || (typeof ev?.hopCount === 'number' && ev.hopCount < 2))(
          (finding as { evidence?: { multiStepChain?: unknown; hopCount?: unknown } }).evidence,
        )
          ? undefined
          : 'multi_step_chain')
      const incoming: Finding = {
        ...finding,
        ...(incomingKind !== undefined ? { findingKind: incomingKind } : {}),
        replaySpecId,
      }

      const targetRow = (() => {
        if (byId && dupRow) {
          // Keep whichever row is confirmed first, otherwise keep dupRow as the canonical earlier record
          return byId.finding.status === 'confirmed' && dupRow.finding.status !== 'confirmed'
            ? byId
            : dupRow
        }
        return byId ?? dupRow
      })()

      const redundantRow = byId && dupRow ? (targetRow?.id === byId.id ? dupRow : byId) : undefined

      // Monotonicity: a floor-confirmed row is immutable. An agent re-discovery of the same
      // canonical dedupe key is suppressed as a no-op — never overwritten, never duplicated.
      // Pending or static_verified floor rows remain monotonically upgradable once runtime proof arrives.
      const targetIsFloorConfirmed = isConfirmedFloorFinding(targetRow)
      if (targetRow && targetIsFloorConfirmed && options.provenance !== 'floor') {
        // The row stays as it is, but the new proof is its proof too. An id with a row of its own keeps what it has.
        if (!byId) moveProofAndChildren(host, run.id, finding.id, storedFindingIdOf(targetRow))
        const title = hideSecrets(targetRow.finding.title, []) // hidden when the finding was stored
        const id = hideSecrets(targetRow.id, [])
        host.session.event(
          run.id,
          'finding.floor_preserved',
          hiddenText`Ignored agent re-discovery of floor-confirmed finding "${title}" (${id}); floor rows are immutable.`,
          { findingId: targetRow.id, suppressedFindingId: finding.id, provenance: 'floor' },
        )
        return asStoredFinding(targetRow.finding)
      }

      // Which side wins the assessment: the same pure decision the composite merge applies internally.
      const merge = targetRow
        ? {
            finding: mergeChainFindingWithCompositeUpgrade(
              targetRow.finding,
              incoming,
              originPolicy,
            ),
            promotion: resolveFindingChainPromotion(targetRow.finding, incoming, originPolicy),
          }
        : undefined
      const rawStoredFinding: Finding = merge?.finding ?? incoming
      // Fail closed: a canonical-dedupe merge never implicitly downgrades a confirmed row (explicit demotion only).
      if (
        targetRow &&
        isImplicitConfirmedDowngrade(targetRow.finding.status, rawStoredFinding.status)
      ) {
        throw new InvariantError(
          'invariant.confirmed_downgrade',
          `Invariant: merge would downgrade confirmed finding ${targetRow.id} to ${rawStoredFinding.status}.`,
        )
      }
      const targetIsConfirmed = Boolean(targetRow && targetRow.finding.status === 'confirmed')
      const preservesConfirmedIdentity =
        targetIsConfirmed && targetRow!.finding.status === rawStoredFinding.status
      // The confirmed row's assessment (severity + CVSS + rationale + evidence refs) comes whole from the winning side.
      const assessment = preservesConfirmedIdentity && merge ? merge.promotion.snapshot : null
      const storedFinding: Finding =
        assessment && targetRow
          ? {
              // Confirmed identity (cwe/category) comes wholly from the target row, absent keys included.
              ...withAssessmentSnapshot(withoutIdentityKeys(rawStoredFinding), assessment),
              ...(targetRow.finding.cwe !== undefined ? { cwe: targetRow.finding.cwe } : {}),
              origin: targetRow.finding.origin,
              title: targetRow.finding.title,
              ...(targetRow.finding.category !== undefined
                ? { category: targetRow.finding.category }
                : {}),
              ...(targetRow.finding.fingerprintHash !== undefined
                ? { fingerprintHash: targetRow.finding.fingerprintHash }
                : {}),
            }
          : rawStoredFinding

      if (storedFinding.status === 'confirmed') {
        if (storedFinding.verificationTier === 'static_verified') {
          storedFinding.verificationTier = 'runtime_confirmed'
        }
        if (targetRow?.finding.status === 'static_verified' && !incoming.runtimeProofGap) {
          storedFinding.runtimeProofGap = null
        }
      }

      const parentFindingIds = options.parentFindingIds
        ? [
            ...new Set(
              options.parentFindingIds.filter(id => typeof id === 'string' && id.length > 0),
            ),
          ]
        : (targetRow?.parentFindingIds ?? null)
      const provenance = resolveFindingProvenance(
        host,
        run.id,
        storedFinding,
        targetRow,
        options.provenance,
        parentFindingIds,
      )
      const canonicalSpecId = storedFinding.replaySpecId ?? replaySpecId
      const verificationClass = verificationClassForFinding(
        storedFinding,
        options.verificationClass,
        host.replaySpecOobBinding(run.id, canonicalSpecId),
      )
      assertConfirmedVerificationClass(storedFinding.status, verificationClass)
      // Hard gate: never persist a confirmed claim whose own evidence is not confirming. This is the
      // chokepoint for every chain finding write (inline replay, floor, receipt promotion). It throws
      // a typed InvariantError so an inconclusive result structurally cannot become confirmed.
      if (storedFinding.status === 'confirmed') {
        if (options.backingKind === 'harness_assisted') {
          throw new InvariantError(
            'invariant.harness_assisted_confirmation',
            `Invariant: harness_assisted findings cannot persist as runtime_confirmed for ${storedFinding.id}.`,
          )
        }
        const hasAuthorizedBacking = host.isAuthorizedHostBackingKind(options.backingKind)
        const requireReceiptOnly =
          !hasAuthorizedBacking && options.requireReceiptOrBackingKind === true
        host.assertConfirmationEvidence(run.id, {
          findingId: storedFinding.id,
          replaySpecId: canonicalSpecId,
          verification: storedFinding.verification,
          findingKind: storedFinding.findingKind,
          verificationTier: storedFinding.verificationTier,
          provenance:
            options.provenance === 'floor' ? 'floor' : targetIsFloorConfirmed ? 'floor' : null,
          status:
            options.provenance === 'floor'
              ? storedFinding.status
              : (targetRow?.finding.status ?? storedFinding.status),
          requireReceiptOnly,
        })
      }

      const verificationTier: VerificationTier | null =
        storedFinding.verificationTier ??
        (storedFinding.status === 'static_verified'
          ? 'static_verified'
          : storedFinding.status === 'confirmed'
            ? 'runtime_confirmed'
            : (targetRow?.verificationTier ?? null))

      if (verificationTier) storedFinding.verificationTier = verificationTier
      // A finding promoted to runtime-confirmed must not retain the static tier marker.
      if (
        storedFinding.status === 'confirmed' &&
        storedFinding.verificationTier === 'static_verified'
      ) {
        storedFinding.verificationTier = 'runtime_confirmed'
      }

      const persistedFinding = {
        ...FindingCodec.withOperatorTriage(storedFinding, {
          operatorTriage: survivingOperatorTriage(targetRow, redundantRow),
        } as TriagedFinding),
        provenance,
        ...(parentFindingIds?.length ? { parentFindingIds } : {}),
        verificationStatus: verificationClass,
      } as Finding

      const cleanOrigins = [
        ...new Set([
          storedFinding.origin,
          ...(targetRow?.sourceOrigins ?? []),
          ...(redundantRow?.sourceOrigins ?? []),
          ...sourceOrigins,
        ]),
      ]

      const finalCanonical = writeChainFindingRow(host, {
        run,
        assetId,
        finding,
        targetRow,
        redundantRow,
        storedFinding,
        persistedFinding,
        canonicalSpecId,
        cleanOrigins,
        verificationTier,
        provenance,
        parentFindingIds,
        verificationClass,
        // A winning assessment owns its rationale outright: never back-filled from the losing row's column.
        confidenceRationale: assessment
          ? assessment.rationale
          : (storedFinding.confidenceRationale ?? targetRow?.confidenceRationale ?? null),
      })

      const title = hideSecrets(finalCanonical.title, []) // hidden before the finding came here
      const severity = hideSecrets(finalCanonical.severity.toUpperCase(), []) // one of our own words
      const at = hideSecrets(finalCanonical.origin, [])
      host.session.event(
        run.id,
        finalCanonical.status === 'pending' ? 'finding.proposed' : 'finding.verified',
        hiddenText`[${finalCanonical.status}] ${severity} ${title} (${at})`,
        {
          findingId: finalCanonical.id,
          status: finalCanonical.status,
          severity: finalCanonical.severity,
          origin: finalCanonical.origin,
          replaySpecId: canonicalSpecId,
          deduplicated: Boolean(dupRow),
          promotion: merge ? merge.promotion.kind : 'inserted',
          provenance,
          verificationClass,
        },
      )
      return asStoredFinding(finalCanonical)
    },
    { behavior: 'immediate' },
  )
}

type FindingRow = typeof tables.findings.$inferSelect

/** True when an operator actually acted on the finding (status, severity override, or notes). */
function isOperatorAuthoredTriage(
  triage: OperatorTriage | null | undefined,
): triage is OperatorTriage {
  return Boolean(
    triage &&
    (triage.status !== 'open' || triage.severityOverride !== null || triage.notes.length > 0),
  )
}

/**
 * Operator triage that survives a dedupe merge. Operator-authored triage on either row is never dropped:
 * the most recently updated one wins (ties keep the surviving row's), and a default/empty triage never
 * overwrites an authored one. Absent any authored triage, the surviving row's triage carries over as before.
 */
function survivingOperatorTriage(
  targetRow: FindingRow | undefined,
  redundantRow: FindingRow | undefined,
): OperatorTriage | null | undefined {
  const targetTriage = targetRow ? FindingCodec.fromRow(targetRow).operatorTriage : undefined
  const redundantTriage =
    redundantRow && redundantRow.id !== targetRow?.id
      ? FindingCodec.fromRow(redundantRow).operatorTriage
      : undefined
  if (!isOperatorAuthoredTriage(redundantTriage)) return targetTriage
  if (!isOperatorAuthoredTriage(targetTriage)) return redundantTriage
  return redundantTriage.updatedAt > targetTriage.updatedAt ? redundantTriage : targetTriage
}

/**
 * Repoint every run-scoped row that references a merged-away finding id (patch proposals, retest runs,
 * coverage links, supersession pointers) onto the canonical row, so a dedupe merge loses no operator or
 * remediation state when the redundant row is deleted.
 */
function reparentFindingChildren(
  host: FindingsFacadeHost,
  runId: string,
  fromId: string,
  toId: string,
): void {
  const db = host.session.db
  db.update(tables.patchProposals)
    .set({ findingId: toId })
    .where(and(eq(tables.patchProposals.runId, runId), eq(tables.patchProposals.findingId, fromId)))
    .run()
  db.update(tables.retestRuns)
    .set({ findingId: toId })
    .where(and(eq(tables.retestRuns.runId, runId), eq(tables.retestRuns.findingId, fromId)))
    .run()
  db.update(tables.coverageEntries)
    .set({ linkedFindingId: toId })
    .where(
      and(
        eq(tables.coverageEntries.runId, runId),
        eq(tables.coverageEntries.linkedFindingId, fromId),
      ),
    )
    .run()
  db.update(tables.findings)
    .set({ supersededByFindingId: toId })
    .where(
      and(
        eq(tables.findings.runId, runId),
        eq(tables.findings.supersededByFindingId, fromId),
        ne(tables.findings.id, toId),
      ),
    )
    .run()
}

/**
 * File everything kept under a merged-away id (replay specs, prove artifact, child rows) under the row that holds the
 * finding, so a merge never leaves a proof under an id no finding has.
 */
function moveProofAndChildren(
  host: FindingsFacadeHost,
  runId: string,
  fromId: string,
  toId: StoredFindingId,
): void {
  host.session.db
    .update(tables.replaySpecs)
    .set({ findingId: toId })
    .where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.findingId, fromId)))
    .run()
  rekeyFindingProveArtifact(host.session.client, runId, fromId, toId)
  reparentFindingChildren(host, runId, fromId, toId)
}

/** Columns + row identity that `upsertChainFindingWith` resolved before persisting one chain finding. */
type ChainFindingWrite = {
  run: Run
  assetId: string
  finding: Finding
  targetRow: typeof tables.findings.$inferSelect | undefined
  redundantRow: typeof tables.findings.$inferSelect | undefined
  storedFinding: Finding
  persistedFinding: Finding
  canonicalSpecId: string
  cleanOrigins: string[]
  verificationTier: VerificationTier | null
  provenance: FindingProvenance
  parentFindingIds: string[] | null
  verificationClass: ReturnType<typeof verificationClassForFinding>
  confidenceRationale: string | null
}

/** UPDATE the canonical row (or INSERT a new one), repoint replay specs, and drop the redundant duplicate. */
function writeChainFindingRow(host: FindingsFacadeHost, write: ChainFindingWrite): TriagedFinding {
  const {
    run,
    assetId,
    finding,
    targetRow,
    redundantRow,
    storedFinding,
    persistedFinding,
    canonicalSpecId,
    cleanOrigins,
    verificationTier,
    provenance,
    parentFindingIds,
    verificationClass,
    confidenceRationale,
  } = write
  let finalCanonical: TriagedFinding
  if (targetRow) {
    const encoded = FindingCodec.toUpdateColumns({
      finding: persistedFinding,
      replaySpecId: canonicalSpecId,
      sourceOrigins: cleanOrigins,
      verificationTier: storedFinding.verificationTier ?? verificationTier,
      fingerprintHash: storedFinding.fingerprintHash ?? targetRow.fingerprintHash ?? null,
      supersededByFindingId:
        storedFinding.supersededByFindingId ?? targetRow.supersededByFindingId ?? null,
      counterevidence: storedFinding.counterevidence ?? targetRow.counterevidence ?? null,
      confidenceRationale,
      severityChangeConditions:
        storedFinding.severityChangeConditions ?? targetRow.severityChangeConditions ?? null,
      codeLocations: storedFinding.codeLocations ?? targetRow.codeLocations ?? null,
      provenance,
      parentFindingIds: parentFindingIds?.length ? parentFindingIds : null,
      verificationClass,
    })
    FindingCodec.updateRow(host.session.client, run.id, targetRow.id, encoded)
    finalCanonical = encoded.canonical
  } else {
    const encoded = FindingCodec.toRow({
      id: storedFinding.id,
      runId: run.id,
      assetId,
      goalRevision: run.goalRevision,
      checkId: 'chain',
      caseId: storedFinding.id,
      findingKind: 'multi_step_chain',
      replaySpecId: canonicalSpecId,
      sourceOrigins: cleanOrigins,
      verificationTier: storedFinding.verificationTier ?? verificationTier,
      fingerprintHash: storedFinding.fingerprintHash ?? null,
      supersededByFindingId: storedFinding.supersededByFindingId ?? null,
      counterevidence: storedFinding.counterevidence ?? null,
      confidenceRationale,
      severityChangeConditions: storedFinding.severityChangeConditions ?? null,
      codeLocations: storedFinding.codeLocations ?? null,
      provenance,
      parentFindingIds: parentFindingIds?.length ? parentFindingIds : null,
      verificationClass,
      finding: persistedFinding,
    })
    FindingCodec.insertRow(host.session.client, encoded)
    finalCanonical = encoded.canonical
  }
  if (targetRow) {
    // Merged-away ids: the incoming finding and the redundant duplicate.
    const mergedIds = [finding.id, redundantRow?.id].filter(
      (id): id is string => id !== undefined && id !== targetRow.id,
    )
    for (const mergedId of new Set(mergedIds))
      moveProofAndChildren(host, run.id, mergedId, storedFindingIdOf(targetRow))
  }
  if (redundantRow && redundantRow.id !== targetRow?.id) {
    host.session.db
      .delete(tables.findings)
      .where(and(eq(tables.findings.runId, run.id), eq(tables.findings.id, redundantRow.id)))
      .run()
  }
  return finalCanonical
}
