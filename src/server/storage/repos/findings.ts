/**
 * Domain repository for findings, evidence/artifacts, facts, graph edges, coverage entries,
 * replay specs, retest runs, SAST runs, surface probes, patch proposals, broker exchanges
 * (plus FTS5 search, retention pruning), endpoints/params/API dependencies,
 * resource samples, second-order canaries, lab telemetry, and benchmark runs.
 *
 * `FindingsRepository` is the most-derived class of a single-inheritance chain split by aggregate:
 * `findings-queries.ts` -> `findings-retention.ts` -> `findings-mutations.ts` -> `findings-upsert.ts` ->
 * `findings-remediation.ts` -> `findings-inventory.ts` -> this module,
 * which keeps exchange recording, retention `prune`, fact/endpoint pagination, coverage upserts
 * (`RECORD_COVERAGE_CONTRACT`). Free-function sub-modules hold the bodies of chain-finding upserts
 * (`findings-chain-upsert.ts`) and endpoint inventory writes (`findings-endpoints.ts`); they reach the facade only through `FindingsFacadeHost`.
 *
 * Strictly depends only on `store-session.ts` (never imports
 * `store.ts`, `store-projects.ts`, or `store-runs.ts`).
 */
import { createHash, randomUUID } from 'node:crypto'
import { and, asc, desc, eq, sql, type SQL } from 'drizzle-orm'
import type { Finding, OwaspCategory } from '../../../domain.ts'
import type { FindingProvenance } from '../../../report-summary.ts'
import type { OriginPolicy } from '../../core/dedup/composite-chain-dedup.ts'
import { isTerminalRunStatus } from '../../run-status.ts'
import {
  RECORD_COVERAGE_CONTRACT, appendCoverageEvidenceMetadata, categoryToOwaspCoverageCategory,
  extractCoverageEvidenceMetadata, mergeRouteCoverageStatuses, normalizeOriginForCoverage,
  normalizeRouteForCoverage, validateRecordCoverageContractInput,
} from '../../coverage-category.ts'
import {
  operatorSeverityOverrides, operatorTriageStatuses, type FindingQueryFilter,
  type OperatorSeverityOverride, type OperatorTriage, type OperatorTriageStatus, type RunFindingRollup,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { redact, redactHeaders, type NamedSecret, type SecretMatch } from '../../redact.ts'
import * as tables from '../schema.ts'
/** Structural twin of the broker's `BrokerRequestBodyProjection` (storage never imports the boundary layer). */
type ExchangeRequestBodyProjection = { readonly text: string; readonly wireBytes: number; readonly truncated: boolean }
import { type BrokerExchangeAttribution, brokerExchangeAttributionRow, nextExchangeWireSeq } from '../broker-exchange-attribution.ts'
import {
  DEFAULT_EXCHANGE_RETENTION_DAYS, InvariantError, capUtf8Bytes, resolvePageLimit,
  resolvePageOffset, sanitizeSecretMatches, type BrokerExchange, type CoverageEntry,
  type EndpointRow, type Fact, type FindingProvenanceOptions, type PruneOptions, type PruneResult,
  type Run,
} from '../store-session.ts'
import { type FactFilter, type EndpointFilter } from './findings-queries.ts'
import { isConfirmedFloorFinding } from './findings-mutations.ts'
import { FindingsInventoryRepository } from './findings-inventory.ts'
import { upsertChainFindingWith } from './findings-chain-upsert.ts'
import {
  inspectCoverageExchanges, noteEndpointProbeWith, upsertEndpointWith,
  type NoteEndpointProbeInput, type UpsertEndpointInput,
} from './findings-endpoints.ts'
import type { FindingsFacadeHost } from './findings-host.ts'
import {
  loadFindingProveArtifact, recordFindingProveArtifact, type FindingProveArtifactRow,
} from './finding-prove-artifacts.ts'
export { listProtectedExchangeIdsForRun, type PruneExchangesWithProtectionOptions } from './findings-queries.ts'
export { isConfirmedFloorFinding } from './findings-mutations.ts'
export {
  patchProposalReviewStatuses, type PatchProposalReviewInput, type PatchProposalReviewStatus, type TriageFindingInput,
} from './findings-remediation.ts'

export { operatorTriageStatuses, operatorSeverityOverrides, type OperatorTriageStatus, type OperatorSeverityOverride, type OperatorTriage, type TriagedFinding, type FindingQueryFilter, type RunFindingRollup }

/** Derive replay/retest envelope trust strictly from confirmed floor rows (never pending proposals). */
export function floorEnvelopeTrustForFinding(
  row: {
    provenance?: FindingProvenance | null
    status?: Finding['status'] | null
    finding?: Pick<Finding, 'status'> | null
  } | null | undefined,
): 'host_persisted' | 'untrusted' {
  return isConfirmedFloorFinding(row) ? 'host_persisted' : 'untrusted'
}

export class FindingsRepository extends FindingsInventoryRepository {
  // --- Persisted coding-prove artifacts (additive sidecar; historical findings have none) ---

  /** Upsert the canonical artifact JSON (`verify/coding-prove/prove-artifact.ts` serializes and validates it). */
  recordProveArtifact(runId: string, findingId: string, row: FindingProveArtifactRow): void {
    this.assertTenantRun(runId)
    recordFindingProveArtifact(this.session.client, runId, findingId, row)
  }

  /** `null` for a finding without a persisted artifact (every historical record). */
  proveArtifact(runId: string, findingId: string): FindingProveArtifactRow | null {
    this.assertTenantRun(runId)
    return loadFindingProveArtifact(this.session.client, runId, findingId)
  }

  // --- Broker Exchanges & FTS5 Search ---

  recordExchange(input: {
    runId: string
    assignmentId: string
    scopeRevision: number
    origin: string
    finalOrigin: string
    redirectOrigins: string[]
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    status: number
    mediaType: string
    reqHeaders: Record<string, string>
    respHeaders: Record<string, string>
    body: string
    /** Exact bytes of a binary response body, already cleared of secrets by the broker's binary custody check. */
    binaryBody?: Uint8Array
    durationMs: number
    secrets?: readonly NamedSecret[]
    /** Redacted structural evidence captured pre-scrub by the broker. Fingerprints only. */
    secretMatches?: readonly SecretMatch[]; credentialFingerprint?: string | null // C10 alias-invariant principal fingerprint (broker `principalCredentialFingerprint`)
    attribution?: BrokerExchangeAttribution // C47 attested worker / auth-generation / lease attribution
    /** Broker's pre-scrubbed, ceiling-clipped request-body projection (`null` = bodyless). Evidence only: never a kernel input. */
    reqBody?: ExchangeRequestBodyProjection | null
  }): BrokerExchange {
    this.assertTenantRun(input.runId)
    const attribution = brokerExchangeAttributionRow(input.attribution) // fail closed before any blob write
    const secrets = input.secrets ?? []
    const cleanBody = redact(input.body, secrets)
    const cleanPath = redact(input.pathAndQuery, secrets)
    const cleanReqHeaders = redactHeaders(input.reqHeaders, secrets)
    const cleanRespHeaders = redactHeaders(input.respHeaders, secrets)
    const bodyPreview = cleanBody.slice(0, 8192)
    let bodyArtifactId: string | null = null
    let bodySha256: string
    if (cleanBody.length > 0) {
      // Hot path: write the content-addressed body without an fsync. WAL + the explicit flush
      // boundaries (snapshot/close/report) provide the same crash guarantee as `synchronous=NORMAL`.
      const blob = input.binaryBody
        ? this.session.writeBinaryBlob(input.binaryBody, input.runId)
        : this.session.writeBlob(cleanBody, secrets, input.runId, false)
      bodyArtifactId = blob.id
      bodySha256 = blob.sha256
    } else {
      bodySha256 = createHash('sha256').update('').digest('hex')
    }
    // Request body rides the same content-addressed blob store (GC counts `req_body_artifact_id` refs); run secrets re-scrub.
    const reqBodyText = input.reqBody ? redact(input.reqBody.text, secrets) : ''
    const reqBodyArtifactId = reqBodyText ? this.session.writeBlob(reqBodyText, secrets, input.runId, false).id : null

    const row: BrokerExchange = {
      id: randomUUID(),
      runId: input.runId,
      assignmentId: input.assignmentId,
      scopeRevision: input.scopeRevision,
      origin: input.origin,
      finalOrigin: input.finalOrigin,
      redirectOrigins: [...new Set([input.origin, input.finalOrigin, ...input.redirectOrigins])],
      method: input.method.toUpperCase(),
      pathAndQuery: cleanPath,
      personaHandle: input.personaHandle ?? null,
      status: input.status,
      mediaType: input.mediaType || 'application/octet-stream',
      reqHeaders: cleanReqHeaders,
      respHeaders: cleanRespHeaders,
      bodyPreview,
      bodyArtifactId, reqBodyArtifactId, credentialFingerprint: input.credentialFingerprint?.trim() || null,
      wireSeq: nextExchangeWireSeq(this.session.client), ...attribution,
      bodySha256,
      secretMatches: sanitizeSecretMatches(input.secretMatches, secrets),
      durationMs: Math.max(0, Math.round(input.durationMs)),
      createdAt: Date.now(),
    }

    this.session.enqueueExchange({
      row,
      ftsBody: this.session.ftsMode === 'off'
        ? null
        : capUtf8Bytes(this.session.ftsMode === 'full' ? cleanBody : bodyPreview, this.session.ftsMaxBodyBytes),
      eventMessage: `${row.method} ${row.origin}${row.pathAndQuery.slice(0, 80)} → ${row.status}`,
      eventDetail: {
        exchangeId: row.id,
        assignmentId: row.assignmentId,
        origin: row.origin,
        finalOrigin: row.finalOrigin,
        status: row.status,
        personaHandle: row.personaHandle,
        // Request-body ceiling telemetry: wire size + whether the stored projection was clipped.
        ...(input.reqBody ? { reqBodyWireBytes: input.reqBody.wireBytes, reqBodyTruncated: input.reqBody.truncated } : {}),
      },
    })
    return row
  }

  /**
   * Apply per-run exchange retention (`retentionDays`, default 14) across the workspace, or one
   * run. Skips actively running runs by default so a live scan keeps its verification evidence,
   * and emits a single aggregated `retention.pruned` note with counts.
   */
  prune(options: PruneOptions = {}): PruneResult {
    this.session.flushNow()
    const retentionDays = options.retentionDays ?? DEFAULT_EXCHANGE_RETENTION_DAYS
    const keepLatest = Math.max(0, Math.trunc(options.keepLatest ?? 0))
    const now = options.now ?? Date.now()
    const result: PruneResult = {
      runs: 0, exchanges: 0, ftsRows: 0, blobs: 0, blobBytes: 0, batches: 0,
      retentionDays, keepLatest, perRun: [],
    }
    if (!(retentionDays > 0)) return result
    let runIds: string[]
    if (options.runId) {
      runIds = [this.session.requireRun(options.runId).id]
    } else if (this.session.tenantId) {
      const rows = this.session.client.prepare(
        `SELECT r.id, r.status FROM runs r
         LEFT JOIN projects p ON p.id = r.project_id
         WHERE r.workspace_id = ?
           AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?`,
      ).all(this.session.workspace.id, this.session.tenantId) as Array<{ id: string; status: string }>
      runIds = rows
        .filter(row => !(options.skipActiveRuns ?? true) || isTerminalRunStatus(row.status))
        .map(row => row.id)
    } else {
      const rows = this.session.client.prepare(
        'SELECT id, status FROM runs WHERE workspace_id = ?',
      ).all(this.session.workspace.id) as Array<{ id: string; status: string }>
      runIds = rows
        .filter(row => !(options.skipActiveRuns ?? true) || isTerminalRunStatus(row.status))
        .map(row => row.id)
    }
    for (const runId of runIds) {
      const pruned = this.pruneExchangeRows({
        runId,
        olderThanMs: retentionDays * 24 * 60 * 60_000,
        keepLatest,
        ...(options.batchSize !== undefined ? { batchSize: options.batchSize } : {}),
        now,
        emitEvent: false,
      })
      if (pruned.exchanges === 0) continue
      result.runs += 1
      result.exchanges += pruned.exchanges
      result.ftsRows += pruned.ftsRows
      result.blobs += pruned.blobs
      result.blobBytes += pruned.blobBytes
      result.batches += pruned.batches
      result.perRun.push({
        runId, exchanges: pruned.exchanges, ftsRows: pruned.ftsRows, blobs: pruned.blobs, blobBytes: pruned.blobBytes,
      })
    }
    if (result.exchanges > 0) {
      this.session.event(options.runId ?? null, 'retention.pruned',
        `Pruned ${result.exchanges} exchange row(s) across ${result.runs} run(s) `
        + `(retention ${retentionDays}d, keepLatest ${keepLatest}).`, {
          scope: options.runId ? 'run' : 'workspace',
          retentionDays,
          keepLatest,
          runs: result.runs,
          exchanges: result.exchanges,
          ftsRows: result.ftsRows,
          blobs: result.blobs,
          blobBytes: result.blobBytes,
          batches: result.batches,
          perRun: result.perRun.slice(0, 20),
        })
    }
    return result
  }

  /** One UI/RPC page of facts. Implicit 100-row default is DEPRECATED for internal callers (silent truncation): pass `limit`. */
  listFacts(runId: string, opts: FactFilter & { limit?: number; offset?: number } = {}): Fact[] {
    return this.session.db.select().from(tables.facts).where(and(...this.factConditions(runId, opts)))
      .orderBy(desc(tables.facts.createdAt), asc(tables.facts.id))
      .limit(resolvePageLimit(opts.limit, 100)).offset(resolvePageOffset(opts.offset)).all()
  }

  upsertCoverageEntry(run: Run, assignmentId: string, input: {
    origin: string
    category: OwaspCategory
    status: CoverageEntry['status']
    summary: string
    enforcingControl?: string | null
    proofGapReason?: string | null
    linkedFindingId?: string | null
    route?: string | null
    branchKey?: string | null
    exchangeIds?: readonly string[]
  }): CoverageEntry {
    this.assertTenantRun(run.id)
    const cleanControl = input.enforcingControl?.trim() ? redact(input.enforcingControl.trim().slice(0, 600)) : null
    const cleanGapReason = input.proofGapReason?.trim() ? redact(input.proofGapReason.trim().slice(0, 600)) : null
    const linkedFindingId = input.linkedFindingId?.trim() || null
    const cleanSummaryBase = redact(input.summary.slice(0, 600))
    const targetOrigin = normalizeOriginForCoverage(input.origin)

    const contractCheck = validateRecordCoverageContractInput(input, { allowImplicitLinkedFinding: true })
    if (!contractCheck.ok) {
      throw new InvariantError(contractCheck.code, contractCheck.error)
    }
    const statusRule = RECORD_COVERAGE_CONTRACT[input.status]
    const candidateExchangeIds = contractCheck.candidateExchangeIds

    const requiresExchangeEvidence = statusRule.requiresVerifiedExchange
    if (requiresExchangeEvidence || candidateExchangeIds.length > 0) {
      // Flush queued broker exchanges so newly recorded run exchanges are visible before verification.
      this.session.flushNow()
    }

    const exchangeEvidence = candidateExchangeIds.length > 0
      ? inspectCoverageExchanges(this.session.db, run.id, targetOrigin, candidateExchangeIds)
      : { verifiedExchangeIds: [], inferredRouteFromExchange: null }
    const verifiedExchangeIds = exchangeEvidence.verifiedExchangeIds
    const inferredRouteFromExchange = exchangeEvidence.inferredRouteFromExchange

    if (requiresExchangeEvidence && verifiedExchangeIds.length === 0) {
      const reason = `Coverage status "${input.status}" rejected: none of the supplied exchangeIds (${candidateExchangeIds.slice(0, 5).join(', ')}) belong to run ${run.id} for origin ${input.origin}.`
      throw new InvariantError('COVERAGE_EVIDENCE_REQUIRED', reason)
    }

    const cleanRoute = input.route?.trim()
      ? normalizeRouteForCoverage(redact(input.route.trim().slice(0, 200)))
      : (inferredRouteFromExchange ? normalizeRouteForCoverage(inferredRouteFromExchange) : null)
    const cleanBranchKey = input.branchKey?.trim() ? redact(input.branchKey.trim().slice(0, 160)) : null

    const isFindingSupersededOrDismissed = (row: {
      supersededByFindingId: string | null
      finding: Finding
    }): boolean => {
      if (row.supersededByFindingId || row.finding.supersededByFindingId) return true
      if (row.finding.status === 'dismissed') return true
      const triageStatus = (row.finding as Finding & { operatorTriage?: { status?: string } }).operatorTriage?.status
      if (triageStatus === 'false_positive') return true
      return false
    }

    return this.session.transaction(() => {
      const now = Date.now()
      const existing = this.session.db.select().from(tables.coverageEntries).where(and(
        eq(tables.coverageEntries.runId, run.id),
        eq(tables.coverageEntries.goalRevision, run.goalRevision),
        eq(tables.coverageEntries.origin, input.origin),
        eq(tables.coverageEntries.category, input.category),
      )).get()

      const runFindings = this.session.db.select({
        id: tables.findings.id,
        supersededByFindingId: tables.findings.supersededByFindingId,
        finding: tables.findings.finding,
      })
        .from(tables.findings)
        .where(and(
          eq(tables.findings.runId, run.id),
          eq(tables.findings.goalRevision, run.goalRevision),
        ))
        .all()

      const activeConfirmedForCell = runFindings.find(row =>
        !isFindingSupersededOrDismissed(row)
        && row.finding.status === 'confirmed'
        && normalizeOriginForCoverage(row.finding.origin) === targetOrigin
        && categoryToOwaspCoverageCategory(row.finding.category) === input.category,
      )

      const existingMeta = existing ? extractCoverageEvidenceMetadata(existing) : null
      const mergedRoutes = [...new Set([
        ...(existingMeta?.routes ?? []),
        ...(cleanRoute ? [cleanRoute] : []),
      ])]
      const mergedExchangeIds = [...new Set([
        ...(existingMeta?.exchangeIds ?? []),
        ...verifiedExchangeIds,
      ])]
      const mergedBranchKey = cleanBranchKey ?? existingMeta?.branchKey ?? null

      let effectiveStatus: CoverageEntry['status'] = input.status
      let effectiveLinkedFindingId: string | null = linkedFindingId
      let effectiveSummaryBase = cleanSummaryBase
      let allowDemotionFromReported = false
      let blockDemotion = false

      if (input.status !== 'reported') {
        let preservedFindingId: string | null = null

        if (existing?.status === 'reported') {
          if (existing.linkedFindingId) {
            const linkedRow = runFindings.find(r => r.id === existing.linkedFindingId)
              ?? this.session.db.select({ id: tables.findings.id, supersededByFindingId: tables.findings.supersededByFindingId, finding: tables.findings.finding })
                .from(tables.findings)
                .where(and(eq(tables.findings.runId, run.id), eq(tables.findings.id, existing.linkedFindingId)))
                .get()
            const linkedDemotable = linkedRow ? isFindingSupersededOrDismissed(linkedRow) : false
            if (linkedDemotable) {
              allowDemotionFromReported = true
            } else {
              blockDemotion = true
              preservedFindingId = existing.linkedFindingId
            }
          } else {
            // A reported cell with no linked finding id cannot prove its finding was superseded/dismissed.
            blockDemotion = true
          }
        }

        if (!blockDemotion && activeConfirmedForCell) {
          blockDemotion = true
          preservedFindingId = activeConfirmedForCell.id
        }

        if (blockDemotion) {
          effectiveStatus = 'reported'
          effectiveLinkedFindingId = preservedFindingId ?? existing?.linkedFindingId ?? null
          if (existing?.status === 'reported') {
            effectiveSummaryBase = existing.summary
          } else if (activeConfirmedForCell) {
            effectiveSummaryBase = redact(`Confirmed finding active: ${activeConfirmedForCell.finding.title}`.slice(0, 600))
          }
        } else {
          effectiveLinkedFindingId = null
        }
      } else {
        effectiveLinkedFindingId = linkedFindingId ?? existing?.linkedFindingId ?? activeConfirmedForCell?.id ?? null
      }

      const routeMerge = mergeRouteCoverageStatuses({
        existingStatus: existing?.status ?? null,
        existingRoutes: existingMeta?.routes ?? [],
        existingRouteStatuses: existingMeta?.routeStatuses ?? {},
        incomingRoute: cleanRoute,
        incomingStatus: input.status,
        allowDemotionFromReported,
      })

      if (!blockDemotion && input.status !== 'reported') {
        effectiveStatus = routeMerge.derivedStatus
        if (routeMerge.preservedExistingGap && existing) {
          effectiveSummaryBase = existing.summary
        }
      }

      const finalSummary = appendCoverageEvidenceMetadata(effectiveSummaryBase, {
        routes: mergedRoutes,
        routeStatuses: routeMerge.routeStatuses,
        branchKey: mergedBranchKey,
        exchangeIds: mergedExchangeIds,
      })

      if (existing) {
        return this.session.db.update(tables.coverageEntries).set({
          scopeRevision: run.scopeRevision,
          status: effectiveStatus,
          summary: finalSummary,
          enforcingControl: effectiveStatus === 'ruled_out'
            ? (cleanControl ?? existing.enforcingControl)
            : (effectiveStatus === 'reported' ? existing.enforcingControl : cleanControl),
          proofGapReason: effectiveStatus === 'needs_follow_up'
            ? (routeMerge.preservedExistingGap ? (existing.proofGapReason ?? cleanGapReason) : (cleanGapReason ?? existing.proofGapReason))
            : (effectiveStatus === 'reported' ? existing.proofGapReason : cleanGapReason),
          linkedFindingId: effectiveStatus === 'reported' ? effectiveLinkedFindingId : null,
          assignmentId: (effectiveStatus === 'reported' && input.status !== 'reported') || routeMerge.preservedExistingGap
            ? existing.assignmentId
            : assignmentId,
          updatedAt: now,
        }).where(eq(tables.coverageEntries.id, existing.id)).returning().get()!
      }
      return this.session.db.insert(tables.coverageEntries).values({
        id: randomUUID(),
        runId: run.id,
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        origin: input.origin,
        category: input.category,
        status: effectiveStatus,
        summary: finalSummary,
        enforcingControl: effectiveStatus === 'ruled_out' ? cleanControl : null,
        proofGapReason: effectiveStatus === 'needs_follow_up' ? cleanGapReason : (cleanGapReason ?? null),
        linkedFindingId: effectiveStatus === 'reported' ? effectiveLinkedFindingId : null,
        assignmentId,
        updatedAt: now,
      }).returning().get()
    }, { behavior: 'immediate' })
  }

  upsertChainFinding(
    run: Run,
    assetId: string,
    finding: Finding,
    replaySpecId: string,
    sourceOrigins: string[],
    options: FindingProvenanceOptions & { originPolicy?: OriginPolicy } = {},
  ) {
    return upsertChainFindingWith(this.host, run, assetId, finding, replaySpecId, sourceOrigins, options)
  }

  // --- v4 Application State Graph, Second-Order Canaries, Lab Telemetry & Benchmarks ---

  upsertEndpoint(input: UpsertEndpointInput): EndpointRow {
    return upsertEndpointWith(this.host, input)
  }

  /** One UI/RPC page of endpoints. Implicit 500-row default is DEPRECATED for internal callers (silent truncation): pass `limit`. */
  listEndpoints(runId: string, filter?: EndpointFilter & { limit?: number; offset?: number }): EndpointRow[] {
    const conditions = this.endpointConditions(runId, filter)
    return this.session.db.select().from(tables.endpoints).where(and(...conditions))
      .orderBy(desc(tables.endpoints.updatedAt), asc(tables.endpoints.id))
      .limit(resolvePageLimit(filter?.limit, 500)).offset(resolvePageOffset(filter?.offset)).all()
  }

  private endpointConditions(runId: string, filter: EndpointFilter = {}): SQL[] {
    this.assertTenantRun(runId)
    const conditions = [eq(tables.endpoints.runId, runId)]
    if (filter?.origin) conditions.push(eq(tables.endpoints.origin, filter.origin))
    if (filter?.method) conditions.push(eq(tables.endpoints.method, filter.method.trim().toUpperCase()))
    if (filter?.source) conditions.push(eq(tables.endpoints.source, filter.source))
    if (filter?.untestedClass) {
      conditions.push(sql`NOT EXISTS (
        SELECT 1 FROM json_each(${tables.endpoints.testedClasses}) WHERE json_each.value = ${filter.untestedClass}
      )`)
    }
    return conditions
  }

  /** Record one exercised request against its normalized route template (404s never self-register unrecorded routes). */
  noteEndpointProbe(input: NoteEndpointProbeInput): EndpointRow | null {
    return noteEndpointProbeWith(this.host, input)
  }

  /** Lazily built, frozen host port for the free-function sub-modules; forwarders stay late-bound. */
  private get host(): FindingsFacadeHost {
    return this.facadeHost ??= Object.freeze({
      session: this.session,
      assertTenantRun: (...a) => this.assertTenantRun(...a), resolveRunOriginPolicy: (...a) => this.resolveRunOriginPolicy(...a),
      findDuplicateChainFinding: (...a) => this.findDuplicateChainFinding(...a),
      isAuthorizedHostBackingKind: (...a) => this.isAuthorizedHostBackingKind(...a),
      assertConfirmationEvidence: (...a) => this.assertConfirmationEvidence(...a),
      replaySpecOobBinding: (...a) => this.replaySpecOobBinding(...a),
      upsertEndpoint: (...a) => this.upsertEndpoint(...a),
    } satisfies FindingsFacadeHost)
  }

  private facadeHost?: FindingsFacadeHost
}

/** W2-D narrow findings port: operator triage and patch-proposal review of one `FindingsRepository`. */
export type FindingsRepo = Pick<FindingsRepository, 'triageFinding' | 'updatePatchProposalReview'>

export function findingsRepo(owner: { readonly findingsRepo: FindingsRepository }): FindingsRepo {
  const repo = owner.findingsRepo
  return Object.freeze({
    triageFinding: repo.triageFinding.bind(repo),
    updatePatchProposalReview: repo.updatePatchProposalReview.bind(repo),
  })
}
