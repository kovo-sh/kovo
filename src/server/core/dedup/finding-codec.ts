/**
 * Move S4 — Canonical `FindingCodec` & Promoted Indexed Finding Columns.
 *
 * Centralizes finding serialization/deserialization and relational projection across
 * `status`, `severity`, `cwe`, `origin`, and `triage_status` so SQL columns and the
 * `findings.finding` JSON blob never diverge, while keeping the exact existing TypeScript
 * `Finding` / `TriagedFinding` return interface for all UI and API consumers.
 */
import type { DatabaseSync } from 'node:sqlite'
import { findingSeverities, findingStatuses } from '../../../domain.ts'
import type { CodeLocation, Finding, FindingStatus, VerificationTier } from '../../../domain.ts'
import { normalizeFindingSeverity, normalizeFindingSeverityOverride } from '../../../findings-view.ts'
import type {
  FindingProvenance,
  FindingProvenanceFields,
  FindingVerificationClass,
} from '../../../report-summary.ts'
import {
  assertConfirmedVerificationClass,
  resolvePageLimit,
  resolvePageOffset,
  safeJsonParse,
  verificationClassForFinding,
} from '../ports/store-primitives.ts'
import { FINDING_QUERY_PAGE_ROWS } from '../budgets/run-safety-budgets-storage.ts'

export const operatorTriageStatuses = ['open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed'] as const
export type OperatorTriageStatus = typeof operatorTriageStatuses[number]

/**
 * Accepted operator severity overrides: canonical severities matching `findingSeverities`
 * (`'informational'`), plus legacy `'info'` decode alias canonicalized to `'informational'`.
 */
export const operatorSeverityOverrides = ['critical', 'high', 'medium', 'low', 'informational', 'info'] as const
export type OperatorSeverityOverride = typeof operatorSeverityOverrides[number]

export interface OperatorTriage {
  status: OperatorTriageStatus
  severityOverride: OperatorSeverityOverride | null
  notes: string
  updatedAt: number
}

export type TriagedFinding = Finding & Partial<FindingProvenanceFields> & {
  operatorTriage?: OperatorTriage | null
}

/** First-class promoted columns indexed on `findings` and kept in lockstep with `finding` JSON. */
export const PROMOTED_FINDING_COLUMNS = ['status', 'severity', 'cwe', 'origin', 'triage_status'] as const

/**
 * Single authoritative SQL predicate for machine-confirmed runtime findings (scorer-independent).
 * Excludes static advisories (`static_verified`), pending/inconclusive/dismissed items, and
 * superseded duplicates. Reads only indexed relational columns (zero `json_extract`).
 */
export function confirmedFindingPredicateSql(alias?: string): string {
  const p = alias ? `${alias}.` : ''
  return `${p}verification_class = 'runtime_confirmed' AND ${p}status = 'confirmed' AND ${p}superseded_by_finding_id IS NULL`
}

export const CONFIRMED_FINDING_PREDICATE_SQL = confirmedFindingPredicateSql()

/**
 * Single authoritative triage-aware SQL twin of `projectRunFindings(...).counts.confirmed` (`R3-18`).
 * Used by operator surfaces (`workspaceSummary`, `projectDetail`) so confirmed counts match
 * `src/findings-view.ts` exactly, excluding `false_positive` and `accepted_risk` triaged rows.
 */
export function operatorConfirmedFindingPredicateSql(alias?: string): string {
  const p = alias ? `${alias}.` : ''
  return `${confirmedFindingPredicateSql(alias)} AND (${p}triage_status IS NULL OR ${p}triage_status NOT IN ('false_positive', 'accepted_risk'))`
}

export const OPERATOR_CONFIRMED_FINDING_PREDICATE_SQL = operatorConfirmedFindingPredicateSql()

const sqlList = (values: readonly string[]) => values.map(v => `'${v.replace(/'/g, "''")}'`).join(', ')
const sqlEnumCase = (expr: string, values: readonly string[], fallback: string) =>
  `CASE WHEN ${expr} IN (${sqlList(values)}) THEN ${expr} ELSE '${fallback}' END`

/**
 * BH1-01 — single authoritative SQL for the promoted `findings` columns, derived from the domain
 * enums (`findingStatuses` incl. `needs_review`, `findingSeverities`, `operatorTriageStatuses`).
 * Shared by `backfillPromotedColumns` and the `findings_sync_promoted_*` triggers so a new enum
 * member can never be silently rewritten to the fallback by a stale hardcoded `IN (...)` list.
 */
export function promotedFindingColumnSql(json: string): Record<(typeof PROMOTED_FINDING_COLUMNS)[number], string> {
  const sev = `json_extract(${json}, '$.severity')`
  return {
    status: sqlEnumCase(`json_extract(${json}, '$.status')`, findingStatuses, 'pending'),
    severity: `CASE WHEN ${sev} = 'info' THEN 'informational' WHEN ${sev} IN (${sqlList(findingSeverities)}) THEN ${sev} ELSE 'medium' END`,
    cwe: `NULLIF(trim(coalesce(json_extract(${json}, '$.cwe'), '')), '')`,
    origin: `trim(coalesce(json_extract(${json}, '$.origin'), ''))`,
    triage_status: sqlEnumCase(`json_extract(${json}, '$.operatorTriage.status')`, operatorTriageStatuses, 'open'),
  }
}

/** SQL predicate: true when any promoted column of `alias` drifts from its `finding` JSON source. */
export function promotedFindingDriftSql(alias: string, json: string): string {
  const sql = promotedFindingColumnSql(json)
  return PROMOTED_FINDING_COLUMNS.map(c =>
    c === 'cwe' ? `coalesce(${alias}cwe, '') <> coalesce((${sql.cwe}), '')` : `${alias}${c} IS NULL OR ${alias}${c} <> (${sql[c]})`,
  ).join('\n      OR ')
}

const findingStatusSet = new Set<string>(findingStatuses)
const operatorTriageStatusSet = new Set<string>(operatorTriageStatuses)

export interface PromotedFindingColumns {
  status: FindingStatus
  severity: Finding['severity']
  cwe: string | null
  origin: string
  triageStatus: OperatorTriageStatus
  verificationClass: FindingVerificationClass
}

export interface RawFindingRow {
  id: string
  run_id: string
  asset_id: string
  goal_revision: number
  check_id: string
  case_id: string
  finding_kind: 'baseline_check' | 'multi_step_chain'
  replay_spec_id: string | null
  provenance: FindingProvenance
  parent_finding_ids: string | string[] | null
  verification_class: FindingVerificationClass
  source_origins: string | string[]
  verification_tier: VerificationTier | null
  fingerprint_hash: string | null
  superseded_by_finding_id: string | null
  counterevidence: string | null
  confidence_rationale: string | null
  severity_change_conditions: string | null
  code_locations: string | CodeLocation[] | null
  status?: string | null
  severity?: string | null
  cwe?: string | null
  origin?: string | null
  triage_status?: string | null
  finding: string | TriagedFinding
}

export interface DrizzleFindingRow {
  id: string
  runId: string
  assetId: string
  goalRevision: number
  checkId: string
  caseId: string
  findingKind: 'baseline_check' | 'multi_step_chain'
  replaySpecId: string | null
  provenance: FindingProvenance
  parentFindingIds: string[] | null
  verificationClass: FindingVerificationClass
  sourceOrigins: string[]
  verificationTier: VerificationTier | null
  fingerprintHash: string | null
  supersededByFindingId: string | null
  counterevidence: string | null
  confidenceRationale: string | null
  severityChangeConditions: string | null
  codeLocations: CodeLocation[] | null
  status?: string | null
  severity?: string | null
  cwe?: string | null
  origin?: string | null
  triageStatus?: string | null
  finding: TriagedFinding
}

export interface FindingInsertInput {
  id?: string
  runId: string
  assetId: string
  goalRevision: number
  checkId: string
  caseId: string
  findingKind: 'baseline_check' | 'multi_step_chain'
  replaySpecId: string | null
  provenance: FindingProvenance
  parentFindingIds: string[] | null
  verificationClass?: FindingVerificationClass
  sourceOrigins: string[]
  verificationTier: VerificationTier | null
  fingerprintHash: string | null
  supersededByFindingId: string | null
  counterevidence: string | null
  confidenceRationale: string | null
  severityChangeConditions: string | null
  codeLocations: CodeLocation[] | null
  finding: TriagedFinding
}

export interface FindingUpdateInput {
  finding: TriagedFinding
  replaySpecId?: string | null
  provenance?: FindingProvenance
  parentFindingIds?: string[] | null
  verificationClass?: FindingVerificationClass
  sourceOrigins?: string[]
  verificationTier?: VerificationTier | null
  fingerprintHash?: string | null
  supersededByFindingId?: string | null
  counterevidence?: string | null
  confidenceRationale?: string | null
  severityChangeConditions?: string | null
  codeLocations?: CodeLocation[] | null
}

export interface EncodedFindingRow {
  id: string
  run_id: string
  asset_id: string
  goal_revision: number
  check_id: string
  case_id: string
  finding_kind: 'baseline_check' | 'multi_step_chain'
  replay_spec_id: string | null
  provenance: FindingProvenance
  parent_finding_ids: string | null
  verification_class: FindingVerificationClass
  source_origins: string
  verification_tier: VerificationTier | null
  fingerprint_hash: string | null
  superseded_by_finding_id: string | null
  counterevidence: string | null
  confidence_rationale: string | null
  severity_change_conditions: string | null
  code_locations: string | null
  status: FindingStatus
  severity: Finding['severity']
  cwe: string | null
  origin: string
  triage_status: OperatorTriageStatus
  finding: string
  canonical: TriagedFinding
}

export interface EncodedFindingUpdate {
  replay_spec_id?: string | null
  provenance?: FindingProvenance
  parent_finding_ids?: string | null
  verification_class: FindingVerificationClass
  source_origins?: string
  verification_tier?: VerificationTier | null
  fingerprint_hash?: string | null
  superseded_by_finding_id?: string | null
  counterevidence?: string | null
  confidence_rationale?: string | null
  severity_change_conditions?: string | null
  code_locations?: string | null
  status: FindingStatus
  severity: Finding['severity']
  cwe: string | null
  origin: string
  triage_status: OperatorTriageStatus
  finding: string
  canonical: TriagedFinding
}

export interface FindingQueryFilter {
  /** Exact finding id(s); indexed point lookup that is never truncated by the default page cap. */
  id?: string | readonly string[]
  status?: FindingStatus | readonly FindingStatus[]
  severity?: Finding['severity'] | readonly Finding['severity'][]
  cwe?: string
  origin?: string
  triageStatus?: OperatorTriageStatus | readonly OperatorTriageStatus[]
  verificationClass?: FindingVerificationClass | readonly FindingVerificationClass[]
  includeSuperseded?: boolean
  limit?: number
  offset?: number
}

export interface RunFindingRollup {
  runId: string
  findingCount: number
  confirmedCount: number
  /** C19 live (non-superseded, non-dismissed) `verification_leads`; never part of `findingCount`/`confirmedCount`. */
  leadsCount: number
}


function normalizeStatus(value: unknown): FindingStatus {
  if (typeof value === 'string' && findingStatusSet.has(value)) {
    return value as FindingStatus
  }
  return 'pending'
}

function normalizeSeverity(value: unknown): Finding['severity'] {
  return normalizeFindingSeverity(value, 'medium')
}

function normalizeSeverityOverride(value: unknown): Finding['severity'] | null {
  return normalizeFindingSeverityOverride(value)
}

function normalizeCwe(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : null
}

function normalizeOrigin(value: unknown): string {
  return typeof value === 'string' ? value.trim() : ''
}

function normalizeTriageStatus(value: unknown): OperatorTriageStatus {
  if (typeof value === 'string' && operatorTriageStatusSet.has(value)) {
    return value as OperatorTriageStatus
  }
  return 'open'
}

function isRawFindingRow(row: RawFindingRow | DrizzleFindingRow): row is RawFindingRow {
  return 'run_id' in row
}

/** The decode-relevant columns of either row shape, under one camelCase view (JSON columns may be text). */
type FindingRowView = Omit<DrizzleFindingRow, 'runId' | 'assetId' | 'goalRevision' | 'checkId' | 'caseId' | 'sourceOrigins'
  | 'parentFindingIds' | 'codeLocations' | 'finding'> & {
  parentFindingIds: string | string[] | null
  codeLocations: string | CodeLocation[] | null
  finding: string | TriagedFinding
}

function findingRowView(row: RawFindingRow | DrizzleFindingRow): FindingRowView {
  if (!isRawFindingRow(row)) return row
  return {
    id: row.id,
    findingKind: row.finding_kind,
    replaySpecId: row.replay_spec_id,
    provenance: row.provenance,
    parentFindingIds: row.parent_finding_ids,
    verificationClass: row.verification_class,
    verificationTier: row.verification_tier,
    fingerprintHash: row.fingerprint_hash,
    supersededByFindingId: row.superseded_by_finding_id,
    counterevidence: row.counterevidence,
    confidenceRationale: row.confidence_rationale,
    severityChangeConditions: row.severity_change_conditions,
    codeLocations: row.code_locations,
    status: row.status ?? null,
    severity: row.severity ?? null,
    cwe: row.cwe ?? null,
    origin: row.origin ?? null,
    triageStatus: row.triage_status ?? null,
    finding: row.finding,
  }
}

function parseJsonArray<T>(raw: string | T[] | null | undefined): T[] | null {
  if (raw == null) return null
  if (Array.isArray(raw)) return raw
  const parsed = safeJsonParse<unknown>(raw, null)
  return Array.isArray(parsed) ? (parsed as T[]) : null
}

/** `SET` order of `FindingCodec.updateRow`; only the columns an encoded update defines are written. */
const UPDATE_COLUMNS = [
  'replay_spec_id', 'source_origins', 'verification_tier', 'fingerprint_hash', 'superseded_by_finding_id',
  'counterevidence', 'confidence_rationale', 'severity_change_conditions', 'code_locations', 'provenance',
  'parent_finding_ids', 'verification_class', 'status', 'severity', 'cwe', 'origin', 'triage_status', 'finding',
] as const satisfies readonly (keyof EncodedFindingUpdate & keyof EncodedFindingRow)[]
const INSERT_COLUMNS = [
  'id', 'run_id', 'asset_id', 'goal_revision', 'check_id', 'case_id', 'finding_kind', ...UPDATE_COLUMNS,
] as const satisfies readonly (keyof EncodedFindingRow)[]

export const FindingCodec = {
  /**
   * Derive canonical promoted column values from a Finding body + optional explicit overrides,
   * enforcing the `confirmed => runtime_confirmed` verification invariant.
   */
  extractPromotedColumns(
    finding: Finding | TriagedFinding,
    overrides?: { verificationClass?: FindingVerificationClass | undefined; triageStatus?: OperatorTriageStatus | undefined },
  ): PromotedFindingColumns {
    const status = normalizeStatus(finding.status)
    const severity = normalizeSeverity(finding.severity)
    const cwe = normalizeCwe(finding.cwe)
    const origin = normalizeOrigin(finding.origin)
    const triage = (finding as TriagedFinding).operatorTriage
    const triageStatus = normalizeTriageStatus(overrides?.triageStatus ?? triage?.status ?? 'open')
    // Repositories resolve the durable replay-spec OOB binding before encoding; it arrives as the override.
    const verificationClass = verificationClassForFinding(
      { ...finding, status },
      overrides?.verificationClass,
      [],
    )
    assertConfirmedVerificationClass(status, verificationClass)
    return { status, severity, cwe, origin, triageStatus, verificationClass }
  },

  /**
   * Canonicalize a `TriagedFinding` object so embedded metadata matches its relational columns
   * 1:1 before JSON serialization.
   */
  canonicalize(
    finding: TriagedFinding,
    // Every key is `?: T | undefined`: callers forward optional inputs verbatim, and `undefined` means "keep finding's".
    meta: {
      id?: string | undefined
      findingKind?: 'baseline_check' | 'multi_step_chain' | undefined
      replaySpecId?: string | null | undefined
      provenance?: FindingProvenance | undefined
      parentFindingIds?: string[] | null | undefined
      verificationClass?: FindingVerificationClass | undefined
      verificationTier?: VerificationTier | null | undefined
      fingerprintHash?: string | null | undefined
      supersededByFindingId?: string | null | undefined
      counterevidence?: string | null | undefined
      confidenceRationale?: string | null | undefined
      severityChangeConditions?: string | null | undefined
      codeLocations?: CodeLocation[] | null | undefined
    } = {},
  ): { canonical: TriagedFinding; promoted: PromotedFindingColumns } {
    const verificationTier = meta.verificationTier !== undefined
      ? meta.verificationTier
      : (finding.verificationTier ?? null)
    const replaySpecId = meta.replaySpecId === undefined ? finding.replaySpecId : (meta.replaySpecId || undefined)
    const codeLocations = meta.codeLocations === undefined ? finding.codeLocations : (meta.codeLocations ?? undefined)
    const normalizedFinding: TriagedFinding = {
      ...finding,
      ...(meta.id ? { id: meta.id } : {}),
      ...(meta.findingKind ? { findingKind: meta.findingKind } : {}),
      ...(replaySpecId !== undefined ? { replaySpecId } : {}),
      ...(verificationTier !== null ? { verificationTier } : {}),
      ...(meta.fingerprintHash !== undefined ? { fingerprintHash: meta.fingerprintHash } : {}),
      ...(meta.supersededByFindingId !== undefined ? { supersededByFindingId: meta.supersededByFindingId } : {}),
      ...(meta.counterevidence !== undefined ? { counterevidence: meta.counterevidence } : {}),
      ...(meta.confidenceRationale !== undefined ? { confidenceRationale: meta.confidenceRationale } : {}),
      ...(meta.severityChangeConditions !== undefined ? { severityChangeConditions: meta.severityChangeConditions } : {}),
      ...(codeLocations !== undefined ? { codeLocations } : {}),
    }
    // Cleared columns drop the key (exactOptionalPropertyTypes) rather than carrying an explicit `undefined`.
    if (replaySpecId === undefined) delete normalizedFinding.replaySpecId
    if (verificationTier === null) delete normalizedFinding.verificationTier
    if (codeLocations === undefined) delete normalizedFinding.codeLocations
    const promoted = FindingCodec.extractPromotedColumns(normalizedFinding, {
      verificationClass: meta.verificationClass,
    })
    const canonical: TriagedFinding = {
      ...normalizedFinding,
      status: promoted.status,
      severity: promoted.severity,
      origin: promoted.origin,
      ...(promoted.cwe !== null ? { cwe: promoted.cwe } : {}),
      ...(meta.provenance !== undefined ? { provenance: meta.provenance } : {}),
      ...(meta.parentFindingIds?.length ? { parentFindingIds: meta.parentFindingIds } : {}),
      verificationStatus: promoted.verificationClass,
    }
    if (canonical.operatorTriage) {
      canonical.operatorTriage = {
        ...canonical.operatorTriage,
        status: promoted.triageStatus,
        severityOverride: normalizeSeverityOverride(canonical.operatorTriage.severityOverride),
      }
    }
    return { canonical, promoted }
  },

  /** Serialize a complete finding record for SQLite `INSERT INTO findings`. */
  toRow(input: FindingInsertInput): EncodedFindingRow {
    const id = input.id ?? input.finding.id
    const { canonical, promoted } = FindingCodec.canonicalize(input.finding, {
      id,
      findingKind: input.findingKind,
      replaySpecId: input.replaySpecId,
      provenance: input.provenance,
      parentFindingIds: input.parentFindingIds,
      verificationClass: input.verificationClass,
      verificationTier: input.verificationTier,
      fingerprintHash: input.fingerprintHash,
      supersededByFindingId: input.supersededByFindingId,
      counterevidence: input.counterevidence,
      confidenceRationale: input.confidenceRationale,
      severityChangeConditions: input.severityChangeConditions,
      codeLocations: input.codeLocations,
    })
    return {
      id,
      run_id: input.runId,
      asset_id: input.assetId,
      goal_revision: input.goalRevision,
      check_id: input.checkId,
      case_id: input.caseId,
      finding_kind: input.findingKind,
      replay_spec_id: input.replaySpecId ?? null,
      provenance: input.provenance,
      parent_finding_ids: input.parentFindingIds?.length ? JSON.stringify(input.parentFindingIds) : null,
      verification_class: promoted.verificationClass,
      source_origins: JSON.stringify(input.sourceOrigins),
      verification_tier: input.verificationTier ?? null,
      fingerprint_hash: input.fingerprintHash ?? null,
      superseded_by_finding_id: input.supersededByFindingId ?? null,
      counterevidence: input.counterevidence ?? null,
      confidence_rationale: input.confidenceRationale ?? null,
      severity_change_conditions: input.severityChangeConditions ?? null,
      code_locations: input.codeLocations?.length ? JSON.stringify(input.codeLocations) : null,
      status: promoted.status,
      severity: promoted.severity,
      cwe: promoted.cwe,
      origin: promoted.origin,
      triage_status: promoted.triageStatus,
      finding: JSON.stringify(canonical),
      canonical,
    }
  },

  /** Serialize a finding update for SQLite `UPDATE findings SET ...` keeping all promoted columns synced. */
  toUpdateColumns(input: FindingUpdateInput): EncodedFindingUpdate {
    const { canonical, promoted } = FindingCodec.canonicalize(input.finding, {
      replaySpecId: input.replaySpecId,
      provenance: input.provenance,
      parentFindingIds: input.parentFindingIds,
      verificationClass: input.verificationClass,
      verificationTier: input.verificationTier,
      fingerprintHash: input.fingerprintHash,
      supersededByFindingId: input.supersededByFindingId,
      counterevidence: input.counterevidence,
      confidenceRationale: input.confidenceRationale,
      severityChangeConditions: input.severityChangeConditions,
      codeLocations: input.codeLocations,
    })
    return {
      ...(input.replaySpecId !== undefined ? { replay_spec_id: input.replaySpecId } : {}),
      ...(input.provenance !== undefined ? { provenance: input.provenance } : {}),
      ...(input.parentFindingIds !== undefined
        ? { parent_finding_ids: input.parentFindingIds?.length ? JSON.stringify(input.parentFindingIds) : null }
        : {}),
      verification_class: promoted.verificationClass,
      ...(input.sourceOrigins !== undefined ? { source_origins: JSON.stringify(input.sourceOrigins) } : {}),
      ...(input.verificationTier !== undefined ? { verification_tier: input.verificationTier } : {}),
      ...(input.fingerprintHash !== undefined ? { fingerprint_hash: input.fingerprintHash } : {}),
      ...(input.supersededByFindingId !== undefined ? { superseded_by_finding_id: input.supersededByFindingId } : {}),
      ...(input.counterevidence !== undefined ? { counterevidence: input.counterevidence } : {}),
      ...(input.confidenceRationale !== undefined ? { confidence_rationale: input.confidenceRationale } : {}),
      ...(input.severityChangeConditions !== undefined ? { severity_change_conditions: input.severityChangeConditions } : {}),
      ...(input.codeLocations !== undefined
        ? { code_locations: input.codeLocations?.length ? JSON.stringify(input.codeLocations) : null }
        : {}),
      status: promoted.status,
      severity: promoted.severity,
      cwe: promoted.cwe,
      origin: promoted.origin,
      triage_status: promoted.triageStatus,
      finding: JSON.stringify(canonical),
      canonical,
    }
  },

  /** The single `INSERT INTO findings` for an encoded row (every promoted column + JSON in one statement). */
  insertRow(client: DatabaseSync, encoded: EncodedFindingRow): void {
    client
      .prepare(`INSERT INTO findings (${INSERT_COLUMNS.join(', ')}) VALUES (${INSERT_COLUMNS.map(() => '?').join(', ')})`)
      .run(...INSERT_COLUMNS.map(c => encoded[c] ?? null))
  },

  /** The single run-scoped `UPDATE findings` for an encoded update; fails closed when the row is not in `runId`. */
  updateRow(client: DatabaseSync, runId: string, id: string, encoded: EncodedFindingUpdate): void {
    const cols = UPDATE_COLUMNS.filter(c => encoded[c] !== undefined)
    const info = client
      .prepare(`UPDATE findings SET ${cols.map(c => `${c} = ?`).join(', ')} WHERE run_id = ? AND id = ?`)
      .run(...cols.map(c => encoded[c] ?? null), runId, id)
    if (Number(info.changes) !== 1) throw new Error(`Finding ${id} not found in run ${runId}.`)
  },

  /** Machine re-writes own neither operator triage nor an attached policy disclaimer: carry the stored row's onto the next body. */
  withOperatorTriage<T extends Finding>(next: T, prior: Finding | TriagedFinding | undefined): T {
    const triage = (prior as TriagedFinding | undefined)?.operatorTriage
    const securityPolicyDisclaimer = next.securityPolicyDisclaimer ?? prior?.securityPolicyDisclaimer
    return {
      ...next,
      ...(securityPolicyDisclaimer !== undefined ? { securityPolicyDisclaimer } : {}),
      ...(triage !== undefined ? { operatorTriage: triage } : {}),
    }
  },

  /**
   * Deserialize a SQLite `findings` row (raw snake_case or Drizzle camelCase) into the canonical
   * TypeScript `TriagedFinding` interface. Relational promoted columns are authoritative whenever present.
   */
  fromRow(input: RawFindingRow | DrizzleFindingRow): TriagedFinding {
    const row = findingRowView(input)
    const rawFinding = typeof row.finding === 'string'
      ? safeJsonParse<TriagedFinding>(row.finding, {} as TriagedFinding)
      : row.finding
    const parentFindingIds = parseJsonArray<string>(row.parentFindingIds)
    const codeLocations = parseJsonArray<CodeLocation>(row.codeLocations)
    const status = row.status && findingStatusSet.has(row.status)
      ? (row.status as FindingStatus)
      : normalizeStatus(rawFinding.status)
    const severity = normalizeSeverity(row.severity || rawFinding.severity)
    const origin = row.origin ? row.origin : normalizeOrigin(rawFinding.origin)
    const cwe = row.cwe ? row.cwe : rawFinding.cwe
    const colTriageStatus = row.triageStatus && operatorTriageStatusSet.has(row.triageStatus)
      ? (row.triageStatus as OperatorTriageStatus)
      : undefined
    const operatorTriage = rawFinding.operatorTriage
      ? {
          ...rawFinding.operatorTriage,
          status: colTriageStatus ?? rawFinding.operatorTriage.status,
          severityOverride: normalizeSeverityOverride(rawFinding.operatorTriage.severityOverride),
        }
      : colTriageStatus && colTriageStatus !== 'open'
        ? { status: colTriageStatus, severityOverride: null, notes: '', updatedAt: 0 }
        : rawFinding.operatorTriage

    // Relational column wins; an absent column + absent JSON field stays absent (exactOptionalPropertyTypes).
    const replaySpecId = row.replaySpecId ?? rawFinding.replaySpecId
    const verificationTier = row.verificationTier ?? rawFinding.verificationTier
    const fingerprintHash = row.fingerprintHash ?? rawFinding.fingerprintHash
    const supersededByFindingId = row.supersededByFindingId ?? rawFinding.supersededByFindingId
    const counterevidence = row.counterevidence ?? rawFinding.counterevidence
    const confidenceRationale = row.confidenceRationale ?? rawFinding.confidenceRationale
    const severityChangeConditions = row.severityChangeConditions ?? rawFinding.severityChangeConditions
    return {
      ...rawFinding,
      id: row.id,
      status,
      severity,
      origin,
      ...(cwe !== undefined ? { cwe } : {}),
      findingKind: row.findingKind,
      ...(replaySpecId !== undefined ? { replaySpecId } : {}),
      ...(verificationTier !== undefined ? { verificationTier } : {}),
      ...(fingerprintHash !== undefined ? { fingerprintHash } : {}),
      ...(supersededByFindingId !== undefined ? { supersededByFindingId } : {}),
      ...(counterevidence !== undefined ? { counterevidence } : {}),
      ...(confidenceRationale !== undefined ? { confidenceRationale } : {}),
      ...(severityChangeConditions !== undefined ? { severityChangeConditions } : {}),
      ...(codeLocations?.length
        ? { codeLocations }
        : rawFinding.codeLocations?.length
          ? { codeLocations: rawFinding.codeLocations }
          : {}),
      provenance: row.provenance,
      ...(parentFindingIds?.length ? { parentFindingIds } : {}),
      verificationStatus: row.verificationClass,
      ...(operatorTriage !== undefined ? { operatorTriage } : {}),
    }
  },

  /**
   * Idempotent SQL backfill populating promoted columns (`status`, `severity`, `cwe`, `origin`,
   * `triage_status`) from `findings.finding` JSON for legacy pre-v10 databases.
   */
  backfillPromotedColumns(client: DatabaseSync): number {
    const sql = promotedFindingColumnSql('finding')
    const sets = PROMOTED_FINDING_COLUMNS.map(c => `${c} = (${sql[c]})`).join(',\n        ')
    const info = client.prepare(`UPDATE findings SET ${sets} WHERE ${promotedFindingDriftSql('', 'finding')}`).run()
    return Number(info.changes ?? 0)
  },

  /**
   * Indexed triage-aware rollup of `(findingCount, confirmedCount)` per run ID using only promoted
   * relational columns (`verification_class`, `status`, `superseded_by_finding_id`, `triage_status`).
   * Matches `projectRunFindings(...).counts.confirmed` on operator surfaces. Zero `json_extract`.
   */
  rollupCountsByRunIds(client: DatabaseSync, runIds: readonly string[]): Map<string, RunFindingRollup> {
    const out = new Map<string, RunFindingRollup>()
    const unique = [...new Set(runIds.filter(Boolean))]
    if (!unique.length) return out
    const leads = FindingCodec.countLiveLeadsByRunIds(client, unique)
    for (const runId of unique) out.set(runId, { runId, findingCount: 0, confirmedCount: 0, leadsCount: leads.get(runId) ?? 0 })
    const placeholders = unique.map(() => '?').join(', ')
    const rows = client.prepare(`
      SELECT
        run_id AS runId,
        count(*) AS findingCount,
        sum(CASE WHEN ${OPERATOR_CONFIRMED_FINDING_PREDICATE_SQL} THEN 1 ELSE 0 END) AS confirmedCount
      FROM findings
      WHERE run_id IN (${placeholders})
        AND superseded_by_finding_id IS NULL
      GROUP BY run_id
    `).all(...unique) as Array<{ runId: string; findingCount: number; confirmedCount: number }>
    for (const row of rows) {
      const counts = { findingCount: Number(row.findingCount ?? 0), confirmedCount: Number(row.confirmedCount ?? 0) }
      out.set(row.runId, { runId: row.runId, ...counts, leadsCount: leads.get(row.runId) ?? 0 })
    }
    return out
  },

  /** Live (non-superseded, non-dismissed) `verification_leads` per run id; every requested id is present. */
  countLiveLeadsByRunIds(client: DatabaseSync, runIds: readonly string[]): Map<string, number> {
    const unique = [...new Set(runIds.filter(Boolean))]
    const out = new Map(unique.map(id => [id, 0]))
    if (!unique.length) return out
    const rows = client.prepare(`
      SELECT run_id AS runId, count(*) AS c FROM verification_leads WHERE run_id IN (${unique.map(() => '?').join(', ')})
        AND superseded_by_finding_id IS NULL AND operator_disposition <> 'dismissed' GROUP BY run_id
    `).all(...unique) as Array<{ runId: string; c: number }>
    for (const row of rows) out.set(row.runId, Number(row.c))
    return out
  },

  /** Indexed count of runtime-confirmed, non-superseded findings for a single run (machine/scorer truth). */
  countConfirmedForRun(client: DatabaseSync, runId: string): number {
    const row = client.prepare(`
      SELECT count(*) AS c
      FROM findings
      WHERE run_id = ? AND ${CONFIRMED_FINDING_PREDICATE_SQL}
    `).get(runId) as { c?: number } | undefined
    return Number(row?.c ?? 0)
  },

  /** Indexed finding query over promoted columns returning canonical `TriagedFinding` objects. */
  queryFindings(
    client: DatabaseSync,
    runId: string,
    filter: FindingQueryFilter = {},
  ): TriagedFinding[] {
    const conditions: string[] = ['run_id = ?']
    const params: Array<string | number> = [runId]
    if (!filter.includeSuperseded) {
      conditions.push('superseded_by_finding_id IS NULL')
    }
    const pushIn = (column: string, value: string | readonly string[] | undefined) => {
      if (value === undefined) return
      const values = Array.isArray(value) ? value : [value]
      if (values.length === 0) {
        conditions.push('1 = 0')
        return
      }
      conditions.push(`${column} IN (${values.map(() => '?').join(', ')})`)
      params.push(...values)
    }
    pushIn('id', filter.id)
    pushIn('status', filter.status)
    pushIn('severity', filter.severity)
    pushIn('triage_status', filter.triageStatus)
    pushIn('verification_class', filter.verificationClass)
    if (filter.cwe !== undefined) {
      conditions.push('cwe = ?')
      params.push(filter.cwe.trim())
    }
    if (filter.origin !== undefined) {
      conditions.push('origin = ?')
      params.push(filter.origin.trim())
    }
    // An id lookup pages by its id count, so a point lookup is never truncated by the list page size.
    const idCount = filter.id === undefined ? 0 : typeof filter.id === 'string' ? 1 : filter.id.length
    const limit = resolvePageLimit(filter.limit, Math.max(idCount, FINDING_QUERY_PAGE_ROWS))
    const offset = resolvePageOffset(filter.offset)
    const rows = client.prepare(`
      SELECT * FROM findings
      WHERE ${conditions.join(' AND ')}
      ORDER BY rowid ASC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset) as unknown as RawFindingRow[]
    return rows.map(row => FindingCodec.fromRow(row))
  },
}
