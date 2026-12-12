/**
 * C19 W1 (`C19-E1`): the silent kernel-rejection tap feeding the run's `ReviewLeadEscrow`.
 *
 * Every live kernel rejection (verify_chain `finish()`, `verify_claim` / `run_experiment` settlement,
 * `submit_verify_script` incl. non-authz custody verdicts) calls `observe(...)` with structured codes only. The tap
 * shapes a `LeadCandidate` from HOST-recorded exchanges (never model claims), binds the run's persisted Kernel-Input
 * Snapshot of the rejected attempt (written by `liveKisSink`) and the static guard asymmetries / role effects of the
 * operation, and hands it to the escrow. It never returns anything to the caller, never throws, and never changes the
 * tool response the model sees.
 */
import { createHash } from 'node:crypto'
import type { LeadHostExchange, LeadStaticGuardAsymmetry } from '../../../lead.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../../core/url/lead-operation-key.ts'
import { bindEvidence, operationRequirement } from '../../kernel/support/evidence-binding.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf, splitOperationSuffix } from '../../protocol/operation-key.ts'
import type { IntraTenantRolePremise } from '../../kernel/oracles/intra-tenant-rbac.ts'
import { resolveReviewLeadRunBudget } from '../../run-safety-budgets.ts'
import {
  DEFAULT_EFFECT_FIELD,
  type RecordedRequestExchange,
} from '../../core/ports/recorded-exchange.ts'
import {
  parseKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../replay/kernel-input-snapshot.ts'
import type { LeadCandidate } from './lead-admission.ts'
import type { ReviewLeadEscrow } from './lead-escrow.ts'
import { classifyKernelRejectCode, isHardDropRejectClass } from './reject-lattice.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'

/** One structured kernel rejection (codes + ids only; never reason prose or bodies). */
export interface LeadRejectionObservation {
  readonly family: string
  readonly oracle: string
  readonly reasonCode: string | null | undefined
  readonly origin?: string | null
  readonly method?: string | null
  readonly path?: string | null
  /** Multiplexed protocol opId (`gql:…`, `trpc:…`, ...) of the rejected operation; else a `#<opId>` suffix on `path`. */
  readonly opId?: string | null
  readonly probeExchangeId?: string | null
  readonly exchangeIds?: readonly string[]
}

export interface LeadRejectionTap {
  observe(observation: LeadRejectionObservation): void
}

/** Persona metadata the tap needs to attribute host exchanges (tenant + role); structural `grant.personas` subset. */
export interface LeadTapPersona {
  readonly tenantRef?: string | null
  readonly privilege?: string | null
  readonly roleLabel?: string | null
}

/** Structural mirror of a static `MissingRoleGuardLead` (`verify` may not import `discovery`). */
export interface LeadTapPolicyLead {
  readonly routeHint?: string
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
}

/** Persisted KIS row; `id` is the stable row identity (attempt indices may interleave across resumed/concurrent writers). */
interface KisRowLike {
  readonly id: string
  readonly outcome: string
  readonly snapshotJson: string
}

export interface LeadRejectionTapDeps {
  readonly escrow: Pick<ReviewLeadEscrow, 'observeRejection'> | null | undefined
  readonly runId: string
  /** Run store exposing the persisted KIS rows (`Store.listKernelInputSnapshots`). */
  readonly kisStore?: { listKernelInputSnapshots?(runId: string): readonly KisRowLike[] } | null
  readonly recordedExchanges?: () => readonly RecordedRequestExchange[]
  readonly personas?: ReadonlyMap<string, LeadTapPersona>
  readonly policyLeads?: readonly LeadTapPolicyLead[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly runWorkload?: number
  /** Structured counter hook (`seam.lead.tapped`); never receives payloads. */
  readonly onTapped?: () => void
  /** Structured counter hook (`seam.lead.kis_unbound`): a non-hard-drop rejection with no persisted KIS row bound. */
  readonly onKisUnbound?: () => void
  /** Structured, secret-free tap failure (error class name only); the caller's verdict path is never affected. */
  readonly onTapFailed?: (errorName: string) => void
}

/** A rejected KIS capsule bound to its persisted row id (`verification_leads.kis_snapshot_id`). */
interface BoundKis {
  readonly id: string
  readonly snapshot: KernelInputSnapshotV1
}

const OP_HINT_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/\S*)$/i
const is2xx = (s: number): boolean => s >= 200 && s <= 299
const lower = (v: string | null | undefined): string => (v ?? '').trim().toLowerCase()

/**
 * Lead operation identity shared by the tap, the finding sink's confirm observation / supersede, and flush (BH16-04:
 * one canonical key, `canonicalLeadOperationKey`): concrete ids and `{x}` / `:x` route params fold into `:id`, and a
 * multiplexed protocol opId (explicit, or a `#<opId>` path suffix) stays part of the identity.
 */
export const leadOperationKey = canonicalLeadOperationKey
const pathOf = (pathAndQuery: string): string => pathAndQuery.split(/[?#]/, 1)[0] || '/'
/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

function stateDigest(ex: RecordedRequestExchange): string | undefined {
  const body = ex.responseJson !== undefined ? JSON.stringify(ex.responseJson) : ex.responseBody
  return body ? createHash('sha256').update(body).digest('hex').slice(0, 32) : undefined
}

/** One recorded request, as the shared protocol decoder reads it. */
interface WireRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: unknown
}

/**
 * BH86: decoded protocol opId of one recorded request (shared `decodeProtocolRequest`; `''` for REST), so two
 * operations on one GraphQL / JSON-RPC endpoint never share a lead key. `null` (unobserved) when the binding layer
 * cannot observe the operation (`bindEvidence` of the request against itself: a codec sentinel opId such as an
 * over-budget or unresolvable document, or a repeated-key JSON carrier), so such an exchange witnesses nothing.
 */
function decodedOpId(r: WireRequest): string | null {
  const recorded = {
    origin: r.origin,
    method: r.method,
    pathAndQuery: r.pathAndQuery,
    requestHeaders: r.headers ?? null,
    requestBody: r.body,
  }
  if (!bindEvidence([operationRequirement(recorded, recorded)]).bound) return null
  const { opId } = decodeProtocolRequest({
    origin: r.origin,
    method: r.method,
    path: r.pathAndQuery,
    headers: r.headers,
    body: r.body,
  })
  return protocolOpIdOf(opId)
}
const wireOperationKey = (r: WireRequest): string | null => {
  const opId = decodedOpId(r)
  return opId === null ? null : leadOperationKey(r.method, r.pathAndQuery, opId)
}

const recordedRequest = (ex: RecordedRequestExchange): WireRequest => ({
  origin: ex.origin,
  method: ex.method,
  pathAndQuery: ex.pathAndQuery,
  headers: ex.requestHeaders,
  // Raw wire bytes first: a parsed body has already folded a repeated-key carrier `bindEvidence` must see.
  body: ex.requestBody ?? ex.requestJson,
})

function toHostExchange(
  ex: RecordedRequestExchange,
  seq: number,
  probeId: string,
  probeOp: string,
  personas: ReadonlyMap<string, LeadTapPersona>,
): LeadHostExchange | null {
  const method = ex.method.trim().toUpperCase()
  const operationKey = ex.exchangeId === probeId ? probeOp : wireOperationKey(recordedRequest(ex))
  if (operationKey === null) return null
  const handle = ex.persona?.trim() || null
  const meta = handle ? personas.get(handle) : undefined
  const ok = is2xx(ex.status)
  const digest = isReplaySafeReadMethod(method) && ok ? stateDigest(ex) : undefined
  const kind: LeadHostExchange['kind'] =
    ex.exchangeId === probeId
      ? 'probe'
      : digest
        ? 'readback'
        : ok && handle && operationKey !== probeOp
          ? 'sibling'
          : 'control'
  return {
    exchangeId: ex.exchangeId,
    kind,
    seq,
    origin: leadOrigin(ex.origin),
    method,
    operationKey,
    status: ex.status,
    wireSent: true,
    actorPersona: handle,
    actorTenant: meta?.tenantRef?.trim() || null,
    actorRole: meta?.privilege?.trim() || meta?.roleLabel?.trim() || null,
    isAnonymous: !handle,
    objectRef: `${leadOrigin(ex.origin)}${pathOf(ex.pathAndQuery)}`,
    ...(digest ? { stateDigest: digest } : {}),
  }
}

/** A snapshot fact's recorded request (its query map re-attached to the path). */
const kisRequest = (f: KernelInputSnapshotV1['facts'][number]): WireRequest => {
  const q = new URLSearchParams(f.query ?? {}).toString()
  return {
    origin: f.origin,
    method: f.method,
    pathAndQuery: q ? `${f.path}?${q}` : f.path,
    headers: f.requestHeaders,
    body: f.requestBody,
  }
}

/** Host exchanges of a kernel snapshot (used when the rejected transcript was not brokered through the live seam). */
function kisExchanges(
  s: KernelInputSnapshotV1,
  probeId: string,
  probeOp: string,
): LeadHostExchange[] {
  return s.facts.flatMap(f => {
    const method = f.method.trim().toUpperCase()
    const operationKey = f.exchangeId === probeId ? probeOp : wireOperationKey(kisRequest(f))
    if (operationKey === null) return []
    return [
      {
        exchangeId: f.exchangeId,
        kind: f.exchangeId === probeId ? 'probe' : 'control',
        seq: f.seq,
        origin: leadOrigin(f.origin),
        method,
        operationKey,
        status: f.status,
        wireSent: true,
        actorPersona: f.actorPersona,
        actorTenant: f.actorTenant,
        actorRole: f.actorRole ?? null,
        isAnonymous: f.isAnonymous === true || !f.actorPersona,
        objectRef: `${leadOrigin(f.origin)}${pathOf(f.path)}`,
      },
    ]
  })
}

/** Inverse of the canonical `DEFAULT_EFFECT_FIELD` (changed readback field -> role-defining effect kind). */
const ROLE_EFFECT_KIND_BY_FIELD: ReadonlyMap<string, string> = new Map(
  Object.entries(DEFAULT_EFFECT_FIELD).map(([kind, field]) => [field, kind]),
)

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Role-defining effect observed by the HOST: the rejected attempt's own before/after readback (kernel input facts)
 * changed exactly the canonical field of one effect kind (`ROLE_EFFECT_KIND_BY_FIELD`). Fails closed (`undefined`)
 * when the readbacks are missing / non-object, nothing changed, or the change is ambiguous across effect kinds.
 */
export function readbackRoleEffect(s: KernelInputSnapshotV1 | null): LeadCandidate['hostEffect'] {
  const fact = (id: string | null | undefined) =>
    id ? s?.facts.find(f => f.exchangeId === id) : undefined
  const before = fact(s?.claims.before)?.responseJson,
    after = fact(s?.claims.after)?.responseJson
  if (!isRecord(before) || !isRecord(after)) return undefined
  const hits = [...ROLE_EFFECT_KIND_BY_FIELD].filter(
    ([field]) =>
      field in before &&
      field in after &&
      JSON.stringify(before[field]) !== JSON.stringify(after[field]),
  )
  return hits.length === 1 ? { effectKind: hits[0]![1], changedField: hits[0]![0] } : undefined
}

/**
 * Canonical lead key of a static `METHOD /path[#opId]` hint. The protocol opId (`#gql:` / `#next-action:` / `#ns:`)
 * stays in the identity (never `#`-truncated), so one GraphQL mutation's guard never covers a sibling mutation.
 */
const hintOpKey = (hint: string | undefined): string | null => {
  const m = hint ? OP_HINT_RE.exec(hint.trim()) : null
  return m ? leadOperationKey(m[1]!, m[2]!) : null
}

/** Run-scoped tap; `escrow: null` yields an inert tap (no work at all). */
export function createLeadRejectionTap(deps: LeadRejectionTapDeps): LeadRejectionTap {
  const escrow = deps.escrow
  if (!escrow) return { observe: () => undefined }
  const personas = deps.personas ?? new Map<string, LeadTapPersona>()
  const { maxObserved } = resolveReviewLeadRunBudget(
    deps.runWorkload !== undefined ? { runWorkload: deps.runWorkload } : {},
  )
  const rejectedKis = new Map<string, BoundKis>()
  // Seen-set by KIS row id (never an `attemptIndex` cursor): rows from a resumed or concurrent writer that land with
  // a lower index than one already indexed are still observed. Run-scoped: released with the tap.
  const seenKisRows = new Set<string>()

  /** Incrementally index newly persisted REJECTED snapshots by probe exchange id (bounded by the escrow budget). */
  const snapshotFor = (probeIds: readonly string[]): BoundKis | null => {
    const rows = deps.kisStore?.listKernelInputSnapshots?.(deps.runId) ?? []
    for (const row of rows) {
      if (seenKisRows.has(row.id)) continue
      seenKisRows.add(row.id)
      if (row.outcome !== 'rejected') continue
      const snap = parseKernelInputSnapshot(row.snapshotJson)
      if (!snap?.claims.probe) continue
      rejectedKis.delete(snap.claims.probe)
      rejectedKis.set(snap.claims.probe, { id: row.id, snapshot: snap })
      if (rejectedKis.size > maxObserved) rejectedKis.delete(rejectedKis.keys().next().value!)
    }
    for (const id of probeIds) {
      const hit = rejectedKis.get(id)
      if (hit) return hit
    }
    return null
  }

  const staticGuardsFor = (op: string): LeadStaticGuardAsymmetry[] =>
    (deps.policyLeads ?? []).flatMap(l =>
      leadOperationKeyCovers(hintOpKey(l.routeHint ?? l.operationHint), op) &&
      l.requiredRoles.length > 0
        ? [
            {
              source: 'missing_role_guard' as const,
              operationKey: op,
              requiredRoles: [...l.requiredRoles],
            },
          ]
        : [],
    )
  const hostEffectFor = (op: string): LeadCandidate['hostEffect'] => {
    for (const p of deps.hostRolePremises ?? []) {
      if (p.kind !== 'role_defining_mutation') continue
      if (leadOperationKeyCovers(hintOpKey(p.operationKey), op))
        return { effectKind: p.effectKind, changedField: p.changedField }
    }
    return undefined
  }

  const build = (o: LeadRejectionObservation): LeadCandidate | null => {
    const reasonCode = (o.reasonCode ?? '').trim()
    const recorded = deps.recordedExchanges?.() ?? []
    const ids = [
      ...new Set([o.probeExchangeId, ...(o.exchangeIds ?? [])].filter((x): x is string => !!x)),
    ]
    const cls = classifyKernelRejectCode(reasonCode)
    const bound = isHardDropRejectClass(cls) ? null : snapshotFor(ids)
    if (!bound && !isHardDropRejectClass(cls)) deps.onKisUnbound?.()
    const snapshot = bound?.snapshot ?? null
    const probeId = o.probeExchangeId || snapshot?.claims.probe || ids[ids.length - 1] || null
    const probeRec = probeId ? recorded.find(e => e.exchangeId === probeId) : undefined
    const probeFact = probeId ? snapshot?.facts.find(f => f.exchangeId === probeId) : undefined
    // The host-recorded probe defines the operation identity (BH86: its decoded protocol opId; every other host exchange
    // carries its own). The observation's opId stands in only when the recorded probe decodes none.
    const origin = probeRec?.origin ?? probeFact?.origin ?? o.origin
    const method = probeRec?.method ?? probeFact?.method ?? o.method
    const path = probeRec?.pathAndQuery ?? probeFact?.path ?? o.path
    if (!origin || !method || !path) return null
    const probeOpId = probeRec
      ? decodedOpId(recordedRequest(probeRec))
      : probeFact
        ? decodedOpId(kisRequest(probeFact))
        : ''
    if (probeOpId === null) return null
    const opId = probeOpId || o.opId || splitOperationSuffix(o.path).opId
    const operationKey = leadOperationKey(method, path, opId)
    const base = leadOrigin(origin)
    const relevant = recorded
      .map((e, i) => [e, i] as const)
      .filter(([e]) => leadOrigin(e.origin) === base)
      .slice(-maxObserved)
    const exchanges = relevant.flatMap(([e, i]) => {
      const ex = toHostExchange(e, i, probeId ?? '', operationKey, personas)
      return ex ? [ex] : []
    })
    if (snapshot && probeId) {
      const seen = new Set(exchanges.map(e => e.exchangeId))
      for (const e of kisExchanges(snapshot, probeId, operationKey))
        if (!seen.has(e.exchangeId)) exchanges.push(e)
    }
    // Static guards / host role effects match the opId-bound identity (REST: identical to the wire operation).
    const hostEffect = hostEffectFor(operationKey) ?? readbackRoleEffect(snapshot)
    return {
      origin: base,
      operationKey,
      family: o.family,
      oracle: o.oracle,
      reasonCode,
      probeExchangeId: probeId,
      exchanges,
      kernelSnapshot: snapshot,
      kisSnapshotId: bound?.id ?? null,
      missingFact: snapshot?.verdict.missingFact ?? null,
      staticGuards: staticGuardsFor(operationKey),
      ...(hostEffect ? { hostEffect } : {}),
    }
  }

  return {
    observe(o) {
      try {
        const candidate = build(o)
        if (!candidate) return
        escrow.observeRejection(candidate)
        deps.onTapped?.()
      } catch (err) {
        // Silent toward the model by contract; surfaced to the operator as a structured, secret-free event.
        deps.onTapFailed?.(err instanceof Error ? err.name : typeof err)
      }
    },
  }
}
