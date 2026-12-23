/**
 * CRP Track D2 live producer of the `write_field_mask` intra-tenant RBAC role premise (`layer: verify`, selection only).
 *
 * A write route may let a lower role set a field the server hides from that role's own read of the same record. No
 * sibling route is denied, but the proof round can carry the whole wire argument: a privileged read and the prober's
 * read of the probe's exact REST target serve one record that differs only in the field the probe writes the host
 * marker into. This module names those arms by host exchange id. Field names are opaque keys (no vocabulary), and the
 * untouched kernel (`kernel/causal/rbac-dynamic-premise-eval.ts`) re-derives every conjunct, quiet window included,
 * from the sealed transcript it is handed.
 *
 * The latest pre-probe read of each side is cited (the tightest quiet window). A field any recorded read ever showed the
 * prober on that record is open, over the run's complete same-origin transcript and not only the round; a truncated
 * transcript could hide such a read, so it binds nothing.
 */
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type { WriteFieldMaskPremise } from '../../kernel/causal/rbac-dynamic-premise-eval.ts'
import { oracleFactId, stableJson } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../../kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../../kernel/fact-graph/types.ts'
import type { IntraTenantRbacExchange } from '../../kernel/index.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { leafVisitor, walkJsonBounded } from '../../kernel/support/bounded-json-walk.ts'
import { soleResponseJson } from '../../kernel/support/capability-lattice.ts'
import { isSerialEntityId, readOwnPrimaryId } from '../../kernel/support/rbac-wire-premise-kit.ts'
import { isWholeOkStatus } from '../../kernel/support/typed-outcome.ts'
import type { SameOriginTranscript } from '../coding-prove/prove-host-ports.ts'
import {
  aliveSelfIdentity,
  norm,
  roundAliveCandidates,
} from './live-dynamic-role-premises-helpers.ts'
import { carrierOf } from './live-dynamic-soft-denial-proof.ts'
import { isConcreteIdValue } from './role-premise-coverage.ts'

/** The first structural arm the round lacks (host telemetry; never a verdict input). */
export type WriteFieldMaskUnresolved =
  | 'probe_unsupported'
  | 'marker_field_unbound'
  | 'privileged_read_missing'
  | 'actor_read_missing'
  | 'transcript_truncated'
  | 'member_alive_missing'
  | 'self_target'
  | FieldMaskMiss

/** Why two reads of the target show no field mask. */
type FieldMaskMiss = 'privileged_unexposed' | 'actor_exposed' | 'not_field_level'

export type WriteFieldMaskOutcome =
  | { readonly kind: 'bound'; readonly premise: WriteFieldMaskPremise }
  | { readonly kind: 'unresolved'; readonly reason: WriteFieldMaskUnresolved }

export interface WriteFieldMaskInput {
  /** The round's write probe (kernel view). */
  readonly probe: IntraTenantRbacExchange
  /** The probe's decoded operation key (the kernel re-checks it against the probe fact). */
  readonly operationKey: string
  /** Every host-recorded exchange of the round, the probe included (kernel views). */
  readonly round: readonly IntraTenantRbacExchange[]
  /** The host-minted marker of the round (`null`: none was minted). */
  readonly mutationMarker: string | null
  /** The prober's broker-attested custody identifiers. */
  readonly actorCustody: readonly string[]
  /** Broker-attested custody header names of the witness principals. */
  readonly attestedAuthHeaders: readonly string[]
  readonly outranksProbe: (persona: string) => boolean
  readonly tenant: string
  /** The run's same-origin transcript (veto only: a read that showed the prober the field). */
  readonly transcript: SameOriginTranscript
}

type JsonRecord = Readonly<Record<string, unknown>>
const isRecord = (v: unknown): v is JsonRecord =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** The record id a REST item target addresses (its last path segment), else `null`. */
export function itemLeafIdOf(pathAndQuery: string): string | null {
  const [wire = ''] = pathAndQuery.split('#', 1)
  const [path = ''] = wire.split('?', 1)
  const id = path.split('/').filter(Boolean).at(-1)
  return id !== undefined && !id.includes('%') && isSerialEntityId(id) && isConcreteIdValue(id)
    ? id
    : null
}

/** Members keyed `field` (case-insensitive) anywhere in `json`; `null` once the bounded walk is exhausted. */
function countField(json: unknown, field: string): number | null {
  const want = field.toLowerCase()
  let total = 0
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onEntry: key => {
        if (key.toLowerCase() === want) total += 1
        return 'descend'
      },
    }),
  )
  return walk.kind === 'complete' ? total : null
}

/** `F`: the one top-level request member holding exactly the host marker (no second spelling in the body). */
export function markedFieldOf(requestJson: unknown, marker: string): string | null {
  if (!isRecord(requestJson)) return null
  const keys = Object.keys(requestJson).filter(k => requestJson[k] === marker)
  const [field] = keys
  if (field === undefined || keys.length > 1 || field === '' || field.trim() !== field) return null
  return countField(requestJson, field) === 1 ? field : null
}

/** The read's own record: the JSON root, or the object behind single-key object envelopes (`{data: record}`). */
function resourceRecordOf(json: unknown): { readonly at: string; readonly rec: JsonRecord } | null {
  const at: string[] = []
  let node = json
  while (isRecord(node)) {
    const [key, ...rest] = Object.keys(node)
    const only = key !== undefined && rest.length === 0 ? node[key] : undefined
    if (key === undefined || !isRecord(only)) return { at: JSON.stringify(at), rec: node }
    at.push(key)
    node = only
  }
  return null
}

/** The target record of `json` holding one non-null `field`, else `null`. */
function exposedRecordOf(json: unknown, field: string, id: string) {
  const read = resourceRecordOf(json)
  if (read === null || readOwnPrimaryId(read.rec) !== id || !Object.hasOwn(read.rec, field)) {
    return null
  }
  const value = read.rec[field]
  return value !== null && value !== undefined && countField(json, field) === 1 ? read : null
}

/** A privileged read of the target exposes `field` (the pre-probe broker asks before sending the actor's read). */
export const exposesField = (json: unknown, field: string, id: string): boolean =>
  exposedRecordOf(json, field, id) !== null

/** `null`: the two reads serve one record differing only in `field`, which the actor's read omits or holds `null`. */
export function fieldMaskMiss(
  privileged: unknown,
  actor: unknown,
  field: string,
  id: string,
): FieldMaskMiss | null {
  const priv = exposedRecordOf(privileged, field, id)
  if (priv === null) return 'privileged_unexposed'
  const mine = resourceRecordOf(actor)
  if (mine === null) return 'not_field_level'
  const held = Object.hasOwn(mine.rec, field)
  if ((held && mine.rec[field] !== null) || countField(actor, field) !== (held ? 1 : 0))
    return 'actor_exposed'
  const rest = (r: JsonRecord) =>
    stableJson(Object.fromEntries(Object.entries(r).filter(([k]) => k !== field)))
  const same =
    priv.at === mine.at &&
    readOwnPrimaryId(mine.rec) === id &&
    Object.keys(priv.rec).length === Object.keys(mine.rec).length + (held ? 0 : 1) &&
    rest(priv.rec) === rest(mine.rec)
  return same ? null : 'not_field_level'
}

/** Some record `id` in `json` holds a non-null `field`; an exhausted walk is unproven, so it counts as shown. */
function showsField(json: unknown, field: string, id: string): boolean {
  const want = field.toLowerCase()
  let shown = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onObjectEnd: obj => {
        if (readOwnPrimaryId(obj) !== id) return
        for (const [k, v] of Object.entries(obj))
          if (k.toLowerCase() === want && v !== null && v !== undefined) shown = true
      },
    }),
  )
  return shown || walk.kind !== 'complete'
}

/** A 2xx `GET` the run recorded for the prober shows `field` on the target record (any route, any round). */
function historyShowsField(
  history: readonly RecordedRequestExchange[],
  actor: string,
  field: string,
  id: string,
): boolean {
  return history.some(
    e =>
      norm(e.persona) === actor &&
      canonicalMethod(e.method) === 'GET' &&
      isHttp2xx(e.status) &&
      showsField(carrierOf(e.responseJson, e.responseBody).json, field, id),
  )
}

const isWholeOkRead = (f: FactExchange): boolean =>
  f.transport === 'rest' &&
  f.isReadOperation &&
  isWholeOkStatus(f.status) &&
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError

const unresolved = (reason: WriteFieldMaskUnresolved): WriteFieldMaskOutcome => ({
  kind: 'unresolved',
  reason,
})

/** Propose the `write_field_mask` arms of a write probe from its round, or name the first structural arm missing. */
export function resolveWriteFieldMaskPremise(input: WriteFieldMaskInput): WriteFieldMaskOutcome {
  const { probe, round, mutationMarker } = input
  const tenant = norm(input.tenant)
  const actor = norm(probe.actorPersona)
  const graph = buildOracleFactGraph(round)
  const pf = graph.exchangesById.get(oracleFactId(probe))
  if (!graph.integrity.ok || pf === undefined || tenant === '' || actor === '')
    return unresolved('probe_unsupported')
  const id = itemLeafIdOf(pf.pathAndQuery)
  if (
    id === null ||
    pf.isReadOperation ||
    pf.transport !== 'rest' ||
    canonicalMethod(pf.method) === 'DELETE'
  )
    return unresolved('probe_unsupported')
  const body = probe.requestBody
  const requestJson =
    typeof body === 'string' ? carrierOf(undefined, body).json : carrierOf(body, undefined).json
  const field = mutationMarker === null ? null : markedFieldOf(requestJson, mutationMarker)
  if (field === null) return unresolved('marker_field_unbound')

  // The graph is host-sequenced: its prefix is the exact pre-probe set.
  const before = graph.exchanges.slice(0, graph.exchanges.indexOf(pf))
  const rawOf = new Map(round.map(e => [oracleFactId(e), e] as const))
  const latestRead = (by: (e: IntraTenantRbacExchange) => boolean) => {
    const fact = before.findLast(f => {
      const raw = rawOf.get(f.exchangeId)
      return (
        raw !== undefined &&
        isWholeOkRead(f) &&
        f.origin === pf.origin &&
        f.pathAndQuery === pf.pathAndQuery &&
        norm(raw.actorTenant) === tenant &&
        by(raw)
      )
    })
    const raw = fact && rawOf.get(fact.exchangeId)
    return fact && raw ? { raw, json: soleResponseJson(fact) } : null
  }
  const priv = latestRead(
    e =>
      typeof e.actorPersona === 'string' &&
      norm(e.actorPersona) !== actor &&
      input.outranksProbe(e.actorPersona),
  )
  const requiredRole = priv?.raw.actorRole ?? ''
  if (priv === null || requiredRole.trim() === '') return unresolved('privileged_read_missing')
  const mine = latestRead(e => norm(e.actorPersona) === actor)
  if (mine === null) return unresolved('actor_read_missing')
  const miss = fieldMaskMiss(priv.json, mine.json, field, id)
  if (miss !== null) return unresolved(miss)
  if (input.transcript.kind === 'truncated') return unresolved('transcript_truncated')
  const roundShows = graph.exchanges.some(
    f =>
      norm(rawOf.get(f.exchangeId)?.actorPersona) === actor &&
      f.isReadOperation &&
      isHttp2xx(f.status) &&
      showsField(soleResponseJson(f), field, id),
  )
  if (roundShows || historyShowsField(input.transcript.exchanges, actor, field, id))
    return unresolved('actor_exposed')

  const candidates = roundAliveCandidates({ probe, allExchanges: round }, pf.origin, actor, tenant)
  for (const c of candidates) {
    const self = aliveSelfIdentity(c.read, input.actorCustody, round, tenant)
    if (self === null) continue
    if (self.selfIds.has(id)) return unresolved('self_target')
    return {
      kind: 'bound',
      premise: {
        kind: 'write_field_mask',
        hostVerified: attestHostVerifiedPremise('write_field_mask'),
        operationKey: input.operationKey,
        requiredRole,
        ...(input.attestedAuthHeaders.length > 0
          ? { attestedAuthHeaders: [...input.attestedAuthHeaders] }
          : {}),
        field,
        privReadId: priv.raw.exchangeId,
        actorReadId: mine.raw.exchangeId,
        memberAliveId: c.exchangeId,
        actorSubject: self.actorSubject,
        actorCustody: [...input.actorCustody],
      },
    }
  }
  return unresolved('member_alive_missing')
}
