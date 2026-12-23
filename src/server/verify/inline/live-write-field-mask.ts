/**
 * CRP Track D2 live producer of the `write_field_mask` intra-tenant RBAC role premise (`layer: verify`, selection only).
 *
 * A write route may let a lower role set a field the server hides from that role's own read of the same record. No
 * sibling route is denied, but the proof round can carry the whole wire argument: a privileged read and the prober's
 * read of the probe's exact REST target serve one record that differs only in the field the probe writes the host
 * marker into (omitted, `null`, or a redacted string such as `****ab` that reveals neither the privileged value nor the
 * marker; sibling role metadata may differ). This module names those arms by host exchange id. Field names are opaque keys (no vocabulary), and the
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

/**
 * `F`: the one top-level request member whose string value holds the host marker (`P-` + marker included); no other
 * member carries the marker and no second spelling of `F` is in the body (the kernel's `probeWrittenField`).
 */
export function markedFieldOf(requestJson: unknown, marker: string): string | null {
  if (!isRecord(requestJson) || marker === '') return null
  const keys = Object.keys(requestJson).filter(k => stableJson(requestJson[k]).includes(marker))
  const [field] = keys
  if (field === undefined || keys.length > 1 || field === '' || field.trim() !== field) return null
  const v = requestJson[field]
  return typeof v === 'string' && v.includes(marker) && countField(requestJson, field) === 1
    ? field
    : null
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

/** `s` reveals `secret`: holds its trimmed text verbatim or case-folded (an empty secret is revealed by anything). */
function reveals(s: string, secret: string): boolean {
  const t = secret.trim()
  return t === '' || s.includes(t) || s.toLowerCase().includes(t.toLowerCase())
}

/**
 * The kernel's mask forms of the actor's `F` against the privileged prior `P` (`rbac-dynamic-premise-eval.ts`
 * `maskFormOf`): `withheld` (omitted or `null`), `redacted` (a string revealing neither a string `P` nor the marker),
 * else `null` (open).
 */
type MaskForm = 'withheld' | 'redacted'
function maskFormOf(value: unknown, prior: unknown, marker: string): MaskForm | null {
  if (value === null || value === undefined) return 'withheld'
  return typeof value === 'string' &&
    typeof prior === 'string' &&
    !reveals(value, prior) &&
    !reveals(value, marker)
    ? 'redacted'
    : null
}

/** A non-null `F` value open to its reader under the actor's mask form. */
type OpensField = (v: unknown) => boolean
const opensUnder = (form: MaskForm, prior: unknown, marker: string): OpensField =>
  form === 'withheld'
    ? v => v !== null && v !== undefined
    : v => v !== null && v !== undefined && maskFormOf(v, prior, marker) === null

/**
 * One record (one envelope path, the target id on both sides) sharing >= 1 equal non-id data member (a non-blank string
 * or finite number, not `field`): sibling role metadata may differ, a summary projection sharing only the id may not.
 */
function sameRecord(
  priv: { readonly at: string; readonly rec: JsonRecord },
  mine: { readonly at: string; readonly rec: JsonRecord },
  field: string,
  id: string,
): boolean {
  if (priv.at !== mine.at || readOwnPrimaryId(mine.rec) !== id) return false
  const want = field.toLowerCase()
  return Object.entries(priv.rec).some(
    ([k, v]) =>
      ((typeof v === 'string' && v.trim() !== '') ||
        (typeof v === 'number' && Number.isFinite(v))) &&
      k.toLowerCase() !== want &&
      readOwnPrimaryId({ [k]: v }) === null &&
      norm(String(v)) !== id &&
      Object.hasOwn(mine.rec, k) &&
      stableJson(v) === stableJson(mine.rec[k]),
  )
}

/** The actor's mask form when the two reads serve one record whose `field` the actor's read masks, else the miss. */
function fieldMaskOf(
  privileged: unknown,
  actor: unknown,
  field: string,
  id: string,
  marker: string,
):
  | { readonly kind: 'miss'; readonly miss: FieldMaskMiss }
  | { readonly kind: 'masked'; readonly form: MaskForm; readonly prior: unknown } {
  const priv = exposedRecordOf(privileged, field, id)
  if (priv === null) return { kind: 'miss', miss: 'privileged_unexposed' }
  const mine = resourceRecordOf(actor)
  if (mine === null) return { kind: 'miss', miss: 'not_field_level' }
  const held = Object.hasOwn(mine.rec, field)
  const prior = priv.rec[field]
  const form = maskFormOf(mine.rec[field], prior, marker)
  if (form === null || countField(actor, field) !== (held ? 1 : 0))
    return { kind: 'miss', miss: 'actor_exposed' }
  return sameRecord(priv, mine, field, id)
    ? { kind: 'masked', form, prior }
    : { kind: 'miss', miss: 'not_field_level' }
}

/** `null`: the two reads serve one record whose `field` the actor's read masks (omitted, `null` or redacted). */
export function fieldMaskMiss(
  privileged: unknown,
  actor: unknown,
  field: string,
  id: string,
  marker: string,
): FieldMaskMiss | null {
  const out = fieldMaskOf(privileged, actor, field, id, marker)
  return out.kind === 'miss' ? out.miss : null
}

/**
 * The actor's read holds a non-null redacted `field` on the target record: the kernel then needs the prober's own read
 * of the target after the probe, still hiding the marker (the readback broker sends it).
 */
export function redactsField(actor: unknown, field: string, id: string): boolean {
  const mine = resourceRecordOf(actor)
  const v = mine === null ? undefined : mine.rec[field]
  return mine !== null && readOwnPrimaryId(mine.rec) === id && typeof v === 'string'
}

/** Some record `id` in `json` holds an open `field`; an exhausted walk is unproven, so it counts as shown. */
function showsField(json: unknown, field: string, id: string, opens: OpensField): boolean {
  const want = field.toLowerCase()
  let shown = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onObjectEnd: obj => {
        if (readOwnPrimaryId(obj) !== id) return
        for (const [k, v] of Object.entries(obj))
          if (k.toLowerCase() === want && opens(v)) shown = true
      },
    }),
  )
  return shown || walk.kind !== 'complete'
}

/** A 2xx `GET` the run recorded for the prober shows an open `field` on the target record (any route, any round). */
function historyShowsField(
  history: readonly RecordedRequestExchange[],
  actor: string,
  field: string,
  id: string,
  opens: OpensField,
): boolean {
  return history.some(
    e =>
      norm(e.persona) === actor &&
      canonicalMethod(e.method) === 'GET' &&
      isHttp2xx(e.status) &&
      showsField(carrierOf(e.responseJson, e.responseBody).json, field, id, opens),
  )
}

const isWholeOkRead = (f: FactExchange): boolean =>
  f.transport === 'rest' &&
  f.isReadOperation &&
  isWholeOkStatus(f.status) &&
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError

/**
 * The prober's custody without its redacted `F` renderings. The ledger learns a caller-relative identity from any
 * singleton string one principal's read of a path holds and no peer's does, so the redacted `F` (`****ab`) of the
 * field-mask read pair itself is learned as the prober's identity and would veto its target as the prober's own record.
 * The differential already explains that value as the role rendering of the privileged `F`, never an identity: each
 * redacted `F` string a pre-probe prober read of the target record holds is dropped, every other anchor kept.
 */
function custodyBesideRedaction(
  custody: readonly string[],
  form: MaskForm,
  target: { readonly reads: readonly FactExchange[]; readonly field: string; readonly id: string },
): readonly string[] {
  if (form === 'withheld') return custody
  const rendered = new Set<string>()
  for (const f of target.reads) {
    const read = resourceRecordOf(soleResponseJson(f))
    const v = read?.rec[target.field]
    if (read && readOwnPrimaryId(read.rec) === target.id && typeof v === 'string')
      rendered.add(norm(v))
  }
  return custody.filter(c => !rendered.has(norm(c)))
}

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
  if (field === null || mutationMarker === null) return unresolved('marker_field_unbound')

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
  const mask = fieldMaskOf(priv.json, mine.json, field, id, mutationMarker)
  if (mask.kind === 'miss') return unresolved(mask.miss)
  if (input.transcript.kind === 'truncated') return unresolved('transcript_truncated')
  const opens = opensUnder(mask.form, mask.prior, mutationMarker)
  const roundShows = graph.exchanges.some(
    f =>
      norm(rawOf.get(f.exchangeId)?.actorPersona) === actor &&
      f.isReadOperation &&
      isHttp2xx(f.status) &&
      showsField(soleResponseJson(f), field, id, opens),
  )
  if (roundShows || historyShowsField(input.transcript.exchanges, actor, field, id, opens))
    return unresolved('actor_exposed')

  const actorCustody = custodyBesideRedaction(input.actorCustody, mask.form, {
    reads: before.filter(
      f =>
        norm(rawOf.get(f.exchangeId)?.actorPersona) === actor &&
        f.isReadOperation &&
        f.pathAndQuery === pf.pathAndQuery,
    ),
    field,
    id,
  })
  const candidates = roundAliveCandidates({ probe, allExchanges: round }, pf.origin, actor, tenant)
  for (const c of candidates) {
    const self = aliveSelfIdentity(c.read, actorCustody, round, tenant)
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
        actorCustody: [...actorCustody],
      },
    }
  }
  return unresolved('member_alive_missing')
}
