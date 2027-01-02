/**
 * `authority_twin_mass_assign` restricted-field premise sourcing (`layer: verify`). The settlement no longer emits the
 * retired `capability_unlock` bracket; it resolves a host-verified premise through the shared field-restriction
 * verifier (`resolveFieldRestrictionPremise`) from evidence the host recorded itself this round: an OpenAPI / Swagger
 * document the target served on the probe's origin (`schema_read_only`, `runtime_exchange` custody). The verifier
 * decides whether the document positively restricts the probe operation's field; the kernel stays the only verdict
 * authority (no premise = its fail-closed `restricted_premise_missing`).
 * A cited source line (`restrictionAnchor` + `restriction`) is no premise (FP-04): a line that names the field does not
 * show that writing it is restricted, so the round stays unresolved and its gap says so. A schema file of the mounted
 * repo is no premise here either: nothing attests that the running target enforces, or even serves, that file.
 */
import type { RestrictedFieldPremise } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import {
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
} from '../../kernel/support/host-order.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { effectiveProveArgs, type ProveRoundBindings } from './prove-explicit-bindings.ts'
import {
  resolveFieldRestrictionPremise,
  type FieldRestrictionTarget,
} from './prove-field-restriction-premises.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import { operationOf } from './prove-protocol-state-witness.ts'
import type { RestrictedPremiseSubGap } from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  carriesAuthoredBytes,
  preWriteReadsOf,
  runWriteStateOf,
  schemaRunCustodyOf,
} from './prove-schema-run-custody.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import { requestMediaTypeOf } from '../inline/race-twin-request-identity.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'

export type MassAssignPremiseSourcing =
  | {
      readonly kind: 'resolved'
      readonly premise: RestrictedFieldPremise
      /** The host-recorded exchange that served the restricting schema document. */
      readonly evidence: RecordedProveExchange
    }
  | {
      readonly kind: 'unresolved'
      /** Why no recorded evidence restricted the field (rendered in the rejection hint; never a verdict). */
      readonly gap: string
      readonly schemaDocument: RestrictedPremiseSubGap['schemaDocument']
    }

/**
 * The media type the probe sent: its recorded `Content-Type`, else `multipart/form-data` when the host sealed multipart
 * parts (the transport writes that header with its boundary, after the request headers are recorded). `''` = neither.
 */
const probeMediaTypeOf = (probe: RecordedProveExchange): string =>
  requestMediaTypeOf(probe.requestHeaders) ||
  (probe.wireRequestBody?.multipartParts?.length ? 'multipart/form-data' : '')

/** The operation a premise must bind: the probe's recorded method, path and request media type. */
export const restrictionTargetOf = (
  probe: RecordedProveExchange,
  opId: string | null,
  fieldPath: JsonPath,
): FieldRestrictionTarget => ({
  method: probe.method,
  path: probe.path,
  opId: opId || null,
  mediaType: probeMediaTypeOf(probe),
  fieldPath,
})

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const isSchemaDocument = (doc: unknown): doc is Record<string, unknown> =>
  isPlainObject(doc) && isPlainObject(doc['paths'])

const isSchemaShaped = (
  ex: RecordedProveExchange,
): ex is RecordedProveExchange & {
  readonly responseJson: Record<string, unknown>
} => ex.status >= 200 && ex.status < 300 && isSchemaDocument(ex.responseJson)

/** OpenAPI 3.x (`openapi: "3.<minor>[.<patch>]"`) or Swagger 2.0 (`swagger: "2.0"`) spec version declaration. */
const declaresSpecVersion = (doc: Record<string, unknown>): boolean => {
  const openapi = doc['openapi']
  return (
    (typeof openapi === 'string' && /^3\.\d+(\.\d+)?$/.test(openapi)) || doc['swagger'] === '2.0'
  )
}

/** A round exchange carrying script-authored request bytes ({@link carriesAuthoredBytes}). */
const isAuthored = (ex: RecordedProveExchange): boolean =>
  carriesAuthoredBytes([ex.pathAndQuery, ex.rawRequestUrl], [ex.rawRequestBody, ex.requestBody])

type SchemaCustody =
  | { readonly kind: 'not_schema' }
  | { readonly kind: 'custody_broken'; readonly detail: string }
  | { readonly kind: 'held' }

/** The round's host order stamps of one exchange id (`roundHostOrder`: `null` = not dispatched by this round). */
type RoundHostOrderOf = (exchangeId: string) => HostOrderFields

/**
 * A round exchange's host-order arm: its send / done stamps on the round's one monotonic host counter, as a validated
 * span. Unstamped (not dispatched by this round's host) or malformed is `null` and never orders: completion `seq` is
 * recorded in index order after a burst settles, so it never stands in for host order.
 */
function custodyArmOf(hostOrder: RoundHostOrderOf, ex: RecordedProveExchange): HostOrderArm | null {
  const { sentOrder, doneOrder } = hostOrder(ex.exchangeId)
  const span = hostSpanOf(sentOrder, doneOrder)
  return typeof span === 'object' && 'sent' in span ? { span } : null
}

/** `a` completed strictly before `b` was sent: both stamped on one round counter, so the spans alone decide. */
const custodyPrecedes = (a: HostOrderArm | null, b: HostOrderArm | null): boolean =>
  a !== null && b !== null && strictlyBeforeByHostOrder(a, b, () => true)

/**
 * Custody of a schema-shaped exchange as the target's own OpenAPI / Swagger document: a body-free `GET` on the
 * probe's origin, completed before the probe was sent and before any round exchange carrying script-authored bytes was
 * sent (canonical host order: `strictlyBeforeByHostOrder` over the round's host send / done stamps, so an overlapping
 * or concurrently bursted request never satisfies precedence, and an unstamped arm never orders), whose
 * body declares a spec version beside its `paths` map. An echoed write body, a reflected query, an off-origin response,
 * or a document a round write could have authored (stored content, post-probe state) is never the target's schema.
 * The round order alone never holds custody: an earlier round's (or a sibling worker's) write may have stored the
 * document, so the run fact log must place the read before every authoring run request (`schemaRunCustodyOf`). A
 * byte-identical read of the same URL that predates them all proves the document whenever this one was sent.
 */
function schemaCustodyOf(ex: RecordedProveExchange, input: MassAssignPremiseInput): SchemaCustody {
  if (!isSchemaShaped(ex)) return { kind: 'not_schema' }
  const { probe, exchanges, hostOrder } = input
  const broken = (detail: string): SchemaCustody => ({ kind: 'custody_broken', detail })
  if (ex.method.toUpperCase() !== 'GET') return broken('schema read is not a GET')
  if (ex.origin !== probe.origin) return broken('schema read is off the probe origin')
  if (isAuthored(ex))
    return broken('schema GET carried a query string or request body (a reflected document)')
  if (!declaresSpecVersion(ex.responseJson))
    return broken('document declares no OpenAPI 3.x `openapi` / Swagger 2.0 `swagger` version')
  const run = schemaRunCustodyOf(input.core.evidence, ex, probe)
  if (run.kind === 'prior_sighting') return { kind: 'held' }
  const read = custodyArmOf(hostOrder, ex)
  const precedes = (o: RecordedProveExchange) => custodyPrecedes(read, custodyArmOf(hostOrder, o))
  if (!precedes(probe))
    return broken(
      'schema read follows the probe (not completed before the probe was sent, in host order)',
    )
  const author = exchanges.find(o => o !== ex && isAuthored(o) && !precedes(o))
  if (author)
    return broken(
      `schema read follows round exchange ${author.method.toUpperCase()} ${redact(author.path)} ` +
        'carrying script-authored bytes (not completed before it was sent, in host order; round-authored content ' +
        'is not the target schema)',
    )
  return run.kind === 'unattested' ? broken(redact(run.detail)) : { kind: 'held' }
}

const NO_PREMISE = 'no host-verified restricted-field premise'

const FETCH_SCHEMA_GAP =
  `${NO_PREMISE}: fetch the target's OpenAPI / Swagger document in this round (a ` +
  'payload-free, query-free GET on the probe origin, before the probe, and first read before any write of the run ' +
  'carrying a body) whose ' +
  'request schema for the probe operation declares the probe Content-Type and, under every media type it declares, ' +
  'marks the field readOnly or closes the object with additionalProperties: false'

/** The run already holds a restricting pre-write read: the exact `GET` whose repeat fills the slot. */
function knownSchemaGap(
  known: Readonly<HostExchangeFact>,
  exchanges: readonly RecordedProveExchange[],
): string {
  const request = `${known.method.toUpperCase()} ${redact(known.pathAndQuery)}`
  const isReread = exchanges.some(
    e =>
      e.method.toUpperCase() === known.method.toUpperCase() &&
      e.origin === known.origin &&
      e.pathAndQuery === known.pathAndQuery,
  )
  const next = isReread
    ? "this round's own read of it did not fill the slot: only a response byte-identical to the earlier one does"
    : 'send that exact request again at any point of this round: a byte-identical response fills the slot'
  return (
    `${NO_PREMISE} in this round, but the run read a document that restricts the field before its first write: ` +
    `${request} (as ${known.actor ?? 'anonymous'}); ${next}`
  )
}

/**
 * Why no recorded document fills the slot, and whether a fetch still can: repeat the run's own pre-write read, fetch one
 * before the first write, or (the run has written and read none before) nothing in this run.
 */
function missingSchemaGap(input: MassAssignPremiseInput): string {
  const { core, probe, fieldPath, opId, exchanges } = input
  const known = knownRestrictingSchemaOf(core, probe, fieldPath, opId)
  if (known !== null) return knownSchemaGap(known, exchanges)
  const run = runWriteStateOf(core.evidence)
  switch (run.kind) {
    case 'unattested':
    case 'unwritten':
      return FETCH_SCHEMA_GAP
    case 'written':
      return (
        `${NO_PREMISE}, and no schema fetch can supply one in this run: its first write carrying script-authored ` +
        `bytes (${redact(run.boundBy)}) is already sent, and no OpenAPI / Swagger document read before it restricts ` +
        'this field for this operation and Content-Type. A document first read after that write is not proof of the ' +
        "target's own schema, so repeating this round is refused the same way"
      )
    default:
      return assertNever(run, 'run write state')
  }
}

/**
 * Resolve the probe's restricted-field premise from the round's host-recorded schema documents: the first document
 * that positively restricts `fieldPath` on the probe operation wins; every rejection is reported, never erased.
 */
interface MassAssignPremiseInput {
  readonly core: ProveHostCore
  readonly exchanges: readonly RecordedProveExchange[]
  readonly probe: RecordedProveExchange
  readonly fieldPath: JsonPath
  /** The probe's decoded operation id (`''` for path-addressed REST / tRPC). */
  readonly opId: string
  /** The round's host send / done stamps per exchange id (`roundHostOrder(state, id)`). */
  readonly hostOrder: RoundHostOrderOf
}

export function sourceMassAssignPremise(input: MassAssignPremiseInput): MassAssignPremiseSourcing {
  const { core, probe, fieldPath } = input
  const target = restrictionTargetOf(probe, input.opId, fieldPath)
  const rejections: string[] = []
  let schemaDocument: RestrictedPremiseSubGap['schemaDocument'] = 'not_recorded'
  for (const ex of input.exchanges) {
    if (ex === probe) continue
    const custody = schemaCustodyOf(ex, input)
    if (custody.kind === 'not_schema') continue
    if (custody.kind === 'custody_broken') {
      if (schemaDocument === 'not_recorded') schemaDocument = 'custody_broken'
      rejections.push(
        `${ex.method.toUpperCase()} ${redact(ex.path)}: schema_custody (${custody.detail})`,
      )
      continue
    }
    const r = resolveFieldRestrictionPremise({
      target,
      evidence: {
        kind: 'schema_read_only',
        schema: {
          kind: 'runtime_exchange',
          exchangeId: ex.exchangeId,
          url: `${ex.origin}${ex.path}`,
          text: ex.responseBody,
        },
      },
      source: core.sourceRepo,
    })
    if (r.kind === 'resolved') return { kind: 'resolved', premise: r.premise, evidence: ex }
    schemaDocument = 'not_restricting'
    rejections.push(`${ex.method.toUpperCase()} ${redact(ex.path)}: ${r.reason} (${r.detail})`)
  }
  const gap = missingSchemaGap(input)
  return {
    kind: 'unresolved',
    schemaDocument,
    gap:
      rejections.length > 0 ? `${gap}; recorded schema documents: ${rejections.join('; ')}` : gap,
  }
}

/**
 * The run's first pre-write read of a schema document that restricts `fieldPath` on the probe operation (`null`: none):
 * a document the run already recorded, outside this round, before anything could have authored it. `opId` is the probe's
 * decoded operation on a multiplexed transport (`null`: path-addressed).
 */
export function knownRestrictingSchemaOf(
  core: Pick<ProveHostCore, 'evidence' | 'sourceRepo'>,
  probe: RecordedProveExchange,
  fieldPath: JsonPath,
  opId: string | null = null,
): Readonly<HostExchangeFact> | null {
  const target = restrictionTargetOf(probe, opId, fieldPath)
  const restricts = (f: Readonly<HostExchangeFact>): boolean => {
    const text = f.rawResponseBody ?? ''
    const doc = tryParseJson(text)
    if (!isSchemaDocument(doc) || !declaresSpecVersion(doc)) return false
    const url = `${f.origin}${f.pathAndQuery}`
    const schema = { kind: 'runtime_exchange', exchangeId: f.exchangeId, url, text } as const
    const evidence = { kind: 'schema_read_only', schema } as const
    return (
      resolveFieldRestrictionPremise({ target, evidence, source: core.sourceRepo }).kind ===
      'resolved'
    )
  }
  return preWriteReadsOf(core.evidence, probe).find(restricts) ?? null
}

/** No recorded source filled the premise slot: the typed slot, and the line that names it with every source's miss. */
export interface UnresolvedRestrictedPremise {
  readonly kind: 'unresolved'
  readonly gap: string
  readonly subGap: RestrictedPremiseSubGap
}

const missingSlotLine = (g: RestrictedPremiseSubGap): string =>
  `missing premise slot restrictedFieldPremise (field ${JSON.stringify(g.fieldPath)} of ${redact(g.operation)}): ` +
  `schemaDocument ${g.schemaDocument}, restrictionAnchor ${g.sourceCitation}; no kovo.control slot fills it`

/** The `authority_twin_mass_assign` premise: a recorded schema document, or why none restricts the field. */
export type AuthorityTwinPremiseSourcing =
  | Extract<MassAssignPremiseSourcing, { readonly kind: 'resolved' }>
  | UnresolvedRestrictedPremise

/**
 * Resolve the probe's restricted-field premise from the round's host-recorded schema documents
 * (`sourceMassAssignPremise`). Every miss is reported in the gap, never erased; no premise = the kernel's fail-closed
 * `restricted_premise_missing`.
 */
export function sourceAuthorityTwinPremise(
  input: MassAssignPremiseInput & { readonly bindings: ProveRoundBindings },
): AuthorityTwinPremiseSourcing {
  const schema = sourceMassAssignPremise(input)
  if (schema.kind === 'resolved') return schema
  const args = effectiveProveArgs(input.bindings)
  const cited = args['restrictionAnchor'] !== undefined || args['restriction'] !== undefined
  const subGap: RestrictedPremiseSubGap = {
    gap: 'restricted_premise_missing',
    operation: operationOf(input.probe),
    fieldPath: input.fieldPath,
    schemaDocument: schema.schemaDocument,
    sourceCitation: cited ? 'not_restricting' : 'absent',
  }
  const citedGap = cited ? '; a cited source line proves no write restriction' : ''
  return {
    kind: 'unresolved',
    gap: `${missingSlotLine(subGap)}; ${schema.gap}${citedGap}`,
    subGap,
  }
}
