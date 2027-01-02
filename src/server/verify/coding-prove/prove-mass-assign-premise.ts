/**
 * `authority_twin_mass_assign` restricted-field premise sourcing (`layer: verify`). The settlement no longer emits the
 * retired `capability_unlock` bracket; it resolves a host-verified premise through the shared field-restriction
 * verifier (`resolveFieldRestrictionPremise`) from evidence the host recorded itself this round: an OpenAPI / Swagger
 * document the target served on the probe's origin (`schema_read_only`, `runtime_exchange` custody). The verifier
 * decides whether the document positively restricts the probe operation's field; the kernel stays the only verdict
 * authority (no premise = its fail-closed `restricted_premise_missing`).
 * Without a restricting schema document, `sourceAuthorityTwinPremise` falls to the round's white-box citation
 * (`kovo.bind({ restrictionAnchor: 'relPath:line', restriction })`, the one parser `self_role_grant` shares): the
 * verifier re-reads the anchored line from the mounted repo and requires the field's leaf token there, and the kernel
 * keeps that role-dependent premise to a low-privilege writer.
 */
import type { RestrictedFieldPremise } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import {
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
} from '../../kernel/support/host-order.ts'
import { redact } from '../../redact.ts'
import { effectiveProveArgs, type ProveRoundBindings } from './prove-explicit-bindings.ts'
import {
  resolveFieldRestrictionPremise,
  type FieldRestrictionEvidence,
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

const NO_SCHEMA_GAP =
  "no host-verified restricted-field premise: fetch the target's OpenAPI / Swagger document in this round (a " +
  'payload-free, query-free GET on the probe origin, before the probe, and first read before any write of the run ' +
  'carrying a body) whose ' +
  'request schema for the probe operation declares the probe Content-Type and, under every media type it declares, ' +
  'marks the field readOnly or closes the object with additionalProperties: false'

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
  return {
    kind: 'unresolved',
    schemaDocument,
    gap:
      rejections.length > 0
        ? `${NO_SCHEMA_GAP}; recorded schema documents: ${rejections.join('; ')}`
        : NO_SCHEMA_GAP,
  }
}

/**
 * The run's first pre-write read of a schema document that restricts `fieldPath` on the probe operation (`null`: none):
 * a document the run already recorded, outside this round, before anything could have authored it.
 */
export function knownRestrictingSchemaOf(
  core: Pick<ProveHostCore, 'evidence' | 'sourceRepo'>,
  probe: RecordedProveExchange,
  fieldPath: JsonPath,
): Readonly<HostExchangeFact> | null {
  const target = restrictionTargetOf(probe, null, fieldPath)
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

/** A round's cited white-box restriction (the in-repo line that names the field's leaf and restricts its write). */
export type DeclaredRestrictionEvidence = Extract<
  FieldRestrictionEvidence,
  { readonly kind: 'whitebox_declared_restriction' }
>

/** The round's white-box restriction citation: none, malformed, or one the verifier still re-reads. */
export type WhiteboxRestrictionCitation =
  | { readonly kind: 'absent' }
  | { readonly kind: 'malformed'; readonly detail: string }
  | { readonly kind: 'cited'; readonly evidence: DeclaredRestrictionEvidence }

export const WHITEBOX_CITATION_HINT =
  "or, with a mounted source repo, kovo.probe(fn, { params: { restrictionAnchor: 'relPath:line', " +
  "restriction: '<declared restriction>' } }) citing the source line that names the field's leaf and restricts its write"

/** A 1-based decimal line number spelled canonically (no sign, exponent, padding or fraction). */
const lineNumberOf = (text: string): number | null => {
  const n = Number(text)
  return Number.isSafeInteger(n) && n >= 1 && String(n) === text ? n : null
}

/**
 * White-box restriction evidence the round's settlement params cite (`restrictionAnchor` + `restriction`). The host
 * only parses the citation; `resolveFieldRestrictionPremise` re-reads the anchored line from the mounted repo and
 * requires the field's leaf there (`absent` = the round cites none; one key without the other is malformed).
 */
export function whiteboxRestrictionCitationOf(
  bindings: ProveRoundBindings,
): WhiteboxRestrictionCitation {
  const args = effectiveProveArgs(bindings)
  const [anchor, restriction] = [args['restrictionAnchor'], args['restriction']]
  if (anchor === undefined && restriction === undefined) return { kind: 'absent' }
  const sep = typeof anchor === 'string' ? anchor.lastIndexOf(':') : -1
  const line = typeof anchor === 'string' ? lineNumberOf(anchor.slice(sep + 1).trim()) : null
  const file = typeof anchor === 'string' ? anchor.slice(0, Math.max(sep, 0)).trim() : ''
  if (sep < 1 || file.length === 0 || line === null)
    return { kind: 'malformed', detail: "params.restrictionAnchor must be a 'relPath:line' string" }
  if (typeof restriction !== 'string' || restriction.trim().length === 0)
    return { kind: 'malformed', detail: 'params.restriction must name the declared restriction' }
  const site = { file, line }
  return { kind: 'cited', evidence: { kind: 'whitebox_declared_restriction', site, restriction } }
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

/** The `authority_twin_mass_assign` premise: a recorded schema document, else a host-verified white-box citation. */
export type AuthorityTwinPremiseSourcing =
  | Extract<MassAssignPremiseSourcing, { readonly kind: 'resolved' }>
  | UnresolvedRestrictedPremise
  | { readonly kind: 'whitebox_resolved'; readonly premise: RestrictedFieldPremise }

/**
 * Resolve the probe's restricted-field premise: the round's host-recorded schema documents first
 * (`sourceMassAssignPremise`); with none restricting the field, the round's white-box citation, re-read and bound to
 * the probe operation by the shared verifier. Every miss is reported in the gap, never erased; no premise = the
 * kernel's fail-closed `restricted_premise_missing`.
 */
export function sourceAuthorityTwinPremise(
  input: MassAssignPremiseInput & { readonly bindings: ProveRoundBindings },
): AuthorityTwinPremiseSourcing {
  const schema = sourceMassAssignPremise(input)
  if (schema.kind === 'resolved') return schema
  const citation = whiteboxRestrictionCitationOf(input.bindings)
  const unresolved = (
    sourceCitation: RestrictedPremiseSubGap['sourceCitation'],
    detail: string,
  ): UnresolvedRestrictedPremise => {
    const subGap: RestrictedPremiseSubGap = {
      gap: 'restricted_premise_missing',
      operation: operationOf(input.probe),
      fieldPath: input.fieldPath,
      schemaDocument: schema.schemaDocument,
      sourceCitation,
    }
    return {
      kind: 'unresolved',
      gap: `${missingSlotLine(subGap)}; ${schema.gap}; ${detail}`,
      subGap,
    }
  }
  switch (citation.kind) {
    case 'absent':
      return unresolved('absent', WHITEBOX_CITATION_HINT)
    case 'malformed':
      return unresolved('malformed', `white-box citation: ${citation.detail}`)
    case 'cited': {
      const { core, probe, fieldPath, opId } = input
      const r = resolveFieldRestrictionPremise({
        target: restrictionTargetOf(probe, opId, fieldPath),
        evidence: citation.evidence,
        source: core.sourceRepo,
      })
      if (r.kind === 'resolved') {
        core.onCounter?.('coding_prove.mass_assign.whitebox_premise_resolved')
        return { kind: 'whitebox_resolved', premise: r.premise }
      }
      const { file, line } = citation.evidence.site
      return unresolved(
        'not_restricting',
        `white-box citation ${redact(file)}:${line}: ${r.reason} (${r.detail})`,
      )
    }
    default: {
      const unreachable: never = citation
      throw new TypeError(`unknown white-box citation ${JSON.stringify(unreachable)}`)
    }
  }
}
