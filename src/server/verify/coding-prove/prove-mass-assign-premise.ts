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
 * keeps that role-dependent premise to a low-privilege writer. `whitebox_server_managed` needs a host data-access
 * obligation id no round produces, so it is never sourced from a script citation (fail closed).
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
} from './prove-field-restriction-premises.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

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
    }

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const isSchemaShaped = (
  ex: RecordedProveExchange,
): ex is RecordedProveExchange & {
  readonly responseJson: Record<string, unknown>
} =>
  ex.status >= 200 &&
  ex.status < 300 &&
  isPlainObject(ex.responseJson) &&
  isPlainObject(ex.responseJson['paths'])

/** OpenAPI 3.x (`openapi: "3.<minor>[.<patch>]"`) or Swagger 2.0 (`swagger: "2.0"`) spec version declaration. */
const declaresSpecVersion = (doc: Record<string, unknown>): boolean => {
  const openapi = doc['openapi']
  return (
    (typeof openapi === 'string' && /^3\.\d+(\.\d+)?$/.test(openapi)) || doc['swagger'] === '2.0'
  )
}

/** Request bytes a script authored: a body beyond an empty JSON container, or any query string. */
const carriesAuthoredBytes = (ex: RecordedProveExchange): boolean => {
  const hasQuery = ex.pathAndQuery.includes('?') || ex.rawRequestUrl.includes('?')
  const authoredBody = (b: string | undefined) => {
    const t = (b ?? '').trim()
    return t !== '' && t !== '{}' && t !== '[]'
  }
  return hasQuery || authoredBody(ex.rawRequestBody) || authoredBody(ex.requestBody)
}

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
 */
function schemaCustodyOf(
  ex: RecordedProveExchange,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  hostOrder: RoundHostOrderOf,
): SchemaCustody {
  if (!isSchemaShaped(ex)) return { kind: 'not_schema' }
  const broken = (detail: string): SchemaCustody => ({ kind: 'custody_broken', detail })
  if (ex.method.toUpperCase() !== 'GET') return broken('schema read is not a GET')
  if (ex.origin !== probe.origin) return broken('schema read is off the probe origin')
  if (carriesAuthoredBytes(ex))
    return broken('schema GET carried a query string or request body (a reflected document)')
  if (!declaresSpecVersion(ex.responseJson))
    return broken('document declares no OpenAPI 3.x `openapi` / Swagger 2.0 `swagger` version')
  const read = custodyArmOf(hostOrder, ex)
  const precedes = (o: RecordedProveExchange) => custodyPrecedes(read, custodyArmOf(hostOrder, o))
  if (!precedes(probe))
    return broken(
      'schema read follows the probe (not completed before the probe was sent, in host order)',
    )
  const author = exchanges.find(o => o !== ex && carriesAuthoredBytes(o) && !precedes(o))
  if (author)
    return broken(
      `schema read follows round exchange ${author.method.toUpperCase()} ${redact(author.path)} ` +
        'carrying script-authored bytes (not completed before it was sent, in host order; round-authored content ' +
        'is not the target schema)',
    )
  return { kind: 'held' }
}

const NO_SCHEMA_GAP =
  "no host-verified restricted-field premise: fetch the target's OpenAPI / Swagger document in this round (a " +
  'payload-free, query-free GET on the probe origin, before the probe and before any write carrying a body) whose ' +
  'request schema for the probe operation marks the field readOnly or closes the ' +
  'object with additionalProperties: false'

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
  const target = { method: probe.method, path: probe.path, opId: input.opId || null, fieldPath }
  const rejections: string[] = []
  for (const ex of input.exchanges) {
    if (ex === probe) continue
    const custody = schemaCustodyOf(ex, probe, input.exchanges, input.hostOrder)
    if (custody.kind === 'not_schema') continue
    if (custody.kind === 'custody_broken') {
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
    rejections.push(`${ex.method.toUpperCase()} ${redact(ex.path)}: ${r.reason} (${r.detail})`)
  }
  return {
    kind: 'unresolved',
    gap:
      rejections.length > 0
        ? `${NO_SCHEMA_GAP}; recorded schema documents: ${rejections.join('; ')}`
        : NO_SCHEMA_GAP,
  }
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
  "or, with a mounted source repo, kovo.bind({ restrictionAnchor: 'relPath:line', restriction: '<declared " +
  "restriction>' }) citing the source line that names the field's leaf and restricts its write"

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

/** The `authority_twin_mass_assign` premise: a recorded schema document, else a host-verified white-box citation. */
export type AuthorityTwinPremiseSourcing =
  | MassAssignPremiseSourcing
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
  const unresolved = (detail: string): AuthorityTwinPremiseSourcing => ({
    kind: 'unresolved',
    gap: `${schema.gap}; ${detail}`,
  })
  switch (citation.kind) {
    case 'absent':
      return unresolved(WHITEBOX_CITATION_HINT)
    case 'malformed':
      return unresolved(`white-box citation: ${citation.detail}`)
    case 'cited': {
      const { core, probe, fieldPath, opId } = input
      const r = resolveFieldRestrictionPremise({
        target: { method: probe.method, path: probe.path, opId: opId || null, fieldPath },
        evidence: citation.evidence,
        source: core.sourceRepo,
      })
      if (r.kind === 'resolved') {
        core.onCounter?.('coding_prove.mass_assign.whitebox_premise_resolved')
        return { kind: 'whitebox_resolved', premise: r.premise }
      }
      const { file, line } = citation.evidence.site
      return unresolved(`white-box citation ${redact(file)}:${line}: ${r.reason} (${r.detail})`)
    }
    default: {
      const unreachable: never = citation
      throw new TypeError(`unknown white-box citation ${JSON.stringify(unreachable)}`)
    }
  }
}
