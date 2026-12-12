/**
 * `authority_twin_mass_assign` restricted-field premise sourcing (`layer: verify`). The settlement no longer emits the
 * retired `capability_unlock` bracket; it resolves a host-verified premise through the shared field-restriction
 * verifier (`resolveFieldRestrictionPremise`) from evidence the host recorded itself this round: an OpenAPI / Swagger
 * document the target served on the probe's origin (`schema_read_only`, `runtime_exchange` custody). The verifier
 * decides whether the document positively restricts the probe operation's field; the kernel stays the only verdict
 * authority (no premise = its fail-closed `restricted_premise_missing`).
 */
import type { RestrictedFieldPremise } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { redact } from '../../redact.ts'
import { resolveFieldRestrictionPremise } from './prove-field-restriction-premises.ts'
import type { ProveHostCore } from './prove-host-core.ts'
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

/** A 2xx JSON object response on the probe's origin that declares a `paths` map (the resolver checks the rest). */
const servesSchemaDocument = (ex: RecordedProveExchange, origin: string): boolean =>
  ex.origin === origin &&
  ex.status >= 200 &&
  ex.status < 300 &&
  isPlainObject(ex.responseJson) &&
  isPlainObject(ex.responseJson['paths'])

const NO_SCHEMA_GAP =
  "no host-verified restricted-field premise: fetch the target's OpenAPI / Swagger document in this round (a GET " +
  'on the probe origin) whose request schema for the probe operation marks the field readOnly or closes the ' +
  'object with additionalProperties: false'

/**
 * Resolve the probe's restricted-field premise from the round's host-recorded schema documents: the first document
 * that positively restricts `fieldPath` on the probe operation wins; every rejection is reported, never erased.
 */
export function sourceMassAssignPremise(input: {
  readonly core: ProveHostCore
  readonly exchanges: readonly RecordedProveExchange[]
  readonly probe: RecordedProveExchange
  readonly fieldPath: JsonPath
  /** The probe's decoded operation id (`''` for path-addressed REST / tRPC). */
  readonly opId: string
}): MassAssignPremiseSourcing {
  const { core, probe, fieldPath } = input
  const target = { method: probe.method, path: probe.path, opId: input.opId || null, fieldPath }
  const rejections: string[] = []
  for (const ex of input.exchanges) {
    if (ex === probe || !servesSchemaDocument(ex, probe.origin)) continue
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
