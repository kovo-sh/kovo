/**
 * OB-W2A prep 8: the tenancy canary's created-object binding with the PRG leg shadowed (test-only spy).
 *
 * `prg-leg-spy-hooks.ts` resolves ONLY `tenancy-canary.ts`'s import of `tenancy-created-id.ts` to this module, so the real
 * canary runs unchanged while every `createdObjectBinding` call it makes is recorded here: the legacy PRG decision
 * (`prgHtmlReadBinding` for a read, `prgHtmlWriteBinding` for a non-peer write over a non-JSON create, the write's
 * after-read `holds` included) beside the k2 `prgObjectLeg` started STANDALONE from the PRG created id the create's own
 * sealed `Location` names (`prgCreatedId`), never from the legacy pick. Every other export is the real module's.
 */
import {
  createdObjectBinding as realBinding,
  prgHtmlReadBinding,
  prgHtmlWriteBinding,
} from '../../src/server/kernel/oracles/tenancy-created-id.ts'
import { isNonJsonCreate } from '../../src/server/kernel/oracles/tenancy-created-id-html-read.ts'
import * as locationId from '../../src/server/kernel/oracles/tenancy-location-id.ts'
import { oracleFactId } from '../../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../../src/server/kernel/support/entity-handle.ts'
import {
  prgLocationSegments,
  prgObjectLeg,
} from '../../src/server/kernel/support/object-binding-prg-legs.ts'
import { buildOracleFactGraph } from '../../src/server/kernel/oracles/tenancy-visibility.ts'
import { victimLegsInputs } from '../../src/server/kernel/support/tenancy-graph-binding.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../src/server/kernel/support/tenancy-types.ts'

export * from '../../src/server/kernel/oracles/tenancy-created-id.ts'

/** One shadowed call: the legacy PRG id (`null`: refused) and the standalone k2 PRG leg. */
export interface PrgShadow {
  readonly canary: string
  readonly mode: string
  readonly peer: boolean
  readonly legacy: { readonly id: string; readonly collection: boolean } | null
  /** `not_prg`, `bound:<arm>` or `refused:<refusal>`. */
  readonly k2: string
  /** The node the k2 leg started from (the create's `Location` id; `null`: none). */
  readonly start: string | null
  /** `same` | `lost` | `promoted` | `refused` (both refuse) | `other` (k2 bound another node than the legacy id). */
  readonly cls: 'same' | 'lost' | 'promoted' | 'refused' | 'other'
  /** The probe's method and target (names the call in a failure message). */
  readonly probe: string
}

const recorded: PrgShadow[] = []

function legacyPrg(
  graph: Parameters<typeof realBinding>[0],
  mintKey: string,
  w: TenancyCanaryInput,
  peer: boolean,
): { readonly id: string; readonly collection: boolean } | null | 'skip' {
  const mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(w.probeExchange))
  if (!mf || !pf) return 'skip'
  if (w.mode === 'read') return prgHtmlReadBinding(graph, mf, pf, w, peer)
  if (w.mode !== 'write' || peer || !isNonJsonCreate(mf)) return 'skip'
  const b = prgHtmlWriteBinding(graph, mf, pf, w)
  const af = w.afterReadExchange && graph.exchangesById.get(oracleFactId(w.afterReadExchange))
  const holds = !!b && !!af && !!w.mutationCanary && b.holds(af, b.id, w.mutationCanary)
  return b && holds ? b : null
}

/**
 * The k2 PRG leg standalone: from the legacy PRG id when legacy bound one (its TP start), else from EVERY segment of the
 * create's sealed `Location` (an adversarial start: no candidate may bind where legacy refused). The first bound start
 * wins; otherwise the legacy start's (or the terminal segment's) outcome is reported.
 */
function k2Prg(
  graph: Parameters<typeof realBinding>[0],
  mintKey: string,
  w: TenancyCanaryInput,
  legacyId: string | null,
): { readonly outcome: string; readonly start: string | null; readonly node: string | null } {
  const opt = (x: TenancyCanaryExchange | undefined) => (x === undefined ? [] : [x])
  const anchor = w.victimSetupExchange ?? w.probeExchange
  const pending = [
    anchor,
    w.probeExchange,
    ...opt(w.attackerBaselineExchange),
    ...opt(w.beforeReadExchange),
    ...opt(w.afterReadExchange),
    ...(w.controlExchanges ?? []),
    ...(w.anonExchanges ?? []),
    ...(w.transcript ?? []),
  ]
  const prior = buildOracleFactGraph(w.priorRunGrants ?? [])
  const at = victimLegsInputs(graph, w, anchor, mintKey, pending, 'prg', locationId, prior)
  if (at === null) return { outcome: 'not_prg', start: null, node: null }
  const starts =
    legacyId !== null
      ? [legacyId]
      : [...(prgLocationSegments(at.legs.view, at.mintRow) ?? [])].reverse()
  const runs = starts.flatMap(start => {
    const node = objectBindingKey(victimPrivateObjectHandle(start))
    if (node === null) return []
    const leg = prgObjectLeg({
      ...at.legs,
      node,
      responseHeaderValues: x => x.responseHeaderValues,
    })
    const outcome =
      leg.kind === 'bound'
        ? `bound:${leg.arm}`
        : leg.kind === 'refused'
          ? `refused:${leg.refusal}`
          : 'not_prg'
    return [{ outcome, start, node }]
  })
  return (
    runs.find(r => r.outcome.startsWith('bound:')) ??
    runs.find(r => r.outcome !== 'not_prg') ??
    runs[0] ?? { outcome: 'not_prg', start: null, node: null }
  )
}

export const createdObjectBinding: typeof realBinding = (graph, mintKey, w, peer) => {
  const input = w as TenancyCanaryInput
  const legacy = legacyPrg(graph, mintKey, input, peer)
  if (legacy !== 'skip') {
    const k2 = k2Prg(graph, mintKey, input, legacy === null ? null : legacy.id)
    const bound = k2.outcome.startsWith('bound:')
    const legacyKey =
      legacy === null ? null : objectBindingKey(victimPrivateObjectHandle(legacy.id))
    const cls: PrgShadow['cls'] =
      legacy === null
        ? bound
          ? 'promoted'
          : 'refused'
        : !bound
          ? 'lost'
          : k2.node === legacyKey
            ? 'same'
            : 'other'
    recorded.push({
      canary: input.victimCanary,
      mode: input.mode,
      peer,
      legacy: legacy && { id: legacy.id, collection: legacy.collection },
      k2: k2.outcome,
      start: k2.start,
      cls,
      probe: `${input.probeExchange.method} ${input.probeExchange.path}`,
    })
  }
  return realBinding(graph, mintKey, w, peer)
}

/** The shadowed calls recorded since the last call (the buffer is cleared). */
export function takePrgShadows(): readonly PrgShadow[] {
  return recorded.splice(0, recorded.length)
}
