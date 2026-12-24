/**
 * OB-B2: the tenancy canary's created-object binding with the k2 PRG binding recorded (test-only spy).
 *
 * `prg-leg-spy-hooks.ts` resolves ONLY `tenancy-canary-admission.ts`'s import of `tenancy-created-id.ts` to this module, so the real
 * canary runs unchanged while every PRG-eligible `createdObjectBinding` call it makes (a read, or a non-peer write over a
 * non-JSON create) is recorded here: the authoritative k2 PRG binding (`prgNodeBinding`, the sole PRG authority since the
 * legacy bindings were deleted), the created-object id the canary actually received, and the k2 PRG leg replayed
 * STANDALONE from EVERY segment and query value of the create's sealed `Location` and every PRG start id (an adversarial
 * start: no start may bind a node other than the authoritative one). Every other export is the real module's.
 */
import { createdObjectBinding as realBinding } from '../../src/server/kernel/oracles/tenancy-created-id.ts'
import { isNonJsonCreate } from '../../src/server/kernel/oracles/tenancy-created-id-html-read.ts'
import * as locationId from '../../src/server/kernel/oracles/tenancy-location-id.ts'
import { oracleFactId } from '../../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../../src/server/kernel/support/entity-handle.ts'
import { prgLocation } from '../../src/server/kernel/support/object-binding-containment.ts'
import { prgLocationSegments } from '../../src/server/kernel/support/object-binding-prg-arms.ts'
import {
  prgObjectLeg,
  prgStartIds,
} from '../../src/server/kernel/support/object-binding-prg-legs.ts'
import { buildOracleFactGraph } from '../../src/server/kernel/oracles/tenancy-visibility.ts'
import { prgNodeBinding } from '../../src/server/kernel/support/tenancy-prg-node-binding.ts'
import { victimLegsInputs } from '../../src/server/kernel/support/tenancy-sealed-run.ts'
import type {
  BindingExchange,
  BindingView,
} from '../../src/server/kernel/support/object-binding-types.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../src/server/kernel/support/tenancy-types.ts'

export * from '../../src/server/kernel/oracles/tenancy-created-id.ts'

/** One recorded PRG-eligible call: the authoritative k2 PRG binding beside every adversarial standalone start. */
export interface PrgShadow {
  readonly canary: string
  readonly mode: string
  readonly peer: boolean
  /** `not_prg`, `bound:<arm>`, `write_unlanded` or `refused:<refusal>` (the leg from the PRG start id). */
  readonly k2: string
  /** The authoritative PRG id (`null`: none bound). */
  readonly id: string | null
  /** The created-object id the canary received from the real binding (`null`: none). */
  readonly made: string | null
  /** Every node an adversarial start bound that is not the authoritative PRG node (must stay empty). */
  readonly rogue: readonly string[]
  /** The probe's method and target (names the call in a failure message). */
  readonly probe: string
}

const recorded: PrgShadow[] = []

/** The call is PRG-eligible exactly where the canary asks the k2 PRG leg (a read, or a non-peer non-JSON-create write). */
function eligible(
  graph: Parameters<typeof realBinding>[0],
  mintKey: string,
  w: TenancyCanaryInput,
  peer: boolean,
): boolean {
  const mf = graph.exchangesById.get(mintKey)
  if (!mf || !graph.exchangesById.get(oracleFactId(w.probeExchange))) return false
  return w.mode === 'read' || (w.mode === 'write' && !peer && isNonJsonCreate(mf))
}

/** F-18: every decoded query value of the create's sole PRG `Location` (each an adversarial start). */
function locationQueryValues(view: BindingView, mint: BindingExchange): readonly string[] {
  const location = prgLocation(view, mint)
  const url = location === null ? null : URL.parse(location.trim(), mint.origin)
  return url === null ? [] : [...url.searchParams.values()].filter(v => v !== '')
}

/** The k2 PRG leg standalone from every sealed `Location` segment and query value and PRG start id: the bound node keys and the start id's outcome. */
function standalone(
  graph: Parameters<typeof realBinding>[0],
  mintKey: string,
  w: TenancyCanaryInput,
): { readonly bound: ReadonlySet<string>; readonly outcome: string } {
  const opt = (x: TenancyCanaryExchange | undefined) => (x === undefined ? [] : [x])
  const anchor =
    (w.mode === 'read' ? w.victimSetupExchange : w.beforeReadExchange) ?? w.probeExchange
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
  if (at === null) return { bound: new Set(), outcome: 'not_prg' }
  const sealed = {
    ...at.legs,
    responseHeaderValues: (x: BindingExchange) => x.responseHeaderValues,
  }
  const startIds = prgStartIds(sealed)
  const starts = [
    ...startIds,
    ...(prgLocationSegments(at.legs.view, at.mintRow) ?? []),
    ...locationQueryValues(at.legs.view, at.mintRow),
  ]
  const bound = new Set<string>()
  let outcome = 'not_prg'
  for (const [i, start] of starts.entries()) {
    const node = objectBindingKey(victimPrivateObjectHandle(start))
    if (node === null) continue
    const leg = prgObjectLeg({ ...sealed, node })
    if (leg.kind === 'bound') bound.add(node)
    if (i === 0 && startIds.length > 0)
      outcome =
        leg.kind === 'bound'
          ? `bound:${leg.arm}`
          : leg.kind === 'refused'
            ? leg.refusal === 'write_unlanded'
              ? 'write_unlanded'
              : `refused:${leg.refusal}`
            : 'not_prg'
  }
  return { bound, outcome }
}

export const createdObjectBinding: typeof realBinding = (graph, mintKey, w, peer) => {
  const input = w as TenancyCanaryInput
  const made = realBinding(graph, mintKey, w, peer)
  if (eligible(graph, mintKey, input, peer)) {
    const k2 = prgNodeBinding(graph, input, mintKey, locationId)
    const id = k2.kind === 'bound' || k2.kind === 'write_unlanded' ? k2.id : null
    const key = id === null ? null : objectBindingKey(victimPrivateObjectHandle(id))
    const shadow = standalone(graph, mintKey, input)
    recorded.push({
      canary: input.victimCanary,
      mode: input.mode,
      peer,
      k2: shadow.outcome,
      id,
      made: made?.id ?? null,
      rogue: [...shadow.bound].filter(n => n !== key),
      probe: `${input.probeExchange.method} ${input.probeExchange.path}`,
    })
  }
  return made
}

/** The shadowed calls recorded since the last call (the buffer is cleared). */
export function takePrgShadows(): readonly PrgShadow[] {
  return recorded.splice(0, recorded.length)
}
