/**
 * Operation-matched `csrf_bypass` control selection (`layer: verify`, selection only). A script may tag setup steps
 * (a token fetch, a login) `role: 'control'` before the real mutating control; the kernel binds every control to the
 * probe's own route (`target_mismatch` otherwise), so the host cites the control that sends the probe's method and
 * path, never blindly the first. Among the controls sending the probe's operation (exact path-and-query first, else
 * path), the receipt is picked by the tag-free causal slot resolver (`prove-causal-slot-resolver.ts`): two such writes,
 * two jars, or a request after the write refuse instead of citing a guess. The kernel still judges whatever is cited.
 */
import { redact } from '../../redact.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import {
  resolveCausalSlot,
  type CausalSlotExchange,
  type CausalSlotRefusal,
} from './prove-causal-slot-resolver.ts'

interface ControlCandidate extends CausalSlotExchange {
  readonly roleTag?: string
  readonly seq: number
  readonly path: string
  readonly pathAndQuery: string
}

export interface CsrfControlSelection<E extends ControlCandidate> {
  readonly control: E | undefined
  /** Set when no control-tagged step sends the probe's method + path (the kernel will reject `target_mismatch`). */
  readonly mismatch?: string
  /** The resolver's refusal of the probe-operation controls (`control` is then `undefined`); `null` otherwise. */
  readonly refusal: CausalSlotRefusal | null
}

const sameMethod = (a: ControlCandidate, b: ControlCandidate): boolean =>
  a.method.toUpperCase() === b.method.toUpperCase()

/**
 * The `control` (or a registry synonym) to cite for `probe`: the causal receipt of the exact method + path-and-query
 * matches, else of the method + path matches, else the first control-tagged step (with a `mismatch` diagnostic naming
 * the gap). A lone control, or a round without a probe, cites the first control unchanged.
 */
export function selectCsrfControl<E extends ControlCandidate>(
  exchanges: readonly E[],
  mode: OracleModeSpec,
  probe: E | undefined,
): CsrfControlSelection<E> {
  const aliases = mode.roleAliases['control'] ?? []
  const controls = exchanges
    .filter(
      e => e.roleTag !== undefined && (e.roleTag === 'control' || aliases.includes(e.roleTag)),
    )
    .sort((a, b) => a.seq - b.seq)
  if (probe === undefined || controls.length <= 1) return { control: controls[0], refusal: null }
  const sameOp = controls.filter(c => sameMethod(c, probe))
  const exact = sameOp.filter(c => c.pathAndQuery === probe.pathAndQuery)
  const route = exact.length > 0 ? exact : sameOp.filter(c => c.path === probe.path)
  if (route.length > 0) {
    const r = resolveCausalSlot(route)
    return r.kind === 'resolved'
      ? { control: r.exchange, refusal: null }
      : { control: undefined, refusal: r.refusal }
  }
  const sent = controls.map(c => `${c.method.toUpperCase()} ${redact(c.path)}`).join(', ')
  return {
    control: controls[0],
    refusal: null,
    mismatch:
      `none of the ${controls.length} control-slot steps [${sent}] sends the probe's operation ` +
      `${probe.method.toUpperCase()} ${redact(probe.path)}; keep the control slot (kovo.diff control arm) for the ` +
      'valid-token same-origin request of that exact operation and leave setup steps (token fetch, login) unbound',
  }
}
