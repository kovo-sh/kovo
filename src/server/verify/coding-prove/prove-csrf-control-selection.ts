/**
 * Operation-matched `csrf_bypass` control selection (`layer: verify`, selection only). A script may tag setup steps
 * (a token fetch, a login) `role: 'control'` before the real mutating control; the kernel binds every control to the
 * probe's own route (`target_mismatch` otherwise), so the host cites the control that sends the probe's method and
 * path, never blindly the first. The kernel still judges whatever is cited.
 */
import { redact } from '../../redact.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'

interface ControlCandidate {
  readonly roleTag?: string
  readonly method: string
  readonly path: string
  readonly pathAndQuery: string
}

export interface CsrfControlSelection<E extends ControlCandidate> {
  readonly control: E | undefined
  /** Set when no control-tagged step sends the probe's method + path (the kernel will reject `target_mismatch`). */
  readonly mismatch?: string
}

const sameMethod = (a: ControlCandidate, b: ControlCandidate): boolean =>
  a.method.toUpperCase() === b.method.toUpperCase()

/**
 * The `control` (or a registry synonym) to cite for `probe`: the first exact method + path-and-query match, else the
 * first method + path match, else the first control-tagged step (with a `mismatch` diagnostic naming the gap).
 */
export function selectCsrfControl<E extends ControlCandidate>(
  exchanges: readonly E[],
  mode: OracleModeSpec,
  probe: E | undefined,
): CsrfControlSelection<E> {
  const tags = new Set(['control', ...(mode.roleAliases['control'] ?? [])])
  const controls = exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag))
  if (probe === undefined || controls.length <= 1) return { control: controls[0] }
  const exact = controls.find(c => sameMethod(c, probe) && c.pathAndQuery === probe.pathAndQuery)
  const route = exact ?? controls.find(c => sameMethod(c, probe) && c.path === probe.path)
  if (route !== undefined) return { control: route }
  const sent = controls.map(c => `${c.method.toUpperCase()} ${redact(c.path)}`).join(', ')
  return {
    control: controls[0],
    mismatch:
      `none of the ${controls.length} role:'control' steps [${sent}] sends the probe's operation ` +
      `${probe.method.toUpperCase()} ${redact(probe.path)}; keep role:'control' for the valid-token same-origin request ` +
      'of that exact operation and leave setup steps (token fetch, login) untagged',
  }
}
