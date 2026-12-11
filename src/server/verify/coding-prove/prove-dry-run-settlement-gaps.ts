/**
 * `--dry-run` settlement gaps of a kernel v8 family call: what the role / mint / param checklist cannot see but the
 * kernel provably rejects, so the dry run exits `dry_run_contract_gaps` (exit 2) before a two-round settle is wasted.
 *
 *   - composite-only family: the kernel settles it only from a host composite DAG receipt; a single-hop
 *     `kovo-run --prove` script never carries one, so every script call rejects `<family>_requires_composite_dag`;
 *   - control-less call: every registry mode of the family names a denied-control role field its control-legitimacy
 *     stage reads; no such role tagged literally means a fail-closed `missing_negative_control` rejection.
 *
 * Static only (script text facts), never a verdict: a gap only names a call the kernel cannot confirm.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import { type V8FamilyModeSpec, v8FamilySpecOf } from './oracle-spec-registry.ts'

/**
 * Kernel v8 families with no script-mode settlement: `evaluateV8OracleFamily` denies them for every single-hop input
 * (`v8-oracle-families.ts` `FAM_EVAL`); only a verified >= 2-hop composite receipt can confirm them.
 */
const COMPOSITE_ONLY_V8_FAMILIES: Readonly<Partial<Record<V8OracleFamilyId, true>>> = {
  cross_surface_pivot: true,
}

const isCompositeOnly = (name: string | undefined): name is V8OracleFamilyId =>
  name !== undefined && Object.hasOwn(COMPOSITE_ONLY_V8_FAMILIES, name.trim().toLowerCase())

function compositeOnlyGap(family: string, via: '--prove' | '--mode'): string {
  const name = family.trim().toLowerCase()
  return (
    `settlement gap: ${via} ${name} is composite-only — the kernel settles ${name} solely from a host composite DAG ` +
    'receipt (>= 2 host-signed hops on distinct surfaces) and rejects every single-hop kovo-run --prove as ' +
    `${name}_requires_composite_dag. Fix: prove the terminal hop's own impact with that surface's oracle ` +
    '(kovo-run --help lists them; kovo-run --oracle <oracle> --help prints its roles + recipe), then re-run --dry-run.'
  )
}

/** The mode's denied-control role fields plus their registry synonyms. */
function controlTagsOf(m: V8FamilyModeSpec): readonly string[] {
  return m.controlRoles.flatMap(r => [r, ...(m.roleAliases[r] ?? [])])
}

function controlLessGap(family: string, modes: readonly V8FamilyModeSpec[]): string {
  const wanted = modes.map(m => `role:'${m.controlRoles.join("' / role:'")}' (mode ${m.mode})`)
  return (
    `settlement gap: control-less ${family} — no denied-control role is tagged literally, so the kernel's ` +
    'control-legitimacy stage rejects the call fail-closed (missing_negative_control) before the oracle runs. ' +
    `Fix: send the denied control request with ${wanted.join(' | ')} as a literal role tag, then re-run --dry-run ` +
    `(kovo-run --oracle ${family} --help prints each mode's recipe).`
  )
}

/**
 * The settlement gap lines of a v8 family `--dry-run` call (`[]` = none provable). `roleTags` = the script's literal
 * `role` tags; a dynamic role tag never stands in for the denied control (the host cannot see it statically).
 */
export function v8DryRunSettlementGaps(
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
  roleTags: ReadonlySet<string>,
): readonly string[] {
  if (isCompositeOnly(input.oracle)) return [compositeOnlyGap(input.oracle, '--prove')]
  const spec = v8FamilySpecOf(input.oracle)
  if (spec === null) return []
  if (isCompositeOnly(input.mode)) return [compositeOnlyGap(input.mode, '--mode')]
  if (spec.modes.length === 0) return []
  const named = spec.modes.filter(m => m.mode === input.mode)
  const scoped = named.length > 0 ? named : spec.modes
  const controlled = scoped.some(m => controlTagsOf(m).some(t => roleTags.has(t)))
  return controlled ? [] : [controlLessGap(spec.canonicalName, scoped)]
}
