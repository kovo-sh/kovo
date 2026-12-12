/**
 * `--dry-run` settlement gaps of a kernel v8 family call: what the role / mint / param checklist cannot see but the
 * kernel provably rejects, so the dry run exits `dry_run_contract_gaps` (exit 2) before a two-round settle is wasted.
 *
 *   - composite-only family: the kernel settles it only from a host composite DAG receipt; a single-hop
 *     `kovo-run --prove` script never carries one, so every script call rejects `<family>_requires_composite_dag`;
 *   - control-less call: every registry mode of the family names a denied-control role field its control-legitimacy
 *     stage reads; no such role tagged literally means a fail-closed `missing_negative_control` rejection;
 *   - uncheckable call: a family with zero registered mode rows (no role contract to check) or an explicit `--mode`
 *     naming none of its rows (settlement forwards only a registered mode to the kernel) is never `dry_run_ready`;
 *   - arm-method mismatch (route settlements whose kernel compares arm methods, e.g. `file_boundary`): two registry
 *     arms of the mode tagged literally on requests whose HTTP methods are statically known and differ, which the
 *     kernel rejects fail-closed as `arm_method_mismatch` before reading any response;
 *   - unknown `revocationKind`: a `temporal_revocation` call whose `--args` or literal `revocationKind: '<kind>'`
 *     names a kind outside the kernel's closed `REVOCATION_KINDS` (`unknown_revocation_kind`, fail closed).
 *
 * Static only (script text facts), never a verdict: a gap only names a call the kernel cannot confirm.
 */
import ts from 'typescript'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { isRevocationKind, REVOCATION_KINDS } from '../../kernel/oracles/temporal-revocation.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import {
  type OracleModeSpec,
  type ProveSettlementKind,
  type V8FamilyModeSpec,
  v8FamilySpecOf,
} from './oracle-spec-registry.ts'
import { kovoHttpVerbs } from './prove-explore.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'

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

/** A v8 family call the registry cannot check: zero mode rows, or an explicit `--mode` naming none of them. */
function uncheckableModeGap(
  family: string,
  mode: string | undefined,
  modes: readonly V8FamilyModeSpec[],
): string {
  const valid = modes.map(m => m.mode)
  if (valid.length === 0) {
    return (
      `settlement gap: ${family} registers no mode row, so the dry run cannot check its kernel role fields and ` +
      `refuses dry_run_ready (fail closed). Fix: prove the impact with an oracle that lists a mode contract ` +
      '(kovo-run --help lists them), or run the real round and read its kernel verdict.'
    )
  }
  return (
    `settlement gap: --mode ${JSON.stringify(mode)} is not a registered ${family} mode, so settlement would not ` +
    `forward it to the kernel (fail closed). Fix: --mode one of ${valid.join(' | ')} (or omit --mode), then re-run ` +
    `--dry-run (kovo-run --oracle ${family} --help prints each mode's recipe).`
  )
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
 * Route settlements whose kernel requires every registry arm of a mode to share one HTTP method and rejects otherwise
 * as `arm_method_mismatch` (`file-boundary.ts`: baseline / benignControl vs variant).
 */
const SAME_METHOD_ARM_SETTLEMENTS: Readonly<Partial<Record<ProveSettlementKind, true>>> = {
  file_boundary: true,
}

/** `kovo.<verb>` request members (their method is the verb itself). */
const VERB_MEMBERS: ReadonlySet<string> = new Set(
  Object.keys(kovoHttpVerbs(() => Promise.resolve(), null)).filter(v => v !== 'fetchPageBundles'),
)

const skipParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? skipParens(e.expression) : e

/** The string-literal value of `obj.<key>` (`undefined` when absent or not a literal). */
function literalPropOf(obj: ts.ObjectLiteralExpression, key: string): string | undefined {
  for (const p of obj.properties) {
    if (!ts.isPropertyAssignment(p) || p.name.getText() !== key) continue
    const init = skipParens(p.initializer)
    return ts.isStringLiteralLike(init) ? init.text : undefined
  }
  return undefined
}

/** `{ role, method }` literals of one `kovo.<verb>` / `kovo.http` request call (unknown parts are `undefined`). */
function requestCallFacts(
  member: string,
  args: readonly ts.Expression[],
): { readonly role: string | undefined; readonly method: string | undefined } {
  const objs = args.map(skipParens).filter(ts.isObjectLiteralExpression)
  const opts = objs.at(-1)
  const role = opts === undefined ? undefined : literalPropOf(opts, 'role')
  if (member !== 'http') return { role, method: member.toUpperCase() }
  const url = args[1] === undefined ? undefined : skipParens(args[1])
  const verb =
    url !== undefined && ts.isStringLiteralLike(url)
      ? /^([A-Za-z]+)\s+\S/.exec(url.text.trim())
      : null
  const method = verb?.[1] ?? (opts === undefined ? undefined : literalPropOf(opts, 'method'))
  return { role, method: method?.toUpperCase() }
}

/** Literal role tag -> the statically known HTTP methods of the requests it tags. */
function literalRoleMethodsOf(script: string): ReadonlyMap<string, ReadonlySet<string>> {
  const sf = ts.createSourceFile(
    'kovo-dry-run.js',
    script,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )
  const out = new Map<string, Set<string>>()
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = skipParens(node.expression)
      if (
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        callee.expression.text === 'kovo' &&
        (callee.name.text === 'http' || VERB_MEMBERS.has(callee.name.text))
      ) {
        const { role, method } = requestCallFacts(callee.name.text, node.arguments)
        if (role !== undefined && method !== undefined) {
          const set = out.get(role) ?? new Set<string>()
          out.set(role, set.add(method))
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** `role:'x' METHOD` of each mode arm with exactly one known method; `null` when they all agree (or < 2 known). */
function armMethodMismatchOf(
  m: OracleModeSpec,
  methods: ReadonlyMap<string, ReadonlySet<string>>,
): readonly string[] | null {
  const arms = m.requiredRoles.flatMap(role => {
    const seen = new Set(
      [role, ...(m.roleAliases[role] ?? [])].flatMap(t => [...(methods.get(t) ?? [])]),
    )
    return seen.size === 1 ? [{ role, method: [...seen][0]! }] : []
  })
  return new Set(arms.map(a => a.method)).size > 1
    ? arms.map(a => `role:'${a.role}' ${a.method}`)
    : null
}

/** The arm-method mismatch gap of a same-method-arm route settlement (`[]` unless every scoped mode mismatches). */
function armMethodGaps(input: Pick<ProofScriptInput, 'oracle' | 'mode' | 'script'>): string[] {
  const route = resolveOracleRoute(input.oracle)
  if (route === null || !Object.hasOwn(SAME_METHOD_ARM_SETTLEMENTS, route.settlement)) return []
  const mode = input.mode ?? route.defaultMode
  const named = route.spec.modes.filter(m => m.mode === mode)
  const scoped = named.length > 0 ? named : route.spec.modes
  const methods = literalRoleMethodsOf(input.script)
  const mismatches = scoped.map(m => armMethodMismatchOf(m, methods))
  const first = mismatches[0]
  if (first === undefined || mismatches.some(x => x === null) || first === null) return []
  return [
    `settlement gap: arm_method_mismatch — ${route.canonical} compares every arm on one HTTP method, but the script ` +
      `sends ${first.join(', ')}; the kernel rejects it fail-closed (arm_method_mismatch) before reading any ` +
      'response. Fix: send every arm with the same method as the variant, then re-run --dry-run.',
  ]
}

/** `temporal_revocation` `revocationKind` values (`--args` + script literals) outside the kernel's closed kind set. */
function unknownRevocationKindGaps(
  input: Pick<ProofScriptInput, 'oracle' | 'script' | 'args'>,
): string[] {
  if (v8FamilySpecOf(input.oracle)?.canonicalName !== 'temporal_revocation') return []
  const kinds: unknown[] = Object.hasOwn(input.args ?? {}, 'revocationKind')
    ? [input.args!['revocationKind']]
    : []
  const sf = ts.createSourceFile('prove.ts', input.script, ts.ScriptTarget.Latest, true)
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertyAssignment(n) &&
      (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name)) &&
      n.name.text === 'revocationKind' &&
      ts.isStringLiteralLike(n.initializer)
    )
      kinds.push(n.initializer.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  const bad = kinds.filter(k => !isRevocationKind(typeof k === 'string' ? k.trim() : k))
  if (bad.length === 0) return []
  return [
    `settlement gap: unknown_revocation_kind — revocationKind ${bad.map(k => JSON.stringify(k)).join(', ')} is ` +
      `not a kind the kernel settles (fail closed). Fix: revocationKind one of ${REVOCATION_KINDS.join(' | ')}, ` +
      'then re-run --dry-run.',
  ]
}

/**
 * The settlement gap lines of a `--dry-run` call (`[]` = none provable): v8 family composite-only / uncheckable /
 * control-less calls, same-method-arm route arm mismatches and unknown revocation kinds. `roleTags` = the script's literal `role` tags; a
 * dynamic role tag never stands in for the denied control (the host cannot see it statically).
 */
export function v8DryRunSettlementGaps(
  input: Pick<ProofScriptInput, 'oracle' | 'mode' | 'script' | 'args'>,
  roleTags: ReadonlySet<string>,
): readonly string[] {
  const armGaps = armMethodGaps(input)
  if (armGaps.length > 0) return armGaps
  const kindGaps = unknownRevocationKindGaps(input)
  if (kindGaps.length > 0) return kindGaps
  if (isCompositeOnly(input.oracle)) return [compositeOnlyGap(input.oracle, '--prove')]
  const spec = v8FamilySpecOf(input.oracle)
  if (spec === null) return []
  if (isCompositeOnly(input.mode)) return [compositeOnlyGap(input.mode, '--mode')]
  const named = spec.modes.filter(m => m.mode === input.mode)
  if (spec.modes.length === 0 || (input.mode !== undefined && named.length === 0))
    return [uncheckableModeGap(spec.canonicalName, input.mode, spec.modes)]
  const scoped = named.length > 0 ? named : spec.modes
  const controlled = scoped.some(m => controlTagsOf(m).some(t => roleTags.has(t)))
  return controlled ? [] : [controlLessGap(spec.canonicalName, scoped)]
}
