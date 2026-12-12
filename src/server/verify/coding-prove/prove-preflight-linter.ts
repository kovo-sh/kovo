/**
 * Static pre-flight linter for `--prove` scripts (`layer: verify`): runs before Round 1 opens a sandbox, a broker
 * session or a route-family lease, so an unambiguous typo costs one cheap `ProveDiagnostic` instead of two rounds.
 * It rejects ONLY what can never run:
 *   - an `--oracle` no host settlement routes (`routesOracle`), with the closest route contract;
 *   - `--args` that are not a plain object (the sandbox would silently spread a string / array into `kovo.args`);
 *   - a tenancy write / delete / secondary-FK mode on a run whose personas span fewer than 2 tenants (its victim
 *     object can never sit in a tenant other than the prober's); tenancy `read` always passes (anonymous probes);
 *   - a script V8 cannot compile (the exact compile path of the rounds), with its line / column;
 *   - a non-optional call / dereference of a `kovo.<member>` the frozen sandbox API does not have;
 *   - a string-literal `kovo.mint('<kind>')` the host does not mint;
 *   - a write to the frozen `kovo.args` (`kovo.args.k = v`, `delete kovo.args.k`, `kovo.args.k++`);
 *   - an unguarded name the round realm does not define (`setTimeout`, `ko`) and a literal `kovo.http` / verb option
 *     key the runtime normalizer rejects (`prove-script-scope-lint.ts`).
 * `lintExploreScriptBeforeRun` runs the same script-text lints before an explore round opens its sandbox.
 * A bare, unawaited `kovo.*` request is never rejected: the round's `scope.drain()` records it before settlement.
 * Role tags are never rejected here: the dry-run checklist reports them against the contract and the settlement
 * names any missing arm. Dynamic scripts always pass: computed members (`kovo[x]`), optional chains (`kovo.x?.()`), non-literal mint kinds
 * or role tags, and scripts that declare or reassign their own `kovo` binding are never linted.
 *
 * `proofContractChecklist` is the `dryRun` view of the same AST: the (oracle, mode) contract's roles, host mints and
 * params against what the script provably carries. Registry premises can have settlement-side alternatives (an
 * adopted baseline, operand mints, an inferred parameter), so a missing mint / param is reported there, never blocked.
 */
import ts from 'typescript'
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import type {
  ProofScriptExpectedRoles,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  premiseMintAlternatives,
  SDK_MINT_SPECS,
  type OracleModeSpec,
  v8FamilySpecOf,
} from './oracle-spec-registry.ts'
import {
  compileProveScript,
  kovoHttpVerbs,
  type ProveExploreOutcome,
  scriptLineOf,
} from './prove-explore.ts'
import {
  describeOracles,
  oracleNotRoutableHint,
  type ProveOracleDescriptor,
  resolveOracleRoute,
} from './prove-oracle-routing.ts'
import { v8DryRunSettlementGaps } from './prove-dry-run-settlement-gaps.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import { kovoMintUsage } from './prove-sandbox-api.ts'
import {
  requestOptionKeyFindings,
  type ScopeLintFinding,
  undefinedGlobalFindings,
} from './prove-script-scope-lint.ts'
import { wrongOraclePivotOf } from './prove-wire-diff.ts'
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'

const HTTP_VERB_MEMBERS: readonly string[] = Object.keys(
  kovoHttpVerbs(() => Promise.resolve(), null),
)

/** Own members of the frozen round `kovo` (`SDK_SURFACE_SPEC.members`, drift-guarded against a live round's keys). */
const KOVO_SANDBOX_MEMBERS: ReadonlySet<string> = new Set(Object.keys(SDK_SURFACE_SPEC.members))

/** The kinds `kovo.mint` accepts in a proof round (`SDK_MINT_SPECS`). */
const PROVE_MINT_KINDS: ReadonlySet<string> = new Set(Object.keys(SDK_MINT_SPECS))

const LINT_FILENAME = 'kovo-prove-preflight.js'
const KOVO_RUN_USAGE_LINE = 'kovo-run --help prints every --prove flag'

/** Script-text lint codes in diagnostic precedence order: the first one present names the rejection. */
const LINT_CODES = [
  'sandbox_api_misuse',
  'preflight_undefined_global',
  'preflight_readonly_args_write',
] as const
type LintCode = (typeof LINT_CODES)[number]

const LINT_EXPECTED: Readonly<Record<LintCode, string>> = {
  sandbox_api_misuse: 'kovo.* calls the frozen round sandbox provides',
  preflight_undefined_global: 'names the script declares or the round realm defines',
  preflight_readonly_args_write:
    'kovo.args is read-only: settlement params come from --args or kovo.bind({ params })',
}

interface LintFinding extends Omit<ScopeLintFinding, 'code'> {
  readonly code: LintCode
}

/** `kovo.<member>` request calls whose options argument may carry a literal `role` tag. */
const ASYNC_KOVO_MEMBERS: ReadonlySet<string> = new Set(['http', 'ws', ...HTTP_VERB_MEMBERS])
/** `kovo.<member>` calls the `kovo.http` normalizer validates (closed option keys). */
const HTTP_REQUEST_MEMBERS: ReadonlySet<string> = new Set([
  'http',
  ...HTTP_VERB_MEMBERS.filter(v => v !== 'fetchPageBundles'),
])

/** `kovo.bind` slot keys whose role tag differs from the key (the rest tag their own name). */
const BIND_ARRAY_SLOT_TAGS: ReadonlyMap<string, string> = new Map([['controls', 'control']])
const BIND_PARAMS_KEY = 'params'

/**
 * Every registry mode the route's settlement interprets: the route's own modes first, then those of every route
 * sharing its settlement (a `tenancy` alias of `cross_tenant_read` settles `--mode write` too).
 */
function settlementModesOf(route: ProveOracleDescriptor): readonly OracleModeSpec[] {
  const siblings = describeOracles().filter(
    r => r.settlement === route.settlement && r.canonical !== route.canonical,
  )
  return [route, ...siblings].flatMap(r => r.spec.modes)
}

/** Every explicit `--mode` the oracle's settlement accepts (deduplicated, declaration order); `[]` = no route. */
export function explicitModesOf(oracle: string): readonly string[] {
  const route = resolveOracleRoute(oracle)
  return route === null ? [] : [...new Set(settlementModesOf(route).map(m => m.mode))]
}

/**
 * The `ORACLE_SPEC_REGISTRY` mode contracts of an (oracle, mode) call. An explicit `mode` is authoritative: exactly
 * the registry row(s) its settlement declares for it (`settlementModesOf`), `[]` when none does (the preflight
 * rejects that call before any round, `unregisteredModeRejection`). Without one: the mode named by the oracle name
 * itself (protocol-state sub-oracle aliases), else the route default, else every mode of the route. A registered
 * kernel v8 family: its sub-rule row named by `mode` (a `mode_forwarded` row's mode is also sent to the kernel),
 * else every row (the dry run refuses an unregistered `mode`; the kernel infers the sub-rule from the bound role
 * fields). `[]` for a bare kernel vulnClass.
 */
export function oracleModeContractsOf(
  oracle: string,
  mode: string | undefined,
): readonly OracleModeSpec[] {
  const route = resolveOracleRoute(oracle)
  if (route === null) {
    const v8Modes = v8FamilySpecOf(oracle)?.modes ?? []
    const named = v8Modes.filter(m => m.mode === mode)
    return named.length > 0 ? named : v8Modes
  }
  if (mode !== undefined) {
    const hit = settlementModesOf(route).filter(m => m.mode === mode)
    // The route's own row wins over a same-mode sibling row (first match by declaration order).
    return hit.length > 0 ? [hit[0]!] : []
  }
  for (const key of [oracle.trim().toLowerCase(), route.defaultMode]) {
    const hit = route.spec.modes.filter(m => key !== undefined && m.mode === key)
    if (hit.length > 0) return hit
  }
  return route.spec.modes
}

/** `role` followed by its registry synonyms across `modes` (canonical first, then declaration order). */
function roleTagsWithSynonyms(modes: readonly OracleModeSpec[], role: string): string[] {
  return [...new Set([role, ...modes.flatMap(m => m.roleAliases[role] ?? [])])]
}

/** The first exchange holding `role`, else the first holding one of its registry synonyms (in synonym order). */
export function firstRoleArm<E extends { readonly roleTag?: string }>(
  exchanges: readonly E[],
  modes: readonly OracleModeSpec[],
  role: string,
): E | undefined {
  for (const tag of roleTagsWithSynonyms(modes, role)) {
    const hit = exchanges.find(e => e.roleTag === tag)
    if (hit) return hit
  }
  return undefined
}

const skipParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? skipParens(e.expression) : e
const isKovoIdent = (n: ts.Node): boolean => ts.isIdentifier(n) && n.text === 'kovo'
/** `kovo.<name>` (any member when `name` is omitted). */
const isKovoMember = (n: ts.Node, name?: string): n is ts.PropertyAccessExpression =>
  ts.isPropertyAccessExpression(n) &&
  isKovoIdent(n.expression) &&
  (name === undefined || n.name.text === name)
/** `kovo` used as a value (`f(kovo)`, `kovo[x]`, `{ kovo }`), not as `kovo.<member>` or a property name. */
function kovoEscapes(node: ts.Node): boolean {
  const p = node.parent
  if (ts.isPropertyAccessExpression(p)) return false
  return !((ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p)) && p.name === node)
}
const propNameOf = (name: ts.PropertyName): string | null =>
  ts.isIdentifier(name) || ts.isStringLiteralLike(name) ? name.text : null

/** `kovo.args` / `kovo.args.<k>` / `kovo.args[<k>]` as a write target: the written key (`''` for `kovo.args`). */
function argsWriteKey(target: ts.Expression): string | null {
  const e = skipParens(target)
  if (isKovoMember(e, 'args')) return ''
  if (ts.isPropertyAccessExpression(e) && isKovoMember(skipParens(e.expression), 'args'))
    return e.name.text
  if (ts.isElementAccessExpression(e) && isKovoMember(skipParens(e.expression), 'args'))
    return ts.isStringLiteralLike(e.argumentExpression) ? e.argumentExpression.text : '<key>'
  return null
}

const isAssignment = (n: ts.BinaryExpression): boolean =>
  n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
  n.operatorToken.kind <= ts.SyntaxKind.LastAssignment

/** The written `kovo.args` key of an assignment / `++` / `--` / `delete` node, else `null`. */
function argsWriteOf(node: ts.Node): string | null {
  if (ts.isBinaryExpression(node) && isAssignment(node)) return argsWriteKey(node.left)
  if (ts.isDeleteExpression(node)) return argsWriteKey(node.expression)
  const unary = ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)
  const step =
    unary &&
    (node.operator === ts.SyntaxKind.PlusPlusToken ||
      node.operator === ts.SyntaxKind.MinusMinusToken)
  return step ? argsWriteKey(node.operand) : null
}

/** A non-optional `kovo.<async member>(...)` / `kovo.browser.<member>(...)` call (its options may tag a role). */
function isAsyncKovoCall(call: ts.CallExpression): boolean {
  const c = call.expression
  if (call.questionDotToken || !ts.isPropertyAccessExpression(c) || c.questionDotToken) return false
  return (
    (isKovoMember(c) && ASYNC_KOVO_MEMBERS.has(c.name.text)) ||
    isKovoMember(c.expression, 'browser')
  )
}

/** What a script provably carries: literal role tags / mint kinds / bind params, and where it goes dynamic. */
interface ScriptFacts {
  readonly roleTags: Set<string>
  readonly mintKinds: Set<string>
  readonly paramKeys: Set<string>
  rolesDynamic: boolean
  mintsDynamic: boolean
  paramsDynamic: boolean
}

interface ScriptScan {
  readonly findings: LintFinding[]
  readonly facts: ScriptFacts
}

const atOf = (sf: ts.SourceFile, n: ts.Node): { line: number; column: number } => {
  const p = sf.getLineAndCharacterOfPosition(n.getStart(sf))
  return { line: p.line + 1, column: p.character + 1 }
}

/** The options object of a `kovo.*` request call: `(persona, url, opts)` or `kovo.http(persona, { ...opts })`. */
function requestOptionsOf(call: ts.CallExpression): ts.Expression | undefined {
  const [, second, third] = call.arguments
  if (third !== undefined) return third
  return second !== undefined && ts.isObjectLiteralExpression(skipParens(second))
    ? second
    : undefined
}

/** Record the literal `role` of one request options argument (anything non-literal makes roles dynamic). */
function noteRequestRole(opts: ts.Expression, facts: ScriptFacts): void {
  const obj = skipParens(opts)
  if (!ts.isObjectLiteralExpression(obj)) {
    facts.rolesDynamic = true
    return
  }
  for (const prop of obj.properties) {
    if (ts.isSpreadAssignment(prop)) facts.rolesDynamic = true
    else if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === 'role')
      facts.rolesDynamic = true
    else if (ts.isPropertyAssignment(prop) && propNameOf(prop.name) === 'role') {
      const init = skipParens(prop.initializer)
      if (!ts.isStringLiteralLike(init)) facts.rolesDynamic = true
      else facts.roleTags.add(init.text)
    } else if (ts.isPropertyAssignment(prop) && propNameOf(prop.name) === null)
      facts.rolesDynamic = true
  }
}

/** `kovo.burst(specs[])` / `kovo.burst(spec, count)`: every literal spec carries its own `role` (spreads: dynamic). */
function noteBurstRoles(call: ts.CallExpression, facts: ScriptFacts): void {
  const first = call.arguments[0] === undefined ? undefined : skipParens(call.arguments[0])
  if (first === undefined) return
  if (!ts.isArrayLiteralExpression(first)) return noteRequestRole(first, facts)
  for (const el of first.elements) {
    if (ts.isSpreadElement(el)) facts.rolesDynamic = true
    else noteRequestRole(el, facts)
  }
}

/** Slot tags and settlement params one `kovo.bind(...)` call provably sets. */
function noteBindCall(call: ts.CallExpression, facts: ScriptFacts): void {
  const arg = call.arguments[0] === undefined ? undefined : skipParens(call.arguments[0])
  if (arg === undefined || !ts.isObjectLiteralExpression(arg)) {
    facts.rolesDynamic = facts.paramsDynamic = true
    return
  }
  for (const prop of arg.properties) {
    const key =
      ts.isSpreadAssignment(prop) || prop.name === undefined ? null : propNameOf(prop.name)
    if (key === null) {
      facts.rolesDynamic = facts.paramsDynamic = true
      continue
    }
    facts.roleTags.add(BIND_ARRAY_SLOT_TAGS.get(key) ?? key)
    facts.paramKeys.add(key)
    if (key !== BIND_PARAMS_KEY) continue
    const params = ts.isPropertyAssignment(prop) ? skipParens(prop.initializer) : undefined
    if (params === undefined || !ts.isObjectLiteralExpression(params)) facts.paramsDynamic = true
    else
      for (const p of params.properties) {
        const name = ts.isSpreadAssignment(p) || p.name === undefined ? null : propNameOf(p.name)
        if (name === null) facts.paramsDynamic = true
        else facts.paramKeys.add(name)
      }
  }
}

/**
 * One pass over the script AST: member / mint-kind / args-write / unawaited-call findings plus the literal facts
 * the role lint and the contract checklist read. A script that rebinds `kovo` yields no findings and fully
 * dynamic facts; `kovo` handed around as a value (`f(kovo)`, `kovo[x]`) makes every fact dynamic.
 */
function scanScript(script: string): ScriptScan {
  const sf = ts.createSourceFile(
    LINT_FILENAME,
    script,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )
  const facts: ScriptFacts = {
    roleTags: new Set(),
    mintKinds: new Set(),
    paramKeys: new Set(),
    rolesDynamic: false,
    mintsDynamic: false,
    paramsDynamic: false,
  }
  const allDynamic = (): void => {
    facts.rolesDynamic = facts.mintsDynamic = facts.paramsDynamic = true
  }
  if (scriptRebindsKovo(sf)) {
    allDynamic()
    return { findings: [], facts }
  }
  const findings: LintFinding[] = []
  const visit = (node: ts.Node): void => {
    if (isKovoIdent(node) && kovoEscapes(node)) allDynamic()
    if (isKovoMember(node)) {
      if (!KOVO_SANDBOX_MEMBERS.has(node.name.text) && isHardUse(node)) {
        findings.push(memberFinding(sf, node))
      }
      const call = node.parent
      const called = ts.isCallExpression(call) && call.expression === node
      const kind = called ? call.arguments[0] : undefined
      if (node.name.text === 'mint') {
        if (kind && ts.isStringLiteralLike(kind)) {
          facts.mintKinds.add(kind.text)
          if (!PROVE_MINT_KINDS.has(kind.text)) findings.push(mintFinding(sf, kind))
        } else facts.mintsDynamic = true
      }
      if (called && node.name.text === 'bind') noteBindCall(call, facts)
    }
    const written = argsWriteOf(node)
    if (written !== null) findings.push(argsWriteFinding(sf, node, written))
    if (ts.isCallExpression(node)) {
      const opts = isAsyncKovoCall(node) ? requestOptionsOf(node) : undefined
      if (opts !== undefined) noteRequestRole(opts, facts)
      const callee = node.expression
      if (isKovoMember(callee) && callee.name.text === 'burst' && isHardUse(callee))
        noteBurstRoles(node, facts)
      if (isKovoMember(callee) && HTTP_REQUEST_MEMBERS.has(callee.name.text) && isHardUse(callee))
        findings.push(...requestOptionKeyFindings(sf, node, callee.name.text))
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { findings, facts }
}

function argsWriteFinding(sf: ts.SourceFile, node: ts.Node, key: string): LintFinding {
  const target = key === '' ? 'kovo.args' : `kovo.args.${key}`
  const k = key === '' ? 'key' : key
  return {
    code: 'preflight_readonly_args_write',
    ...atOf(sf, node),
    message: `${target} is written, but kovo.args is the frozen --args of the run`,
    fix:
      `kovo.args is read-only: set settlement params with --args '{"${k}": ...}' or ` +
      `kovo.bind({ params: { ${k}: ... } }), and keep script-local values in a const`,
  }
}

/** `kovo` resolves to something else when the script declares or assigns its own binding of that name. */
function scriptRebindsKovo(sf: ts.SourceFile): boolean {
  let rebinds = false
  const visit = (node: ts.Node): void => {
    if (rebinds) return
    if (ts.isIdentifier(node) && node.text === 'kovo') {
      const p = node.parent
      const declares =
        (ts.isVariableDeclaration(p) ||
          ts.isParameter(p) ||
          ts.isBindingElement(p) ||
          ts.isFunctionDeclaration(p) ||
          ts.isFunctionExpression(p) ||
          ts.isClassDeclaration(p) ||
          ts.isClassExpression(p)) &&
        p.name === node
      const assigns = ts.isBinaryExpression(p) && p.left === node
      // `({ kovo } = value)`: a destructuring assignment target.
      const pattern = ts.isShorthandPropertyAssignment(p) ? p.parent.parent : undefined
      const destructures =
        pattern !== undefined && ts.isBinaryExpression(pattern) && pattern.left === p.parent
      if (declares || assigns || destructures) {
        rebinds = true
        return
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return rebinds
}

/** A `kovo.<member>` read whose value is then called or dereferenced without an optional chain. */
function isHardUse(access: ts.PropertyAccessExpression): boolean {
  if (access.questionDotToken) return false
  const p = access.parent
  if (ts.isCallExpression(p)) return p.expression === access && !p.questionDotToken
  if (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) {
    return p.expression === access && !p.questionDotToken
  }
  return false
}

function memberFinding(sf: ts.SourceFile, access: ts.PropertyAccessExpression): LintFinding {
  const name = access.name.text
  const at = sf.getLineAndCharacterOfPosition(access.name.getStart(sf))
  const verbs = HTTP_VERB_MEMBERS.filter(v => v !== 'fetchPageBundles').join('/')
  const fix = `send requests with kovo.http(persona, 'METHOD /path', opts?) or kovo.${verbs}(persona, url, opts?)`
  return {
    code: 'sandbox_api_misuse',
    line: at.line + 1,
    column: at.character + 1,
    message: `kovo.${name} is not a kovo member`,
    fix: `${fix} (members: ${[...KOVO_SANDBOX_MEMBERS].join(', ')})`,
  }
}

function mintFinding(sf: ts.SourceFile, kindArg: ts.StringLiteralLike): LintFinding {
  const at = sf.getLineAndCharacterOfPosition(kindArg.getStart(sf))
  return {
    code: 'sandbox_api_misuse',
    line: at.line + 1,
    column: at.character + 1,
    message: `kovo.mint(${JSON.stringify(kindArg.text)}) is not a host mint kind`,
    fix: kovoMintUsage(PROVE_MINT_KINDS),
  }
}

/** 1-based column of a V8 compile error: the caret line under the offending source line of its stack. */
function syntaxColumnOf(err: SyntaxError): number | undefined {
  const lines = (err.stack ?? '').split('\n')
  const caret = lines.findIndex(l => /^\s*\^+\s*$/.test(l))
  return caret > 0 ? lines[caret]!.indexOf('^') + 1 : undefined
}

function syntaxDiagnostic(input: ProofScriptInput, err: SyntaxError): ProveDiagnostic {
  const line = scriptLineOf(err, LINT_FILENAME)
  const column = syntaxColumnOf(err)
  const source = line === undefined ? undefined : input.script.split('\n')[line - 1]?.trim()
  const where = line === undefined ? '' : ` at line ${line}${column ? `:${column}` : ''}`
  return {
    code: 'script_error',
    observed: `preflight: SyntaxError${where}: ${err.message}; no round ran, no request sent`,
    expected: 'a script that compiles as the body of an async function',
    fix: [
      ...(source ? [`line ${line}: ${source}`] : []),
      `fix the syntax, then re-run kovo-run --prove ${input.oracle}`,
    ],
    ...(line !== undefined ? { errorLine: line } : {}),
  }
}

/**
 * Every site of the script-text lints in one diagnostic: the highest-precedence code present names it (a
 * `sandbox_api_misuse` is the same error the round would raise at runtime), and every finding is listed.
 */
function findingsDiagnostic(findings: readonly LintFinding[]): ProveDiagnostic {
  const code = LINT_CODES.find(c => findings.some(f => f.code === c))!
  const sorted = [...findings].sort((a, b) => a.line - b.line || a.column - b.column)
  return {
    code,
    observed: `preflight: ${sorted.map(f => `${f.message} (line ${f.line}:${f.column})`).join('; ')}; no request sent`,
    expected: LINT_EXPECTED[code],
    fix: [...new Set(sorted.map(f => `line ${f.line}: ${f.fix}`))],
    errorLine: sorted.find(f => f.code === code)!.line,
  }
}

/** A pre-flight rejection: the diagnostic, and whether it faults the script text (vs the call's oracle / args). */
export interface ProvePreflightRejection {
  readonly diagnostic: ProveDiagnostic
  readonly scriptError: boolean
}

/**
 * Whether the host's runtime capabilities can settle an oracle call (e.g. `file_boundary` FS-sentinel modes need a
 * target-reachable sentinel mount): closed union, the unavailable arm always names its reason.
 */
export type OracleCapabilityStatus =
  | { readonly available: true }
  | { readonly available: false; readonly reason: string }

/** Machine code of a preflight refusal for an oracle the host cannot settle on this run (no request sent). */
export const ORACLE_CAPABILITY_UNAVAILABLE = 'oracle_capability_unavailable'

/** Host-side oracle + run-topology facts the lint needs (`CodingProveHost.routesOracle` / capability status). */
export interface ProvePreflightOracles {
  readonly routesOracle: (oracle: string) => boolean
  /** Capability of one `(oracle, mode)` call (`mode` absent = the route default). */
  readonly oracleCapabilityStatus: (
    oracle: string,
    mode: string | undefined,
  ) => OracleCapabilityStatus
  /** Distinct tenants the run's personas belong to (`tenantCountOf`). */
  readonly tenantCount: number
  /** Tenants holding an equal-rank, non-elevated authenticated persona pair (`peerPairTenantCountOf`). */
  readonly peerPairTenantCount: number
}

/** Distinct non-null tenants of the run's personas (an unlabelled persona is never a tenant). */
export const tenantCountOf = (personas: Iterable<{ readonly tenant: string | null }>): number =>
  new Set([...personas].flatMap(p => (p.tenant === null ? [] : [p.tenant]))).size

/**
 * Tenancy kernel modes whose premise is a victim object owned by another principal than the prober: a second tenant, or
 * (horizontal peer isolation) an equal-rank non-elevated peer of the prober's own tenant.
 */
const MODE_NEEDS_SECOND_PRINCIPAL: Readonly<Record<TenancyCanaryInput['mode'], boolean>> = {
  read: false,
  write: true,
  delete: true,
  secondary_fk_write: true,
  derived_copy: true,
}

/** The tenancy route that settles `read` (stays open on any topology). */
const TENANCY_READ_ORACLE = describeOracles().find(
  r => r.settlement === 'tenancy' && r.defaultMode === 'read',
)!.canonical

/**
 * `topology_incompatible_oracle` when a tenancy mode needing a victim principal runs on a < 2-tenant topology with no
 * same-tenant equal-rank peer pair (the settlement could bind neither a cross-tenant nor a peer probe); `read`
 * (anonymous disclosure included) is never refused here.
 */
function topologyRejection(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProveDiagnostic | null {
  const { tenantCount, peerPairTenantCount } = oracles
  const route = resolveOracleRoute(input.oracle)
  const mode = input.mode ?? route?.defaultMode ?? 'read'
  if (route?.settlement !== 'tenancy' || tenantCount >= 2 || peerPairTenantCount > 0) return null
  if (!Object.hasOwn(MODE_NEEDS_SECOND_PRINCIPAL, mode)) return null
  if (!MODE_NEEDS_SECOND_PRINCIPAL[mode as TenancyCanaryInput['mode']]) return null
  return {
    code: 'topology_incompatible_oracle',
    observed:
      `preflight: --prove ${input.oracle} (mode ${mode}) needs a victim object owned by another principal, but ` +
      `the run's personas span ${tenantCount} tenant(s) with no equal-rank peer pair; no request sent`,
    expected:
      'write / delete / secondary_fk_write / derived_copy proofs: personas in >= 2 distinct tenants, or >= 2 authenticated ' +
      'personas of one tenant at the same non-elevated role rank (<= member) for a horizontal peer proof',
    fix: [
      wrongOraclePivotOf(`a ${tenantCount}-tenant run cannot host a cross-tenant ${mode}`),
      `single-tenant disclosure still settles: kovo-run --prove ${TENANCY_READ_ORACLE} (anonymous probe)`,
      KOVO_RUN_USAGE_LINE,
    ],
  }
}

/** An explicit `--mode` the oracle's route does not declare: fail closed listing the valid modes (no request sent). */
function unregisteredModeRejection(input: ProofScriptInput): ProveDiagnostic | null {
  const route = resolveOracleRoute(input.oracle)
  if (input.mode === undefined || route === null) return null
  if (oracleModeContractsOf(input.oracle, input.mode).length > 0) return null
  const modes = explicitModesOf(input.oracle)
  return {
    code: 'invalid_mode',
    observed: `preflight: --mode ${JSON.stringify(input.mode)} is not a mode of ${route.canonical}; no request sent`,
    expected: `--mode one of: ${modes.join(' | ')} (or omit --mode)`,
    fix: [
      `kovo-run --prove ${route.canonical} --mode ${modes[0]!}`,
      `kovo-run --oracle ${route.canonical} --help lists every mode contract`,
    ],
  }
}

/**
 * Static pre-flight of a `--prove` call; `null` when nothing is unambiguously wrong. Never touches the target,
 * the broker, the mint oracle or a route-family lease (the caller has validated `oracle` / `script` are strings).
 */
export function lintProofScriptBeforeRun(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProvePreflightRejection | null {
  if (!oracles.routesOracle(input.oracle)) {
    const diagnostic: ProveDiagnostic = {
      code: 'oracle_not_routable',
      observed: `preflight: --prove ${JSON.stringify(input.oracle)} routes to no host settlement; no request sent`,
      expected: oracleNotRoutableHint(input.oracle),
      fix: [KOVO_RUN_USAGE_LINE],
    }
    return { diagnostic, scriptError: false }
  }
  const capability = oracles.oracleCapabilityStatus(input.oracle, input.mode)
  if (!capability.available) {
    const call = input.mode === undefined ? input.oracle : `${input.oracle} (mode ${input.mode})`
    const diagnostic: ProveDiagnostic = {
      code: ORACLE_CAPABILITY_UNAVAILABLE,
      observed: `preflight: --prove ${call} cannot settle on this run (${capability.reason}); no request sent`,
      expected:
        'an oracle listOracles() advertises, in a mode this host can settle (capabilities are per mode)',
      fix: [
        `do not retry ${call} on this run: pick another oracle from listOracles() or another mode`,
        KOVO_RUN_USAGE_LINE,
      ],
    }
    return { diagnostic, scriptError: false }
  }
  const unregisteredMode = unregisteredModeRejection(input)
  if (unregisteredMode) return { diagnostic: unregisteredMode, scriptError: false }
  const args: unknown = input.args
  if (args !== undefined && (args === null || typeof args !== 'object' || Array.isArray(args))) {
    const diagnostic: ProveDiagnostic = {
      code: 'invalid_args',
      observed: `preflight: args is ${Array.isArray(args) ? 'an array' : args === null ? 'null' : typeof args}`,
      expected: 'args: a plain JSON object (read in the script as kovo.args.<key>)',
      fix: ['pass args as { key: value } or omit them', KOVO_RUN_USAGE_LINE],
    }
    return { diagnostic, scriptError: false }
  }
  const topology = topologyRejection(input, oracles)
  if (topology) return { diagnostic: topology, scriptError: false }
  try {
    compileProveScript(input.script, LINT_FILENAME, false)
  } catch (err) {
    if (err instanceof SyntaxError)
      return { diagnostic: syntaxDiagnostic(input, err), scriptError: true }
    throw err
  }
  const findings = scriptTextFindings(input.script)
  if (findings.length === 0) return null
  return { diagnostic: findingsDiagnostic(findings), scriptError: true }
}

/** The script-text lints (AST scan + realm scope) of a script that compiles. */
const scriptTextFindings = (script: string): LintFinding[] => [
  ...scanScript(script).findings,
  ...undefinedGlobalFindings(script),
]

/**
 * The explore twin of the script-text preflight: the same lints before an explore round opens a sandbox, sends a
 * request or touches `kovo.state`, as ONE failed outcome naming every site and its fix. `null` when nothing is
 * unambiguously wrong, or when the script does not compile (the round reports its own SyntaxError).
 */
export function lintExploreScriptBeforeRun(script: unknown): ProveExploreOutcome | null {
  if (typeof script !== 'string' || script.trim().length === 0) return null
  try {
    compileProveScript(script, LINT_FILENAME, true)
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
  const findings = scriptTextFindings(script)
  if (findings.length === 0) return null
  const d = findingsDiagnostic(findings)
  return {
    ok: false,
    exitCode: 1,
    consoleLines: [],
    notes: [],
    exchanges: [],
    browserExchanges: 0,
    error: {
      name: 'PreflightError',
      message: `${d.observed}. Fix: ${d.fix.join('; ')}`,
      ...(d.errorLine !== undefined ? { line: d.errorLine } : {}),
      errorClass: 'script_error',
      reasonCode: d.code,
    },
  }
}

/** The `dryRun` contract view of a preflighted call (`ready` = no contract item provably missing). */
export interface ProofContractChecklist {
  readonly ready: boolean
  /** One line per registry mode contract: roles / host mints / params as ok, missing or unknown (dynamic). */
  readonly lines: readonly string[]
  /** The closest mode's roles (`null` when no route contract applies). */
  readonly expectedRoles: ProofScriptExpectedRoles | null
}

interface ContractItems {
  readonly ok: string[]
  readonly missing: string[]
  readonly unknown: string[]
}

const contractItemsOf = <T extends string>(
  wanted: readonly T[],
  has: (name: T) => boolean,
  dynamic: boolean,
): ContractItems => ({
  ok: wanted.filter(has),
  missing: dynamic ? [] : wanted.filter(w => !has(w)),
  unknown: dynamic ? wanted.filter(w => !has(w)) : [],
})

const renderItems = (label: string, items: ContractItems): string => {
  const parts = (['ok', 'missing', 'unknown'] as const).flatMap(k =>
    items[k].length > 0 ? [`${k} [${items[k].join(', ')}]`] : [],
  )
  return `${label} ${parts.length > 0 ? parts.join(' ') : '(none)'}`
}

/**
 * The `ORACLE_SPEC_REGISTRY` contract of an (oracle, mode) call against what the script text provably carries:
 * required roles (a registry synonym counts), host mints, and params (`--args` keys or literal `kovo.bind` params).
 * A dynamic role / mint / param anywhere turns the unseen items `unknown`, never `missing`. Static only: no round,
 * no request, no mint.
 */
export function proofContractChecklist(input: ProofScriptInput): ProofContractChecklist {
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  const settlement =
    resolveOracleRoute(input.oracle)?.settlement ??
    (v8FamilySpecOf(input.oracle) === null ? null : 'v8_family')
  const { facts } = scanScript(input.script)
  const settlementGaps = v8DryRunSettlementGaps(input, facts.roleTags)
  // Fail closed: a call with no registry mode contract (zero rows / unregistered mode) is never dry_run_ready.
  if (settlement === null || modes.length === 0) {
    const lines =
      settlementGaps.length > 0
        ? settlementGaps
        : [
            `${input.oracle}: no registry mode contract to check; refusing dry_run_ready (fail closed)`,
          ]
    return { ready: false, lines, expectedRoles: null }
  }
  const argKeys = new Set(Object.keys(input.args ?? {}))
  const rows = modes.map(m => {
    const roles = contractItemsOf(
      m.requiredRoles,
      r => roleTagsWithSynonyms([m], r).some(t => facts.roleTags.has(t)),
      facts.rolesDynamic,
    )
    const mints = contractItemsOf(
      m.requiredMints,
      k => premiseMintAlternatives(k).some(alt => facts.mintKinds.has(alt)),
      facts.mintsDynamic,
    )
    const params = contractItemsOf(
      m.requiredParams.map(p => p.name),
      n => argKeys.has(n) || facts.paramKeys.has(n),
      facts.paramsDynamic,
    )
    const gaps = roles.missing.length + mints.missing.length + params.missing.length
    const line =
      `mode ${m.mode} (${m.dialectId}): ${renderItems('roles', roles)}; ` +
      `${renderItems('mints', mints)}; ${renderItems('params', params)}`
    return { m, roles, gaps, line }
  })
  const best = [...rows].sort((a, b) => a.gaps - b.gaps)[0]!
  return {
    ready: best.gaps === 0 && settlementGaps.length === 0,
    lines: [...settlementGaps, ...rows.map(r => r.line)],
    expectedRoles: {
      settlement,
      required: [...best.m.requiredRoles],
      present: [...facts.roleTags],
      missing: best.roles.missing,
    },
  }
}
