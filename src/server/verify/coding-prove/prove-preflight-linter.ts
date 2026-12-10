/**
 * Static pre-flight linter for `--prove` scripts (`layer: verify`): runs before Round 1 opens a sandbox, a broker
 * session or a route-family lease, so an unambiguous typo costs one cheap `ProveDiagnostic` instead of two rounds.
 * It rejects ONLY what can never run:
 *   - an `--oracle` no host settlement routes (`routesOracle`), with the closest routable name;
 *   - `--args` that are not a plain object (the sandbox would silently spread a string / array into `kovo.args`);
 *   - a tenancy write / delete / secondary-FK mode on a run whose personas span fewer than 2 tenants (its victim
 *     object can never sit in a tenant other than the prober's); tenancy `read` always passes (anonymous probes);
 *   - a script V8 cannot compile (the exact compile path of the rounds), with its line / column;
 *   - a non-optional call / dereference of a `kovo.<member>` the frozen sandbox API does not have;
 *   - a string-literal `kovo.mint('<kind>')` the host does not mint;
 *   - a write to the frozen `kovo.args` (`kovo.args.k = v`, `delete kovo.args.k`, `kovo.args.k++`);
 *   - a `kovo.http` / verb / `ws` / `browser.*` call whose promise is discarded (a bare, unawaited statement);
 *   - a literal `role: '<tag>'` that is a near-miss of a role the (oracle, mode) contract of `ORACLE_SPEC_REGISTRY`
 *     reads and is no role tag any settlement reads (settlement matches tags exactly).
 * Dynamic scripts always pass: computed members (`kovo[x]`), optional chains (`kovo.x?.()`), non-literal mint kinds
 * or role tags, and scripts that declare or reassign their own `kovo` binding are never linted.
 *
 * `proofContractChecklist` is the `dryRun` view of the same AST: the (oracle, mode) contract's roles, host mints and
 * params against what the script provably carries. Registry premises can have settlement-side alternatives (an
 * adopted baseline, operand mints, an inferred parameter), so a missing mint / param is reported there, never blocked.
 */
import ts from 'typescript'
import type { TenancyCanaryMode } from '../../kernel/index.ts'
import type {
  ProofScriptExpectedRoles,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  premiseMintAlternatives,
  ROUTE_ORACLE_SPECS,
  type OracleModeSpec,
} from './oracle-spec-registry.ts'
import { ALLOWED_MINT_KINDS } from './prove-dialects-catalog.ts'
import {
  compileProveScript,
  kovoHttpVerbs,
  sandboxScopeMetadataOf,
  scriptLineOf,
} from './prove-explore.ts'
import {
  describeOracles,
  oracleNotRoutableHint,
  resolveOracleRoute,
} from './prove-oracle-routing.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import { kovoMintUsage } from './prove-sandbox-api.ts'
import { wrongOraclePivotOf } from './prove-wire-diff.ts'

const HTTP_VERB_MEMBERS: readonly string[] = Object.keys(
  kovoHttpVerbs(() => Promise.resolve(), null),
)

/**
 * Own members of the frozen round `kovo` (`openRoundSandbox`): verbs (enumerated, never called) and scope metadata
 * come from their real builders; the rest mirror the sandbox literal (drift-guarded against a live round's keys).
 */
const KOVO_SANDBOX_MEMBERS: ReadonlySet<string> = new Set([
  ...'round args http mint ws defer note bind adopt browser matrix state'.split(' '),
  ...HTTP_VERB_MEMBERS,
  ...Object.keys(sandboxScopeMetadataOf('', [], [])),
])

/** The kinds `kovo.mint` accepts in a proof round (the host's `PROVE_HOST_MINT_KINDS`). */
const PROVE_MINT_KINDS: ReadonlySet<string> = new Set([
  ...ALLOWED_MINT_KINDS,
  'booleanOperands' satisfies ProveMintKind,
])

const LINT_FILENAME = 'kovo-prove-preflight.js'
const KOVO_RUN_USAGE_LINE = 'kovo-run --help prints every --prove flag'

/** Optimal-string-alignment distance (adjacent transpositions cost 1), case-insensitive. */
function typoDistance(rawA: string, rawB: string): number {
  const [a, b] = [rawA.toLowerCase(), rawB.toLowerCase()]
  const rows: number[][] = [Array.from({ length: b.length + 1 }, (_, j) => j)]
  for (let i = 1; i <= a.length; i += 1) {
    const row = [i]
    for (let j = 1; j <= b.length; j += 1) {
      const swap =
        i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]
          ? rows[i - 2]![j - 2]! + 1
          : Number.POSITIVE_INFINITY
      const edit = rows[i - 1]![j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1)
      row.push(Math.min(rows[i - 1]![j]! + 1, row[j - 1]! + 1, edit, swap))
    }
    rows.push(row)
  }
  return rows[a.length]![b.length]!
}

/** `short` is an in-order (case-insensitive) subsequence of `long`: an abbreviation such as `mutCanary`. */
function abbreviates(short: string, long: string): boolean {
  const [a, b] = [short.toLowerCase(), long.toLowerCase()]
  let i = 0
  for (let j = 0; j < b.length && i < a.length; j += 1) if (a[i] === b[j]) i += 1
  return i === a.length
}

/**
 * The candidate nearest to `name`: abbreviations of a candidate rank first, then by typo distance (ties keep
 * candidate order); `undefined` for an empty candidate list.
 */
function closestOf(
  name: string,
  candidates: Iterable<string>,
): { readonly name: string; readonly distance: number } | undefined {
  const ranked = [...candidates].map(c => ({
    name: c,
    distance: typoDistance(name, c),
    rank: abbreviates(name, c) ? 0 : 1,
  }))
  // `Array#sort` is stable: equal-score candidates keep their order.
  return ranked.sort((x, y) => x.rank - y.rank || x.distance - y.distance)[0]
}

/** A one-character slip per three characters of the name reads as a typo of the candidate, not another intent. */
const isTypoOf = (name: string, distance: number): boolean =>
  distance <= Math.max(1, Math.floor(name.length / 3))

/** Script-text lint codes in diagnostic precedence order: the first one present names the rejection. */
const LINT_CODES = [
  'sandbox_api_misuse',
  'preflight_readonly_args_write',
  'preflight_unawaited_call',
  'preflight_unknown_role',
] as const
type LintCode = (typeof LINT_CODES)[number]

const LINT_EXPECTED: Readonly<Record<LintCode, string>> = {
  sandbox_api_misuse: 'kovo.* calls the frozen round sandbox provides',
  preflight_readonly_args_write:
    'kovo.args is read-only: settlement params come from --args or kovo.bind({ params })',
  preflight_unawaited_call:
    'every kovo.http / verb / ws / browser call awaited before the script ends',
  preflight_unknown_role: 'role tags spelled exactly as the oracle settlement reads them',
}

interface LintFinding {
  readonly code: LintCode
  readonly line: number
  readonly column: number
  readonly message: string
  readonly fix: string
}

/** `kovo.<member>` calls whose promise carries a recorded exchange (an unawaited one may never be recorded). */
const ASYNC_KOVO_MEMBERS: ReadonlySet<string> = new Set(['http', 'ws', ...HTTP_VERB_MEMBERS])

/** `kovo.bind` slot keys whose role tag differs from the key (the rest tag their own name). */
const BIND_ARRAY_SLOT_TAGS: ReadonlyMap<string, string> = new Map([['controls', 'control']])
const BIND_PARAMS_KEY = 'params'

const roleTagsOfMode = (m: OracleModeSpec): string[] => [
  ...m.requiredRoles,
  ...m.optionalRoles,
  ...Object.entries(m.roleAliases).flatMap(([canonical, synonyms]) => [canonical, ...synonyms]),
]

/** Every role tag some registry contract names: a tag outside it is read by no route settlement. */
const REGISTRY_ROLE_TAGS: ReadonlySet<string> = new Set(
  ROUTE_ORACLE_SPECS.flatMap(r => r.modes.flatMap(roleTagsOfMode)),
)

/**
 * The `ORACLE_SPEC_REGISTRY` mode contracts of an (oracle, mode) call: the mode named by `mode`, else by the oracle
 * name itself (protocol-state sub-oracle aliases), else the route default, else every mode of the route; `[]` for
 * an oracle no route settles (registered kernel v8 families, bare kernel vulnClasses).
 */
export function oracleModeContractsOf(
  oracle: string,
  mode: string | undefined,
): readonly OracleModeSpec[] {
  const route = resolveOracleRoute(oracle)
  if (route === null) return []
  for (const key of [mode, oracle.trim().toLowerCase(), route.defaultMode]) {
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

/** The `kovo.<member>` / `kovo.browser.<member>` an async call names (`null` for anything else / optional calls). */
function asyncKovoCallee(call: ts.CallExpression): string | null {
  const c = call.expression
  if (call.questionDotToken || !ts.isPropertyAccessExpression(c) || c.questionDotToken) return null
  if (isKovoMember(c) && ASYNC_KOVO_MEMBERS.has(c.name.text)) return `kovo.${c.name.text}`
  return isKovoMember(c.expression, 'browser') ? `kovo.browser.${c.name.text}` : null
}

interface RoleSite {
  readonly tag: string
  readonly line: number
  readonly column: number
}

/** What a script provably carries: literal role tags / mint kinds / bind params, and where it goes dynamic. */
interface ScriptFacts {
  readonly roleSites: RoleSite[]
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
function noteRequestRole(sf: ts.SourceFile, opts: ts.Expression, facts: ScriptFacts): void {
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
      else {
        facts.roleSites.push({ tag: init.text, ...atOf(sf, init) })
        facts.roleTags.add(init.text)
      }
    } else if (ts.isPropertyAssignment(prop) && propNameOf(prop.name) === null)
      facts.rolesDynamic = true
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
    roleSites: [],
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
      const callee = asyncKovoCallee(node)
      const opts = callee !== null ? requestOptionsOf(node) : undefined
      if (opts !== undefined) noteRequestRole(sf, opts, facts)
      const stmt = node.parent
      if (callee !== null && ts.isExpressionStatement(stmt) && skipParens(stmt.expression) === node)
        findings.push(unawaitedFinding(sf, node, callee))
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

function unawaitedFinding(sf: ts.SourceFile, call: ts.CallExpression, callee: string): LintFinding {
  return {
    code: 'preflight_unawaited_call',
    ...atOf(sf, call),
    message: `${callee}(...) is not awaited (its exchange may never be recorded before settlement)`,
    fix: `await ${callee}(...) — or keep the promise and await it (await Promise.all([...]) for a burst)`,
  }
}

/**
 * Role-tag typos: a literal tag no registry contract names that is a near-miss of a role the (oracle, mode)
 * contract reads, in a script that never spells that role correctly and has no dynamic role tag.
 */
function roleFindings(facts: ScriptFacts, modes: readonly OracleModeSpec[]): LintFinding[] {
  if (facts.rolesDynamic || modes.length === 0) return []
  const contract = [...new Set(modes.flatMap(roleTagsOfMode))]
  return facts.roleSites.flatMap(site => {
    if (REGISTRY_ROLE_TAGS.has(site.tag)) return []
    const near = closestOf(site.tag, contract)
    if (!near || !isTypoOf(site.tag, near.distance) || facts.roleTags.has(near.name)) return []
    return [
      {
        code: 'preflight_unknown_role' as const,
        line: site.line,
        column: site.column,
        message: `role: ${JSON.stringify(site.tag)} is no role tag this oracle settles`,
        fix: `did you mean role: '${near.name}'? (the contract reads: ${contract.join(', ')})`,
      },
    ]
  })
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
  const near = closestOf(name, KOVO_SANDBOX_MEMBERS)
  const verbs = HTTP_VERB_MEMBERS.filter(v => v !== 'fetchPageBundles').join('/')
  const fix =
    near && isTypoOf(name, near.distance)
      ? `did you mean "kovo.${near.name}"?`
      : `send requests with kovo.http(persona, 'METHOD /path', opts?) or kovo.${verbs}(persona, url, opts?)`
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
  const near = closestOf(kindArg.text, PROVE_MINT_KINDS)
  return {
    code: 'sandbox_api_misuse',
    line: at.line + 1,
    column: at.character + 1,
    message: `kovo.mint(${JSON.stringify(kindArg.text)}) is not a host mint kind`,
    fix: `${near ? `did you mean "${near.name}"? ` : ''}${kovoMintUsage(PROVE_MINT_KINDS)}`,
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

/** Host-side oracle + run-topology facts the lint needs (`CodingProveHost.routesOracle` / `listOracles`). */
export interface ProvePreflightOracles {
  readonly routesOracle: (oracle: string) => boolean
  readonly listOracles: () => readonly string[]
  /** Distinct tenants the run's personas belong to (`tenantCountOf`). */
  readonly tenantCount: number
}

/** Distinct non-null tenants of the run's personas (an unlabelled persona is never a tenant). */
export const tenantCountOf = (personas: Iterable<{ readonly tenant: string | null }>): number =>
  new Set([...personas].flatMap(p => (p.tenant === null ? [] : [p.tenant]))).size

/** Tenancy kernel modes whose premise is a victim object owned by a tenant other than the prober's. */
const MODE_NEEDS_SECOND_TENANT: Readonly<Record<TenancyCanaryMode, boolean>> = {
  read: false,
  write: true,
  delete: true,
  secondary_fk_write: true,
}

/** The tenancy route that settles `read` (stays open on any topology). */
const TENANCY_READ_ORACLE = describeOracles().find(
  r => r.settlement === 'tenancy' && r.defaultMode === 'read',
)!.canonical

/**
 * `topology_incompatible_oracle` when a tenancy mode needing a second tenant runs on a < 2-tenant topology (the
 * settlement could never bind a cross-tenant probe); `read` (anonymous disclosure included) is never refused here.
 */
function topologyRejection(input: ProofScriptInput, tenantCount: number): ProveDiagnostic | null {
  const route = resolveOracleRoute(input.oracle)
  const mode = input.mode ?? route?.defaultMode ?? 'read'
  if (route?.settlement !== 'tenancy' || tenantCount >= 2) return null
  if (!Object.hasOwn(MODE_NEEDS_SECOND_TENANT, mode)) return null
  if (!MODE_NEEDS_SECOND_TENANT[mode as TenancyCanaryMode]) return null
  return {
    code: 'topology_incompatible_oracle',
    observed:
      `preflight: --prove ${input.oracle} (mode ${mode}) needs a victim object in a second tenant, but the run's ` +
      `personas span ${tenantCount} tenant(s); no request sent`,
    expected:
      'cross-tenant write / delete / secondary_fk_write proofs: personas in >= 2 distinct tenants',
    fix: [
      wrongOraclePivotOf(`a ${tenantCount}-tenant run cannot host a cross-tenant ${mode}`),
      `single-tenant disclosure still settles: kovo-run --prove ${TENANCY_READ_ORACLE} (anonymous probe)`,
      KOVO_RUN_USAGE_LINE,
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
    // Aliases route too (`resolveOracleRoute`), so a typo of an alias suggests that alias.
    const aliases = describeOracles().flatMap(r => r.aliases)
    const near = closestOf(input.oracle.trim(), [...oracles.listOracles(), ...aliases])
    const diagnostic: ProveDiagnostic = {
      code: 'oracle_not_routable',
      observed: `preflight: --prove ${JSON.stringify(input.oracle)} routes to no host settlement; no request sent`,
      expected: oracleNotRoutableHint(input.oracle),
      fix: [
        ...(near ? [`did you mean "${near.name}"? kovo-run --prove ${near.name}`] : []),
        KOVO_RUN_USAGE_LINE,
      ],
    }
    return { diagnostic, scriptError: false }
  }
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
  const topology = topologyRejection(input, oracles.tenantCount)
  if (topology) return { diagnostic: topology, scriptError: false }
  try {
    compileProveScript(input.script, LINT_FILENAME, false)
  } catch (err) {
    if (err instanceof SyntaxError)
      return { diagnostic: syntaxDiagnostic(input, err), scriptError: true }
    throw err
  }
  const { findings, facts } = scanScript(input.script)
  findings.push(...roleFindings(facts, oracleModeContractsOf(input.oracle, input.mode)))
  if (findings.length === 0) return null
  return { diagnostic: findingsDiagnostic(findings), scriptError: true }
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
  const route = resolveOracleRoute(input.oracle)
  if (route === null || modes.length === 0) {
    return {
      ready: true,
      lines: [
        `${input.oracle}: no registry role contract (kernel-family settlement); preflight passed`,
      ],
      expectedRoles: null,
    }
  }
  const { facts } = scanScript(input.script)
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
    ready: best.gaps === 0,
    lines: rows.map(r => r.line),
    expectedRoles: {
      settlement: route.settlement,
      required: [...best.m.requiredRoles],
      present: [...facts.roleTags],
      missing: best.roles.missing,
    },
  }
}
