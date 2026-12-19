/**
 * Single-pass static preflight of `--prove` and explore scripts (`layer: verify`): runs before Round 1 opens a
 * sandbox, a broker session or a route-family lease, so an unambiguous mistake costs one cheap `ProveDiagnostic`
 * instead of two rounds. The script is parsed ONCE as the round wraps it (`roundScriptSourceOf`, memoized per
 * script) and walked ONCE; the realm-scope checker (`ts.createProgram`) reads that same source file.
 * It rejects ONLY what can never run or settle:
 *   - call shape: an `--oracle` no host settlement routes (`routesOracle`), an oracle / mode the run cannot settle
 *     (capability status), an explicit `--mode` outside the route's closed mode set, non-object `--args`;
 *   - topology: a tenancy write / delete / secondary-FK / derived-copy mode on a run with no victim principal
 *     (< 2 tenants and no same-tenant peer pair); tenancy `read` always passes (anonymous probes);
 *   - script text: a script V8 cannot compile (the rounds' exact compile path), a non-optional use of a `kovo.<member>`
 *     the frozen sandbox API does not have, a literal `kovo.mint('<kind>')` the host does not mint, a write to the
 *     frozen `kovo.args`, an unguarded name the round realm does not define and a literal request option key the
 *     runtime normalizer rejects (`prove-script-scope-lint.ts`), and (proof rounds only) a literal browser
 *     `domSnapshot` step (`prove-browser.ts`).
 * Dynamic scripts always pass: computed members (`kovo[x]`), optional chains (`kovo.x?.()`), non-literal mint kinds
 * or role tags, and scripts that declare or reassign their own `kovo` binding are never linted. Role tags are never
 * rejected here: the settlement names any missing arm.
 *
 * `proofContractChecklist` is the `dryRun` view of the same scan: the (oracle, mode) registry contract's roles, host
 * mints and params against what the script provably carries, plus the two closed facts that make a call
 * unsettleable whatever its arms: a composite-only family (`scriptSettleableGaps`) and a `revocationKind` (`--args` /
 * literal `kovo.bind` param) outside the kernel's closed `REVOCATION_KINDS`. It never predicts a kernel verdict.
 */
import ts from 'typescript-v6'
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import { isRevocationKind, REVOCATION_KINDS } from '../../kernel/oracles/temporal-revocation.ts'
import type {
  ProofScriptExpectedRoles,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import { premiseMintAlternatives, SDK_MINT_SPECS, v8FamilySpecOf } from './oracle-spec-registry.ts'
import { domSnapshotStepDiagnostic, isDomSnapshotStepLiteral } from './prove-browser.ts'
import { compileProveScript, type ProveExploreOutcome, scriptLineOf } from './prove-explore.ts'
import {
  describeOracles,
  explicitModesOf,
  type OracleCapabilityStatus,
  oracleModeContractsOf,
  oracleNotRoutableHint,
  resolveOracleRoute,
  roleTagsWithSynonyms,
} from './prove-oracle-routing.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import { autoArmerPreflightLines } from './auto-armer/preflight.ts'
import type { ArmerCounterSink } from './auto-armer/types.ts'
import { MATRIX_FORM_HOST_ARMS } from './prove-matrix.ts'
import { proofRedirectFindings } from './prove-preflight-contracts.ts'
import { typedMintCallOf } from './prove-mint-namespace-scan.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import { kovoMintUsage } from './prove-sandbox-api.ts'
import {
  roundScriptSourceOf,
  type ScopeLintFinding,
  scriptPositionOf,
  sdkCallShapeFindings,
  undefinedGlobalFindings,
} from './prove-script-scope-lint.ts'
import { wrongOraclePivotOf } from './prove-wire-diff.ts'
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'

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
const ASYNC_KOVO_MEMBERS: ReadonlySet<string> = new Set(['http', 'ws', 'fetchPageBundles'])

/** `kovo.bind` slot keys whose role tag differs from the key (the rest tag their own name). */
const BIND_ARRAY_SLOT_TAGS: ReadonlyMap<string, string> = new Map([['controls', 'control']])
const BIND_PARAMS_KEY = 'params'

const skipParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? skipParens(e.expression) : e
const isKovoIdent = (n: ts.Node): n is ts.Identifier => ts.isIdentifier(n) && n.text === 'kovo'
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

/** `kovo` resolves to something else when the script declares or assigns its own binding of that name. */
function rebindsKovo(id: ts.Identifier): boolean {
  const p = id.parent
  const declares =
    (ts.isVariableDeclaration(p) ||
      ts.isParameter(p) ||
      ts.isBindingElement(p) ||
      ts.isFunctionDeclaration(p) ||
      ts.isFunctionExpression(p) ||
      ts.isClassDeclaration(p) ||
      ts.isClassExpression(p)) &&
    p.name === id
  const assigns = ts.isBinaryExpression(p) && p.left === id
  // `({ kovo } = value)`: a destructuring assignment target.
  const pattern = ts.isShorthandPropertyAssignment(p) ? p.parent.parent : undefined
  const destructures =
    pattern !== undefined && ts.isBinaryExpression(pattern) && pattern.left === p.parent
  return declares || assigns || destructures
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

/** What a script provably carries: literal role tags / mint kinds / bind params, and where it goes dynamic. */
interface ScriptFacts {
  readonly roleTags: Set<string>
  readonly mintKinds: Set<string>
  readonly paramKeys: Set<string>
  /** String-literal values of literal `kovo.bind({ params: { <key>: '<value>' } })` entries, per key. */
  readonly paramLiterals: Map<string, string[]>
  rolesDynamic: boolean
  mintsDynamic: boolean
  paramsDynamic: boolean
  /** A literal `kovo.matrix(spec)` / helper (`kovo.seed`) call credited its host roles. */
  hostArmsInferred: boolean
  /** The script may declare a `kovo.chain()` (a `kovo.chain` read, or `kovo` dynamic): host composite settlement. */
  declaresChain: boolean
}

/** No literal fact yet; `dynamic` = every fact unknowable (a script that rebinds `kovo`). */
const emptyFacts = (dynamic: boolean): ScriptFacts => ({
  roleTags: new Set(),
  mintKinds: new Set(),
  paramKeys: new Set(),
  paramLiterals: new Map(),
  rolesDynamic: dynamic,
  mintsDynamic: dynamic,
  paramsDynamic: dynamic,
  hostArmsInferred: false,
  declaresChain: dynamic,
})

/** Host-tagged hops of the helper members (`prove-role-builder.ts`). */
const HELPER_HOST_ARMS: Readonly<
  Record<string, { readonly roles: readonly string[]; readonly mints: readonly ProveMintKind[] }>
> = {
  seed: { roles: ['victimSetup'], mints: ['victimCanary'] },
}

/** The literal own properties of an object literal, or `null` when any is spread / computed (dynamic). */
function literalPropsOf(
  obj: ts.ObjectLiteralExpression,
): ReadonlyMap<string, ts.Expression> | null {
  const props = new Map<string, ts.Expression>()
  for (const p of obj.properties) {
    const name = ts.isPropertyAssignment(p) ? propNameOf(p.name) : null
    if (!ts.isPropertyAssignment(p) || name === null) return null
    props.set(name, skipParens(p.initializer))
  }
  return props
}

/** The `control` of a literal matrix spec: `[]` (anonymous / none / absent), `['control']` ({ persona }), else `null`. */
function matrixControlRoles(control: ts.Expression | undefined): readonly string[] | null {
  if (control === undefined) return []
  if (ts.isStringLiteralLike(control) && ['anonymous', 'none'].includes(control.text)) return []
  if (!ts.isObjectLiteralExpression(control)) return null
  return literalPropsOf(control)?.has('persona') === true ? ['control'] : null
}

/**
 * Credit a literal `kovo.matrix(spec)` with the role tags + host mints its form sends (`MATRIX_FORM_HOST_ARMS`). A
 * non-literal spec, `mode` or `control` (or a mode-less `create` spec) turns the facts dynamic (unknown, never missing). A planted read's victim value is a planted seed
 * marker, a run fact: its mints stay unknown.
 */
function noteMatrixCall(call: ts.CallExpression, facts: ScriptFacts): void {
  if (call.arguments.length !== 1) return
  const spec = skipParens(call.arguments[0]!)
  const props = ts.isObjectLiteralExpression(spec) ? literalPropsOf(spec) : null
  const mode = props?.get('mode')
  // A mode-less `create` spec gets its mode from the host's custody inference (a decoded read / `{{mutationCanary}}`
  // template), which the preflight does not replicate: its facts stay dynamic (unknown, never missing).
  const form =
    mode === undefined
      ? props?.has('create') === true
        ? undefined
        : 'planted_read'
      : ts.isStringLiteralLike(mode)
        ? mode.text
        : undefined
  const arms =
    form !== undefined && Object.hasOwn(MATRIX_FORM_HOST_ARMS, form)
      ? MATRIX_FORM_HOST_ARMS[form as keyof typeof MATRIX_FORM_HOST_ARMS]
      : undefined
  const controlRoles = props === null ? null : matrixControlRoles(props.get('control'))
  if (props === null || arms === undefined || controlRoles === null) {
    facts.rolesDynamic = facts.mintsDynamic = true
    return
  }
  for (const r of [...arms.roles, ...controlRoles]) facts.roleTags.add(r)
  for (const m of arms.mints) facts.mintKinds.add(m)
  if (form === 'planted_read') facts.mintsDynamic = true
  facts.hostArmsInferred = true
}

/** Credit a helper member call with its host-tagged roles + host mints (`HELPER_HOST_ARMS`). */
function noteHelperCall(member: string, facts: ScriptFacts): void {
  const arms = HELPER_HOST_ARMS[member]
  if (arms === undefined) return
  for (const r of arms.roles) facts.roleTags.add(r)
  for (const m of arms.mints) facts.mintKinds.add(m)
  facts.hostArmsInferred = true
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

/** Record one literal `params` entry of a `kovo.bind` call (its key, and its value when a string literal). */
function noteBindParam(p: ts.ObjectLiteralElementLike, facts: ScriptFacts): void {
  const name = ts.isSpreadAssignment(p) || p.name === undefined ? null : propNameOf(p.name)
  if (name === null) {
    facts.paramsDynamic = true
    return
  }
  facts.paramKeys.add(name)
  const value = ts.isPropertyAssignment(p) ? skipParens(p.initializer) : undefined
  if (value !== undefined && ts.isStringLiteralLike(value))
    facts.paramLiterals.set(name, [...(facts.paramLiterals.get(name) ?? []), value.text])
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
    else for (const p of params.properties) noteBindParam(p, facts)
  }
}

function argsWriteFinding(sf: ts.SourceFile, node: ts.Node, key: string): LintFinding {
  const target = key === '' ? 'kovo.args' : `kovo.args.${key}`
  const k = key === '' ? 'key' : key
  return {
    code: 'preflight_readonly_args_write',
    ...scriptPositionOf(sf, node.getStart(sf)),
    message: `${target} is written, but kovo.args is the frozen --args of the run`,
    fix:
      `kovo.args is read-only: set settlement params with --args '{"${k}": ...}' or ` +
      `kovo.bind({ params: { ${k}: ... } }), and keep script-local values in a const`,
  }
}

function memberFinding(sf: ts.SourceFile, access: ts.PropertyAccessExpression): LintFinding {
  const fix =
    "send requests with user.fetch(url, { method, ... }) or kovo.http(persona, 'METHOD /path', opts?)"
  return {
    code: 'sandbox_api_misuse',
    ...scriptPositionOf(sf, access.name.getStart(sf)),
    message: `kovo.${access.name.text} is not a kovo member`,
    fix: `${fix} (members: ${[...KOVO_SANDBOX_MEMBERS].join(', ')})`,
  }
}

function mintFinding(sf: ts.SourceFile, kindArg: ts.StringLiteralLike): LintFinding {
  return {
    code: 'sandbox_api_misuse',
    ...scriptPositionOf(sf, kindArg.getStart(sf)),
    message: `kovo.mint(${JSON.stringify(kindArg.text)}) is not a host mint kind`,
    fix: kovoMintUsage(PROVE_MINT_KINDS),
  }
}

/** Everything the single pass reads off one script: its shared source file, `kovo` findings, facts, browser steps. */
interface ScriptScan {
  readonly script: string
  /** The one `roundScriptSourceOf` parse every lint (and the realm-scope checker) reads. */
  readonly sf: ts.SourceFile
  /** `kovo` member / mint-kind / args-write / request-option findings (`[]` when the script rebinds `kovo`). */
  readonly kovoFindings: readonly LintFinding[]
  /** The script declares or reassigns its own `kovo`: no `kovo` call is linted. */
  readonly rebinds: boolean
  readonly facts: ScriptFacts
  /** 1-based script lines of literal browser `domSnapshot` steps (refused in proof rounds only). */
  readonly domSnapshotLines: readonly number[]
}

/** Single-slot memo: a call's preflight and its `--dry-run` checklist read the same script back to back. */
let lastScan: ScriptScan | undefined

/**
 * ONE parse and ONE walk of the script: `kovo` findings, the literal facts the contract checklist reads, and browser
 * step sites. A script that rebinds `kovo` yields no `kovo` findings and fully dynamic facts; `kovo` handed around as
 * a value (`f(kovo)`, `kovo[x]`) makes every fact dynamic.
 */
function scanScript(script: string): ScriptScan {
  if (lastScan?.script === script) return lastScan
  const sf = roundScriptSourceOf(script)
  const facts = emptyFacts(false)
  const findings: LintFinding[] = []
  const domSnapshotLines: number[] = []
  let rebinds = false
  const visit = (node: ts.Node): void => {
    if (isDomSnapshotStepLiteral(node))
      domSnapshotLines.push(scriptPositionOf(sf, node.getStart(sf)).line)
    if (isKovoIdent(node) && rebindsKovo(node)) rebinds = true
    if (isKovoIdent(node) && kovoEscapes(node))
      facts.rolesDynamic = facts.mintsDynamic = facts.paramsDynamic = facts.declaresChain = true
    if (isKovoMember(node)) {
      if (!KOVO_SANDBOX_MEMBERS.has(node.name.text) && isHardUse(node))
        findings.push(memberFinding(sf, node))
      const call = node.parent
      const called = ts.isCallExpression(call) && call.expression === node
      const kind = called ? call.arguments[0] : undefined
      const typedMint = node.name.text === 'mint' ? typedMintCallOf(node) : null
      if (typedMint !== null) {
        if (typedMint.kind === 'typed') facts.mintKinds.add(typedMint.mint)
        else facts.mintsDynamic = true
      } else if (node.name.text === 'mint') {
        if (kind && ts.isStringLiteralLike(kind)) {
          facts.mintKinds.add(kind.text)
          if (!PROVE_MINT_KINDS.has(kind.text)) findings.push(mintFinding(sf, kind))
        } else facts.mintsDynamic = true
      }
      if (called && node.name.text === 'bind') noteBindCall(call, facts)
      if (called && node.name.text === 'matrix') noteMatrixCall(call, facts)
      if (called && Object.hasOwn(HELPER_HOST_ARMS, node.name.text))
        noteHelperCall(node.name.text, facts)
      if (node.name.text === 'chain') facts.declaresChain = true
    }
    const written = argsWriteOf(node)
    if (written !== null) findings.push(argsWriteFinding(sf, node, written))
    if (ts.isCallExpression(node)) {
      const opts = isAsyncKovoCall(node) ? requestOptionsOf(node) : undefined
      if (opts !== undefined) noteRequestRole(opts, facts)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  lastScan = rebinds
    ? { script, sf, kovoFindings: [], rebinds, facts: emptyFacts(true), domSnapshotLines }
    : {
        script,
        sf,
        rebinds,
        kovoFindings: findings,
        facts,
        domSnapshotLines,
      }
  return lastScan
}

/** The script-text lints (single-pass `kovo` scan + realm scope over the same source file) of a compiling script. */
function scriptTextFindings(scan: ScriptScan): LintFinding[] {
  if (scan.script.trim().length === 0) return []
  const listed = new Set(scan.kovoFindings.map(f => `${f.line}:${f.column}`))
  const shape = scan.rebinds
    ? []
    : sdkCallShapeFindings(scan.sf).filter(f => !listed.has(`${f.line}:${f.column}`))
  return [...scan.kovoFindings, ...shape, ...undefinedGlobalFindings(scan.sf)]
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
    ...(line !== undefined && column !== undefined ? { errorColumn: column } : {}),
  }
}

/**
 * Every site of the script-text lints in one diagnostic: the highest-precedence code present names it (a
 * `sandbox_api_misuse` is the same error the round would raise at runtime), and every finding is listed.
 */
function findingsDiagnostic(findings: readonly LintFinding[]): ProveDiagnostic {
  const code = LINT_CODES.find(c => findings.some(f => f.code === c))!
  const sorted = [...findings].sort((a, b) => a.line - b.line || a.column - b.column)
  const first = sorted.find(f => f.code === code)!
  return {
    code,
    observed: `preflight: ${sorted.map(f => `${f.message} (line ${f.line}:${f.column})`).join('; ')}; no request sent`,
    expected: LINT_EXPECTED[code],
    fix: [...new Set(sorted.map(f => `line ${f.line}: ${f.fix}`))],
    errorLine: first.line,
    errorColumn: first.column,
  }
}

/** A pre-flight rejection: the diagnostic, and whether it faults the script text (vs the call's oracle / args). */
export interface ProvePreflightRejection {
  readonly diagnostic: ProveDiagnostic
  readonly scriptError: boolean
}

/** Machine code of a preflight refusal for an oracle the host cannot settle on this run (no request sent). */
export const ORACLE_CAPABILITY_UNAVAILABLE = 'oracle_capability_unavailable'

/** Host-side oracle + run-topology facts the preflight needs (`CodingProveHost.routesOracle` / capability status). */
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
      'personas of one tenant at the same non-elevated role rank (<= member) for a horizontal peer proof, or the ' +
      'same mid-tier role below admin (editor / editor) with a same-object denial witness',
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

/** The call-shape refusal (routability, capability, mode, `--args` shape, topology) of a `--prove` call, if any. */
function callShapeRejection(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProveDiagnostic | null {
  if (!oracles.routesOracle(input.oracle)) {
    return {
      code: 'oracle_not_routable',
      observed: `preflight: --prove ${JSON.stringify(input.oracle)} routes to no host settlement; no request sent`,
      expected: oracleNotRoutableHint(input.oracle),
      fix: [KOVO_RUN_USAGE_LINE],
    }
  }
  const capability = oracles.oracleCapabilityStatus(input.oracle, input.mode)
  if (!capability.available) {
    const call = input.mode === undefined ? input.oracle : `${input.oracle} (mode ${input.mode})`
    return {
      code: ORACLE_CAPABILITY_UNAVAILABLE,
      observed: `preflight: --prove ${call} cannot settle on this run (${capability.reason}); no request sent`,
      expected:
        'an oracle listOracles() advertises, in a mode this host can settle (capabilities are per mode)',
      fix: [
        `do not retry ${call} on this run: pick another oracle from listOracles() or another mode`,
        KOVO_RUN_USAGE_LINE,
      ],
    }
  }
  const unregisteredMode = unregisteredModeRejection(input)
  if (unregisteredMode) return unregisteredMode
  const args: unknown = input.args
  if (args !== undefined && (args === null || typeof args !== 'object' || Array.isArray(args))) {
    return {
      code: 'invalid_args',
      observed: `preflight: args is ${Array.isArray(args) ? 'an array' : args === null ? 'null' : typeof args}`,
      expected: 'args: a plain JSON object (read in the script as kovo.args.<key>)',
      fix: ['pass args as { key: value } or omit them', KOVO_RUN_USAGE_LINE],
    }
  }
  return topologyRejection(input, oracles)
}

/**
 * Static pre-flight of a `--prove` call; `null` when nothing is unambiguously wrong. Never touches the target,
 * the broker, the mint oracle or a route-family lease (the caller has validated `oracle` / `script` are strings).
 */
export function lintProofScriptBeforeRun(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProvePreflightRejection | null {
  const callShape = callShapeRejection(input, oracles)
  if (callShape) return { diagnostic: callShape, scriptError: false }
  try {
    compileProveScript(input.script, LINT_FILENAME, false)
  } catch (err) {
    if (err instanceof SyntaxError)
      return { diagnostic: syntaxDiagnostic(input, err), scriptError: true }
    throw err
  }
  const scan = scanScript(input.script)
  const compositeOnly = compositeOnlyRejection(input, scan.facts)
  if (compositeOnly) return { diagnostic: compositeOnly, scriptError: false }
  // Proof-round-only contracts (`followRedirects: true`) ride the same one-diagnostic refusal, before Round 1.
  const roundOnly = scan.rebinds ? [] : proofRedirectFindings(scan.sf)
  const findings = [...scriptTextFindings(scan), ...roundOnly]
  if (findings.length > 0) return { diagnostic: findingsDiagnostic(findings), scriptError: true }
  // A proof round binds no browser scratch dir: a literal domSnapshot step could only fail after Round 1 opened.
  const browserStep = domSnapshotStepDiagnostic(scan.domSnapshotLines)
  return browserStep === null ? null : { diagnostic: browserStep, scriptError: true }
}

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
  const findings = scriptTextFindings(scanScript(script))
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

/**
 * Kernel v8 families with no script-mode settlement: `evaluateV8OracleFamily` denies them for every single-hop input;
 * only a verified >= 2-hop composite receipt can confirm them. A `kovo.chain()` round never lifts it: the host chain
 * settlement assembles an all-`http`-surface receipt, never >= 2 host-evidenced distinct surfaces.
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
    '(kovo-run --help lists them; kovo-run --oracle <oracle> --help prints its roles + recipe).'
  )
}

/**
 * `oracle_requires_composite_dag`: a composite-only family (`--prove`, or the `--mode` of a v8 family) on a script that
 * provably declares no `kovo.chain()`. No host composite can then exist, so the kernel rejects the round whatever its
 * arms; refuse before any request. A script that may declare a chain still runs (host chain settlement reads it).
 */
function compositeOnlyRejection(
  input: ProofScriptInput,
  facts: ScriptFacts,
): ProveDiagnostic | null {
  if (facts.declaresChain) return null
  const viaMode = v8FamilySpecOf(input.oracle) !== null && isCompositeOnly(input.mode)
  const via = isCompositeOnly(input.oracle) ? '--prove' : viaMode ? '--mode' : null
  if (via === null) return null
  const family = (via === '--prove' ? input.oracle : (input.mode ?? '')).trim().toLowerCase()
  return {
    code: 'oracle_requires_composite_dag',
    observed: `preflight: ${via} ${family} is composite-only and the script declares no kovo.chain(); no request sent`,
    expected: compositeOnlyGap(family, via),
    fix: [
      "prove the terminal hop's own impact with that surface's oracle",
      'kovo-run --help lists the oracles; kovo-run --oracle <oracle> --help prints its roles + recipe',
    ],
  }
}

/** `temporal_revocation` `revocationKind` values (`--args` + literal `kovo.bind` params) outside `REVOCATION_KINDS`. */
function unknownRevocationKindGap(input: ProofScriptInput, facts: ScriptFacts): string | null {
  if (v8FamilySpecOf(input.oracle)?.canonicalName !== 'temporal_revocation') return null
  const fromArgs: unknown[] = Object.hasOwn(input.args ?? {}, 'revocationKind')
    ? [input.args!['revocationKind']]
    : []
  const kinds = [...fromArgs, ...(facts.paramLiterals.get('revocationKind') ?? [])]
  const bad = kinds.filter(k => !isRevocationKind(typeof k === 'string' ? k.trim() : k))
  if (bad.length === 0) return null
  return (
    `settlement gap: unknown_revocation_kind — revocationKind ${bad.map(k => JSON.stringify(k)).join(', ')} is ` +
    `not a kind the kernel settles (fail closed). Fix: revocationKind one of ${REVOCATION_KINDS.join(' | ')}.`
  )
}

/** A v8 family call the registry cannot check: zero mode rows, or an explicit `--mode` naming none of them. */
function uncheckableModeGap(
  family: string,
  mode: string | undefined,
  modes: readonly string[],
): string {
  if (modes.length === 0) {
    return (
      `settlement gap: ${family} registers no mode row, so the dry run cannot check its kernel role fields and ` +
      `refuses dry_run_ready (fail closed). Fix: prove the impact with an oracle that lists a mode contract ` +
      '(kovo-run --help lists them), or run the real round and read its kernel verdict.'
    )
  }
  return (
    `settlement gap: --mode ${JSON.stringify(mode)} is not a registered ${family} mode, so settlement would not ` +
    `forward it to the kernel (fail closed). Fix: --mode one of ${modes.join(' | ')} (or omit --mode); ` +
    `kovo-run --oracle ${family} --help prints each mode's recipe.`
  )
}

/**
 * Closed facts that make a script call unsettleable whatever arms it carries (`[]` = none): a `revocationKind`
 * outside the kernel's closed enum, a composite-only family named as `--prove` or as the `--mode` of a v8 family,
 * or a v8 family call whose `--mode` names none of its registry rows (zero rows included).
 */
function scriptSettleableGaps(input: ProofScriptInput, facts: ScriptFacts): readonly string[] {
  const kindGap = unknownRevocationKindGap(input, facts)
  if (kindGap !== null) return [kindGap]
  if (isCompositeOnly(input.oracle)) return [compositeOnlyGap(input.oracle, '--prove')]
  const spec = v8FamilySpecOf(input.oracle)
  if (spec === null) return []
  if (isCompositeOnly(input.mode)) return [compositeOnlyGap(input.mode, '--mode')]
  const modes = spec.modes.map(m => m.mode)
  const named = input.mode === undefined || modes.includes(input.mode)
  return modes.length > 0 && named
    ? []
    : [uncheckableModeGap(spec.canonicalName, input.mode, modes)]
}

/** The `dryRun` contract view of a preflighted call (`ready` = no contract item provably missing). */
export interface ProofContractChecklist {
  readonly ready: boolean
  /** One line per registry mode contract: roles / host mints / params as ok, missing or unknown (dynamic). */
  readonly lines: readonly string[]
  /** The closest mode's roles (`null` when no route contract applies). */
  readonly expectedRoles: ProofScriptExpectedRoles | null
  /** A literal `kovo.matrix` / `kovo.seed` call was credited its host-sent roles (telemetry). */
  readonly hostArmsInferred: boolean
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
 * no request, no mint; reads the same memoized scan the preflight just ran. The host auto-armer lines (resolved plan +
 * auto-brokered arms) resolve through the live plan resolver, counted on `onCounter`.
 */
export function proofContractChecklist(
  input: ProofScriptInput,
  onCounter: ArmerCounterSink,
): ProofContractChecklist {
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  const settlement =
    resolveOracleRoute(input.oracle)?.settlement ??
    (v8FamilySpecOf(input.oracle) === null ? null : 'v8_family')
  const { facts } = scanScript(input.script)
  const { hostArmsInferred } = facts
  const settlementGaps = scriptSettleableGaps(input, facts)
  // Fail closed: a call with no registry mode contract (zero rows / unregistered mode) is never dry_run_ready.
  if (settlement === null || modes.length === 0) {
    const lines =
      settlementGaps.length > 0
        ? settlementGaps
        : [
            `${input.oracle}: no registry mode contract to check; refusing dry_run_ready (fail closed)`,
          ]
    return { ready: false, lines, expectedRoles: null, hostArmsInferred }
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
    lines: [
      ...settlementGaps,
      ...rows.map(r => r.line),
      ...autoArmerPreflightLines(input, onCounter),
    ],
    expectedRoles: {
      settlement,
      required: [...best.m.requiredRoles],
      present: [...facts.roleTags],
      missing: best.roles.missing,
    },
    hostArmsInferred,
  }
}
