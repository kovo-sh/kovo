/**
 * The single-pass script scan behind `prove-script-preflight.ts` (`layer: verify`): ONE `roundScriptSourceOf` parse
 * and ONE walk yield the `kovo` member / mint-kind / args-write findings, the literal facts the contract checklist
 * reads, and browser step sites, plus the script-text lint diagnostics built from them.
 */
import ts from 'typescript-v6'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { SDK_MINT_SPECS } from './oracle-spec-registry.ts'
import { isDomSnapshotStepLiteral } from './prove-browser.ts'
import { scriptLineOf } from './prove-explore.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import { MATRIX_FORM_HOST_ARMS } from './prove-matrix.ts'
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
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'

/** Own members of the frozen round `kovo` (`SDK_SURFACE_SPEC.members`, drift-guarded against a live round's keys). */
const KOVO_SANDBOX_MEMBERS: ReadonlySet<string> = new Set(Object.keys(SDK_SURFACE_SPEC.members))

/** The kinds `kovo.mint` accepts in a proof round (`SDK_MINT_SPECS`). */
const PROVE_MINT_KINDS: ReadonlySet<string> = new Set(Object.keys(SDK_MINT_SPECS))

export const LINT_FILENAME = 'kovo-prove-preflight.js'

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
export interface ScriptFacts {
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
export function scanScript(script: string): ScriptScan {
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
export function scriptTextFindings(scan: ScriptScan): LintFinding[] {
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

export function syntaxDiagnostic(input: ProofScriptInput, err: SyntaxError): ProveDiagnostic {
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
export function findingsDiagnostic(findings: readonly LintFinding[]): ProveDiagnostic {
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
