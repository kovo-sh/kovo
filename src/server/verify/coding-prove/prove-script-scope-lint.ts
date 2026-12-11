/**
 * Realm-scope + request-option lints of a `kovo` round script (`layer: verify`), shared by the `--prove` preflight
 * and the explore preflight (`prove-preflight-linter.ts`) so both modes refuse the same never-runnable text:
 *   - `undefinedGlobalFindings`: a name neither the script declares nor the round realm defines (`setTimeout`, a
 *     `ko.http` typo). The TypeScript checker resolves scopes over the script wrapped exactly like the round's async
 *     IIFE, against ambient declarations of every global name of a REAL `buildProveSandboxGlobals` realm (no
 *     hand-kept list), so a realm change re-derives the allowed set.
 *   - `requestOptionKeyFindings`: a literal option key of a `kovo.http` / `kovo.<verb>` request the runtime
 *     normalizer rejects (`KOVO_HTTP_OPTION_KEYS`, plus the `path` url alias and the one-object `persona` key).
 * Conservative: `typeof x`, references inside a `try` block, names the script assigns as sloppy-mode globals and
 * scripts with a `with` statement are never flagged; a script TypeScript cannot parse cleanly is skipped (V8 is the
 * compile authority), and computed / spread option keys are never guessed.
 */
import { createContext, Script } from 'node:vm'
import ts from 'typescript'
import { PROVE_SCRIPT_LINE_OFFSET } from './prove-explore.ts'
import { buildProveSandboxGlobals, KOVO_HTTP_OPTION_KEYS } from './prove-sandbox-api.ts'
import { ProveRoundClock } from './prove-realm-microtasks.ts'

/** One script-text finding (1-based line / column in the caller's script). */
export interface ScopeLintFinding {
  readonly code: 'sandbox_api_misuse' | 'preflight_undefined_global'
  readonly line: number
  readonly column: number
  readonly message: string
  readonly fix: string
}

/** Every own + inherited property name of the realm's global object, evaluated INSIDE the realm. */
const REALM_GLOBAL_NAMES_SOURCE =
  'const s = new Set(); for (let o = globalThis; o; o = Object.getPrototypeOf(o)) ' +
  'for (const n of Object.getOwnPropertyNames(o)) s.add(n); [...s]'

const realmGlobalNames = (realm: object): string[] => [
  ...(new Script(REALM_GLOBAL_NAMES_SOURCE).runInContext(realm) as string[]),
]

const IDENTIFIER_NAME_RE = /^[A-Za-z_$][\w$]*$/
const AMBIENT_FILENAME = 'kovo-round-globals.d.ts'
const SCRIPT_FILENAME = 'kovo-round-script.js'
/** Checker codes for an unresolved value name: `Cannot find name 'x'.` and its `Did you mean 'y'?` variant. */
const UNRESOLVED_NAME_CODES: ReadonlySet<number> = new Set([2304, 2552])

interface RoundRealmScope {
  /** `declare var <name>: any;` for every global the round realm defines. */
  readonly ambient: ts.SourceFile
  /** Round globals beyond ECMAScript intrinsics (`kovo`, the URL / text / binary shims), for the fix line. */
  readonly hostGlobals: readonly string[]
}

let roundRealmScope: RoundRealmScope | undefined

/** Derived once per process from a real round realm (an inert `kovo` / `console`: names only, never called). */
function roundRealmScopeOf(): RoundRealmScope {
  if (roundRealmScope !== undefined) return roundRealmScope
  const names = realmGlobalNames(
    buildProveSandboxGlobals(Object.freeze({}), Object.freeze({}), new ProveRoundClock()),
  )
  const intrinsic = new Set(realmGlobalNames(createContext(Object.create(null) as object)))
  const decls = names.filter(n => IDENTIFIER_NAME_RE.test(n)).map(n => `declare var ${n}: any;`)
  roundRealmScope = {
    ambient: ts.createSourceFile(AMBIENT_FILENAME, decls.join('\n'), ts.ScriptTarget.Latest, true),
    hostGlobals: names.filter(n => !intrinsic.has(n)),
  }
  return roundRealmScope
}

const COMPILER_OPTIONS: ts.CompilerOptions = {
  allowJs: true,
  checkJs: true,
  noLib: true,
  noResolve: true,
  types: [],
  target: ts.ScriptTarget.Latest,
}

/** Identifiers keyed by start offset, plus the names the script binds as sloppy-mode globals (`x = 1`). */
function identifierIndexOf(sf: ts.SourceFile): {
  readonly at: ReadonlyMap<number, ts.Identifier>
  readonly assigned: ReadonlySet<string>
  readonly dynamicScope: boolean
} {
  const at = new Map<number, ts.Identifier>()
  const assigned = new Set<string>()
  let dynamicScope = false
  const visit = (node: ts.Node): void => {
    if (ts.isWithStatement(node)) dynamicScope = true
    if (ts.isIdentifier(node)) at.set(node.getStart(sf), node)
    const target = ts.isBinaryExpression(node)
      ? node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        ? node.left
        : undefined
      : ts.isForInStatement(node) || ts.isForOfStatement(node)
        ? node.initializer
        : undefined
    if (target !== undefined && ts.isIdentifier(target)) assigned.add(target.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { at, assigned, dynamicScope }
}

/** Inside a `try` block: the script may be probing the sandbox on purpose (its catch handles the throw). */
function insideTryBlock(node: ts.Node): boolean {
  for (let n: ts.Node = node; n.parent !== undefined; n = n.parent) {
    if (ts.isTryStatement(n.parent) && n.parent.tryBlock === n) return true
  }
  return false
}

/** `typeof x` never throws; a `try`-wrapped reference may be a deliberate probe. */
const isGuardedReference = (id: ts.Identifier): boolean =>
  ts.isTypeOfExpression(id.parent) || insideTryBlock(id)

/**
 * Every unguarded reference to a name neither declared by the script nor defined by the round realm: the round
 * would throw a `ReferenceError` there. `[]` when the wrapped script does not parse cleanly or uses `with`.
 */
export function undefinedGlobalFindings(script: string): ScopeLintFinding[] {
  if (script.trim().length === 0) return []
  const realm = roundRealmScopeOf()
  const text = `(async () => {\n${script}\n})()`
  const sf = ts.createSourceFile(
    SCRIPT_FILENAME,
    text,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )
  const files = new Map([
    [SCRIPT_FILENAME, sf],
    [AMBIENT_FILENAME, realm.ambient],
  ])
  const host: ts.CompilerHost = {
    getSourceFile: name => files.get(name),
    getDefaultLibFileName: () => AMBIENT_FILENAME,
    writeFile: () => undefined,
    getCurrentDirectory: () => '/',
    getCanonicalFileName: name => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: name => files.has(name),
    readFile: () => undefined,
  }
  const program = ts.createProgram([SCRIPT_FILENAME, AMBIENT_FILENAME], COMPILER_OPTIONS, host)
  if (program.getSyntacticDiagnostics(sf).length > 0) return []
  const index = identifierIndexOf(sf)
  if (index.dynamicScope) return []
  const fix =
    'declare it in the script (const / let / function) or use a round global: the realm defines only ' +
    `ECMAScript built-ins plus ${realm.hostGlobals.join(', ')}`
  return program.getSemanticDiagnostics(sf).flatMap(d => {
    const id = d.start === undefined ? undefined : index.at.get(d.start)
    if (!UNRESOLVED_NAME_CODES.has(d.code) || id === undefined) return []
    if (index.assigned.has(id.text) || isGuardedReference(id)) return []
    const pos = sf.getLineAndCharacterOfPosition(d.start!)
    return [
      {
        code: 'preflight_undefined_global' as const,
        line: pos.line + 1 - PROVE_SCRIPT_LINE_OFFSET,
        column: pos.character + 1,
        message: `${unresolvedText(d)}: the round would throw ReferenceError`,
        fix,
      },
    ]
  })
}

const unresolvedText = (d: ts.Diagnostic): string =>
  ts.flattenDiagnosticMessageText(d.messageText, ' ').replace(/\.$/, '')

const REQUEST_ALIAS_KEYS: readonly string[] = ['path']
const OBJECT_FORM_KEYS: readonly string[] = ['persona']

/**
 * Literal unknown option keys of one `kovo.http` / `kovo.<verb>` request call, in the normalizer's call shapes:
 * `(persona, url, opts)`, `(persona, { url, ...opts })` and `({ persona, url, ...opts })`. A call inside a `try`
 * block is never flagged (its misuse stays catchable at runtime).
 */
export function requestOptionKeyFindings(
  sf: ts.SourceFile,
  call: ts.CallExpression,
  member: string,
): ScopeLintFinding[] {
  const [first, second, third] = call.arguments
  const objectForm = call.arguments.length === 1 && first !== undefined
  const opts = third ?? (objectForm ? first : second)
  const obj = opts === undefined ? undefined : skipParens(opts)
  if (obj === undefined || !ts.isObjectLiteralExpression(obj) || insideTryBlock(call)) return []
  const allowed = new Set([
    ...KOVO_HTTP_OPTION_KEYS,
    ...REQUEST_ALIAS_KEYS,
    ...(objectForm ? OBJECT_FORM_KEYS : []),
  ])
  return obj.properties.flatMap(prop => {
    if (ts.isSpreadAssignment(prop) || prop.name === undefined) return []
    const key =
      ts.isIdentifier(prop.name) || ts.isStringLiteralLike(prop.name) ? prop.name.text : null
    if (key === null || allowed.has(key)) return []
    const pos = sf.getLineAndCharacterOfPosition(prop.name.getStart(sf))
    return [
      {
        code: 'sandbox_api_misuse' as const,
        line: pos.line + 1,
        column: pos.character + 1,
        message: `kovo.${member} option key '${key}' is unknown (the round would throw sandbox_api_misuse)`,
        fix: `kovo.${member} options take only: ${[...allowed].join(', ')}`,
      },
    ]
  })
}

const skipParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? skipParens(e.expression) : e
