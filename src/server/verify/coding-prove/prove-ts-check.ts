/**
 * The check behind the `--prove` SDK-surface preflight (`layer: verify`), run on the preflight's worker thread
 * (`prove-ts-preflight-worker.ts`; `prove-ts-preflight.ts` caches the verdicts): ONE `tsc --strict` pass of a proof
 * script, wrapped like the round's async IIFE, against the generated `kovo.d.ts` (`renderKovoSdkBaseDts()` plus the
 * run's own persona ids, `sdk-persona-ids.ts`), the ES2022 lib and the
 * realm-exact global declaration (`prove-realm-dts.ts`: the values the sandbox really exposes, never all of the DOM).
 * It hard-refuses ONLY what the compiler proves, resolved through the compiler's own symbols (never a name match):
 *   - an unguarded member no SDK type of the receiver declares (TS2339 / TS2551: `kovo.htttp`, `res.data`,
 *     `owner?.fetchh`); a `typeof` / optional-chain feature probe (`typeof kovo.x`, `kovo.x?.()`) can never throw, and a
 *     member some constituent of an un-narrowed union has is a real read, so both stay warnings;
 *   - an unknown key of an object literal an SDK type describes (TS2353: `user.fetch(url, { role })`; TS2561 when it is a
 *     near spelling of a declared key: `page.goto(url, { timeoutMs })`; TS2769 for the overloaded `kovo.control`);
 *   - a string literal an SDK call does not take (TS2345 / TS2559 / TS2769: an unknown persona id or mint kind);
 *   - a call of an SDK-declared function missing an argument every declared signature requires (TS2554 / TS2555 /
 *     TS2575, `kovo.mint()`);
 *   - a call / `new` rooted at a name the realm does not define (`setInterval(...)`, `new AbortController()`,
 *     `performance.now()`) on a path every round run takes (`failsRound`): V8 throws a `ReferenceError` there that
 *     fails the round. A name the script probes (`typeof x`, `x?.()`, `globalThis.x`) or assigns itself, and a call
 *     that may never run (a branch, an uncalled function, a callback) or whose throw a `catch` / `.catch()` absorbs,
 *     stays a warning;
 *   - a second `kovo.probe`, a second unnamed `kovo.control`, or an unnamed control after the probe that every round
 *     would refuse at run time (`prove-ts-phase-shape-lint.ts`).
 * An excess argument, or a non-literal argument of the wrong type, is advisory: the checking callees refuse those at run
 * time with their own structured `sandbox_api_misuse` usage line.
 * Every other strict diagnostic (strictNullChecks, implicit any, a lib-typed mismatch) is a non-blocking advisory
 * warning: incidental TS strictness never kills a runnable script.
 * Only the script file's own diagnostics are read; the lib files, the SDK and the realm declaration are fixed for the
 * process and parsed once (`openPreflightHost`; none of them carries a persona), and the previous program is handed to
 * `ts.createProgram`, so each call re-checks one small file.
 */
import { dirname, join } from 'node:path'
import type ts from 'typescript-v6'
import { compiler } from './ts-compiler.ts'
import { renderProveRealmDts } from './prove-realm-dts.ts'
import { deniedPageMethodMessage, pagePolicyKeyOf } from './prove-page-policy.ts'
import { CONTROL_OPTIONS_HINT, PROVE_RESULT_HINT } from './prove-sdk-misuse-hints.ts'
import { phaseShapeErrorsOf } from './prove-ts-phase-shape-lint.ts'
import type { ScriptPoint } from './prove-ts-typecheck.ts'
import { expressionSourceOf } from './prove-round-source.ts'
import { type KovoPersonaBinding, personaIdDeclaration } from './sdk-persona-ids.ts'

/** One script-file diagnostic at its 1-based script position (the script as written, not the IIFE wrapper). */
export interface TsPreflightFinding {
  readonly at: ScriptPoint
  /** The TypeScript diagnostic code (`2339`, `7006`, ...); `PHASE_SHAPE_CODE` for a `phase_shape` refusal. */
  readonly code: number
  readonly message: string
}

/** The `code` of a phase-shape refusal: no TypeScript diagnostic stands behind it. */
const PHASE_SHAPE_CODE = 0

/**
 * A refused finding: `kovo.d.ts` misuse, phase blocks in an order every round refuses, or a call rooted at `name`, which
 * the proof realm does not define.
 */
export type TsPreflightHardError = TsPreflightFinding &
  (
    | { readonly kind: 'sdk_misuse' }
    | { readonly kind: 'phase_shape' }
    | { readonly kind: 'undefined_global'; readonly name: string }
  )

/**
 * The preflight verdict: `ok: false` carries at least one hard error (the only refusals); `warnings` are every other
 * strict diagnostic, never a refusal.
 */
export type TsPreflightResult =
  | {
      readonly ok: true
      readonly hardErrors: readonly []
      readonly warnings: readonly TsPreflightFinding[]
    }
  | {
      readonly ok: false
      readonly hardErrors: readonly [TsPreflightHardError, ...TsPreflightHardError[]]
      readonly warnings: readonly TsPreflightFinding[]
    }

const SDK_FILE = '/kovo.d.ts'
const REALM_FILE = '/kovo-realm.d.ts'
/** The run's `KovoPersonaId`, apart from `SDK_FILE` so the cached SDK and realm files are shared by every run. */
const PERSONA_FILE = '/kovo-personas.d.ts'
const SCRIPT_FILE = '/script.ts'
/** The declarations every script of the process is checked against, as plain data (`proveTypeSurface`). */
export interface ProveTypeSurface {
  /** The generated `kovo.d.ts`, without a run's persona ids. */
  readonly sdkDts: string
  /** Every global name of a proof realm. */
  readonly realmGlobals: readonly string[]
}
/** One script to check, as the preflight posts it to its worker thread. */
export interface TsPreflightTask {
  readonly source: string
  readonly form: ScriptForm
  readonly personas: KovoPersonaBinding
}
/** How the round compiles the script (`compileProveScript`): an async function body, or an explore one-liner's value. */
export type ScriptForm = 'body' | 'expression'
/** The script as the round wraps it: one header line above it, lines and columns unchanged. */
const asRound = (script: string, form: ScriptForm): string =>
  form === 'body'
    ? `void (async () => {\n${script}\n})()\n`
    : `void (async () => (\n${expressionSourceOf(script)}\n))()\n`

const ES_LIB = 'lib.es2022.d.ts'
let options: ts.CompilerOptions | undefined
const optionsOf = (): ts.CompilerOptions =>
  (options ??= {
    strict: true,
    noEmit: true,
    target: compiler().ScriptTarget.ES2022,
    module: compiler().ModuleKind.ESNext,
    lib: [ES_LIB],
    skipLibCheck: true,
    types: [],
  })

/** Unknown member (`Property 'x' does not exist on type`, with or without a `Did you mean`). */
const UNKNOWN_MEMBER_CODES: ReadonlySet<number> = new Set([2339, 2551])
/** Argument count mismatch (`Expected N arguments`, `at least N`, `No overload expects N`). */
const ARITY_CODES: ReadonlySet<number> = new Set([2554, 2555, 2575])
/** Excess object-literal key (`Object literal may only specify known properties`, 2561 with a `Did you mean`). */
const EXCESS_KEY_CODES: ReadonlySet<number> = new Set([2353, 2561])
/** An argument no signature takes (`not assignable to parameter`, no property in common, no overload matches). */
const ARGUMENT_CODES: ReadonlySet<number> = new Set([2345, 2559, 2769])
/** `Cannot find name 'x'. Did you mean 'y'?` */
const SPELLING_SUGGESTION_CODE = 2552

/** The files every program shares and the compiler host serving them; only the persona and script files change. */
interface PreflightHost {
  readonly host: ts.CompilerHost
  /** Serve `personaDts` and the wrapped script `round` as the next program's own files. */
  readonly load: (personaDts: string, round: string) => void
}
let shared: PreflightHost | null = null
let previous: ts.Program | undefined

/** One bundled TypeScript lib file, parsed for its declarations only (never bound into a program). */
function bundledLib(name: string): ts.SourceFile {
  const ts = compiler()
  const path = join(dirname(ts.getDefaultLibFilePath(optionsOf())), name)
  const text = ts.sys.readFile(path)
  if (text === undefined) throw new Error(`TypeScript lib file missing: ${path}`)
  return ts.createSourceFile(name, text, ts.ScriptTarget.ES2022)
}

/** The SDK and realm declarations (both fixed for the process) and the lib files, each parsed once. */
function openPreflightHost(surface: ProveTypeSurface): PreflightHost {
  const ts = compiler()
  const sdk = ts.createSourceFile(SDK_FILE, surface.sdkDts, ts.ScriptTarget.ES2022)
  const realmText = renderProveRealmDts(ES_LIB, sdk, bundledLib, new Set(surface.realmGlobals))
  const files = new Map<string, ts.SourceFile | undefined>([
    [SDK_FILE, sdk],
    [REALM_FILE, ts.createSourceFile(REALM_FILE, realmText, ts.ScriptTarget.ES2022)],
  ])
  const host = ts.createCompilerHost(optionsOf())
  const baseGet = host.getSourceFile.bind(host)
  const baseExists = host.fileExists.bind(host)
  host.getSourceFile = (name, lang, ...rest) => {
    if (!files.has(name)) files.set(name, baseGet(name, lang, ...rest))
    return files.get(name)
  }
  host.fileExists = name => files.get(name) !== undefined || baseExists(name)
  const load = (personaDts: string, round: string): void => {
    // One run keeps its persona file object, so the next program reuses it like the fixed files.
    if (files.get(PERSONA_FILE)?.text !== personaDts)
      files.set(PERSONA_FILE, ts.createSourceFile(PERSONA_FILE, personaDts, ts.ScriptTarget.ES2022))
    files.set(SCRIPT_FILE, ts.createSourceFile(SCRIPT_FILE, round, ts.ScriptTarget.ES2022))
  }
  return { host, load }
}

function programOf(personaDts: string, round: string, surface: ProveTypeSurface): ts.Program {
  const ts = compiler()
  const { host, load } = (shared ??= openPreflightHost(surface))
  load(personaDts, round)
  const roots = [REALM_FILE, SDK_FILE, PERSONA_FILE, SCRIPT_FILE]
  previous = ts.createProgram(roots, optionsOf(), host, previous)
  return previous
}

/** The nodes of `sf` spanning `pos`, outermost first (`getStart` excludes leading trivia). */
function nodesAt(sf: ts.SourceFile, pos: number): ts.Node[] {
  const chain: ts.Node[] = []
  let node: ts.Node | undefined = sf
  while (node !== undefined) {
    chain.push(node)
    node = node.getChildren(sf).find(child => child.getStart(sf) <= pos && pos < child.getEnd())
  }
  return chain
}

/** A proven SDK misuse; `note` names what the SDK does take there. */
interface SdkMisuse {
  readonly note: string
}

/** The name a call's callee resolves through (`kovo.mint` -> `mint`). */
const calleeNameOf = (call: ts.CallExpression | ts.NewExpression): ts.Expression | ts.MemberName =>
  compiler().isPropertyAccessExpression(call.expression) ? call.expression.name : call.expression

const declaredInSdk = (symbol: ts.Symbol | undefined): boolean =>
  symbol?.declarations?.some(d => d.getSourceFile().fileName === SDK_FILE) ?? false

/**
 * A read the runtime can never throw on or silently consume: the operand of `typeof`, or the object of an optional
 * chain link (`kovo.future?.()`, `kovo.experimental?.value`): a deliberate feature probe, never refused.
 */
function isGuardedRead(n: ts.PropertyAccessExpression): boolean {
  const ts = compiler()
  const p = n.parent
  if (ts.isTypeOfExpression(p)) return true
  return (
    (ts.isPropertyAccessExpression(p) ||
      ts.isElementAccessExpression(p) ||
      ts.isCallExpression(p)) &&
    p.expression === n &&
    p.questionDotToken !== undefined
  )
}

/** `t` is a type `kovo.d.ts` declares (a named one, or a literal shape written in it; an intersection by any part). */
const sdkType = (t: ts.Type): boolean =>
  declaredInSdk(t.aliasSymbol) ||
  declaredInSdk(t.getSymbol()) ||
  (t.isIntersection() && t.types.some(sdkType))

/** The constituents of `t` without `undefined` / `null` when the SDK declares every one of them; else `[]`. */
function sdkConstituents(t: ts.Type): readonly ts.Type[] {
  const ts = compiler()
  if (declaredInSdk(t.aliasSymbol) && !t.isUnion()) return [t]
  const nullish = ts.TypeFlags.Undefined | ts.TypeFlags.Null
  const parts = (t.isUnion() ? t.types : [t]).filter(p => (p.flags & nullish) === 0)
  return parts.every(sdkType) ? parts : []
}

/** The files that declare what the realm has: the SDK, the run's personas (`kovo.users.<id>`) and the realm globals. */
const REALM_DECLARATIONS: readonly string[] = [SDK_FILE, PERSONA_FILE, REALM_FILE]

/** `symbol` is declared by the SDK or the realm-exact globals (`Response`), never only by the ES2022 lib. */
const declaredForRealm = (symbol: ts.Symbol): boolean =>
  symbol.declarations?.some(d => REALM_DECLARATIONS.includes(d.getSourceFile().fileName)) ?? false

/**
 * The SDK / realm declarations are the whole of `t`. A type extending a lib one (`KovoIterableList`) inherits the ES2022
 * view of it, which the realm's V8 may outgrow (`entries().toArray()`), so a member it lacks proves nothing.
 */
const declaresEveryMember = (t: ts.Type): boolean => t.getProperties().every(declaredForRealm)

/** The declared member names of an SDK receiver, as the refusal lists them. */
const membersOf = (parts: readonly ts.Type[]): string =>
  [...new Set(parts.flatMap(p => p.getProperties().map(s => s.getName())))].join(', ')

/** The name `kovo.d.ts` gives `t` (`KovoPage`); `''` for a shape it writes inline. */
const sdkNameOf = (t: ts.Type): string => (t.aliasSymbol ?? t.getSymbol())?.getName() ?? ''

/** Every `kovo.d.ts` interface declaring a member `name`: where a member read off the wrong receiver really lives. */
function sdkOwnersOf(sdk: ts.SourceFile, name: string): readonly string[] {
  const ts = compiler()
  const owners = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isInterfaceDeclaration(n) && n.members.some(m => m.name?.getText(sdk) === name))
      owners.add(n.name.text)
    ts.forEachChild(n, visit)
  }
  visit(sdk)
  return [...owners]
}

/** The `kovo.users` type and its repair (the same one `prove-users-slot-guard.ts` gives a dynamic key at run time). */
const USERS_TYPE = 'KovoUsers'
const USERS_HINT =
  "kovo.users is a fixed slot map plus this run's persona ids: " +
  'kovo.user("<id>") (one persona by id) | kovo.users.all (every persona); '

/** The `kovo.probe` result type: its members are responses, so a response member read off it is one level too high. */
const PROVE_RESULT_TYPE = 'KovoProveResult'

/** The judged response inside a `kovo.probe` result has the member `name`. */
function armHas(checker: ts.TypeChecker, result: ts.Type, name: string): boolean {
  const arm = result.getProperty('probe')
  return arm !== undefined && checker.getTypeOfSymbol(arm).getProperty(name) !== undefined
}

/** What to run instead of an unknown member: the slot-map repair, the arm of a `kovo.probe` result to read, its page-policy refusal, else the interfaces that do declare it. */
function memberHint(
  checker: ts.TypeChecker,
  sdk: ts.SourceFile,
  parts: readonly ts.Type[],
  name: string,
): string {
  if (parts.some(p => sdkNameOf(p) === USERS_TYPE)) return USERS_HINT
  for (const part of parts) {
    const key = pagePolicyKeyOf(sdkNameOf(part), name)
    const denied = key === null ? null : deniedPageMethodMessage(key)
    if (denied !== null) return `${denied}; `
  }
  if (parts.some(p => sdkNameOf(p) === PROVE_RESULT_TYPE && armHas(checker, p, name)))
    return `${PROVE_RESULT_HINT}; `
  const owners = sdkOwnersOf(sdk, name)
  return owners.length === 0 ? '' : `'${name}' is a member of ${owners.join(', ')}; `
}

/**
 * An unguarded `<receiver>.<name>` reported at `pos` whose receiver is an SDK value (`kovo`, a user, a response, a mint
 * record; a shadowing local never is) none of whose constituents has `name`: its note, listing what the receiver has.
 */
function sdkUnknownMember(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
  sdk: ts.SourceFile,
): SdkMisuse | null {
  const ts = compiler()
  const read = chain.find(
    (n): n is ts.PropertyAccessExpression =>
      ts.isPropertyAccessExpression(n) && n.name.getStart(sf) === pos && !isGuardedRead(n),
  )
  if (read === undefined) return null
  const parts = sdkConstituents(checker.getTypeAtLocation(read.expression))
  if (parts.length === 0 || !parts.every(declaresEveryMember)) return null
  if (parts.some(p => p.getProperty(read.name.text) !== undefined)) return null
  return { note: `${memberHint(checker, sdk, parts, read.name.text)}members: ${membersOf(parts)}` }
}

/** The `kovo.probe` options type and the key workers borrow from the CLI flag of the same name. */
const isProofInput = (t: ts.Type): boolean => sdkNameOf(t) === 'KovoProbeOptions'
const isControlOptions = (t: ts.Type): boolean => sdkNameOf(t) === 'KovoControlOptions'
const HYPOTHESIS_KEY = 'hypothesis'
const HYPOTHESIS_HINT =
  "the hypothesis is a CLI flag, not a script key: kovo-run --prove --hypothesis '<claimed impact>' <<'EOF' ... EOF; "

/** The repair of an unknown key of a block's options: the hypothesis flag, or what `kovo.control` takes instead. */
function optionKeyHint(key: string | undefined, parts: readonly ts.Type[]): string {
  if (key === undefined) return ''
  if (key === HYPOTHESIS_KEY && parts.some(isProofInput)) return HYPOTHESIS_HINT
  return parts.some(isControlOptions) ? `${CONTROL_OPTIONS_HINT}; ` : ''
}

/** An unknown key at `pos` of an object literal whose whole contextual type is SDK-declared (never a DOM / lib type). */
function sdkExcessKey(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): SdkMisuse | null {
  const ts = compiler()
  const literal = chain.findLast(
    (n): n is ts.ObjectLiteralExpression =>
      ts.isObjectLiteralExpression(n) && n.properties.some(p => p.name?.getStart(sf) === pos),
  )
  const target = literal && checker.getContextualType(literal)
  const parts = target === undefined ? [] : sdkConstituents(target)
  if (parts.length === 0) return null
  const key = literal?.properties.find(p => p.name?.getStart(sf) === pos)?.name?.getText(sf)
  return { note: `${optionKeyHint(key, parts)}keys: ${membersOf(parts)}` }
}

/**
 * An option key `kovo.control` does not take, in a call reported at `pos`. Its two overloads make TypeScript report the
 * whole call (TS2769) instead of the key (TS2353), and the round refuses the same key only after its setup sent requests.
 */
function sdkControlOption(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): SdkMisuse | null {
  const ts = compiler()
  const call = chain.find(
    (n): n is ts.CallExpression =>
      ts.isCallExpression(n) && calleeNameOf(n).getStart(sf) === pos && n.arguments.length > 0,
  )
  if (call === undefined) return null
  const at = call.arguments.length - 1
  const literal = call.arguments[at]!
  if (!ts.isObjectLiteralExpression(literal)) return null
  const options = checker
    .getTypeAtLocation(call.expression)
    .getCallSignatures()
    .flatMap(sig => sig.getParameters()[at] ?? [])
    .flatMap(p => sdkConstituents(checker.getTypeOfSymbolAtLocation(p, call)))
    .filter(isControlOptions)
  if (options.length === 0) return null
  const keys = literal.properties.flatMap(p =>
    p.name !== undefined && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))
      ? [p.name.text]
      : [],
  )
  const unknown = keys.find(k => options.every(o => o.getProperty(k) === undefined))
  if (unknown === undefined) return null
  return { note: `${CONTROL_OPTIONS_HINT}; keys: ${membersOf(options)}` }
}

/** The string literals a parameter type admits, as TypeScript spells them (template patterns are not listed). */
const stringValuesOf = (checker: ts.TypeChecker, t: ts.Type): readonly string[] => {
  const ts = compiler()
  const base = checker.getBaseConstraintOfType(t) ?? t
  return (base.isUnion() ? base.types : [base])
    .filter(p => (p.flags & ts.TypeFlags.StringLiteral) !== 0)
    .map(p => checker.typeToString(p))
}

/** The parameter lists the signatures of the called function declare, as `(name, fn, opts?)`. */
const paramsOf = (checker: ts.TypeChecker, call: ts.CallExpression): string =>
  checker
    .getTypeAtLocation(call.expression)
    .getCallSignatures()
    .map(sig => {
      const required = requiredArgCountOf(sig) ?? sig.getParameters().length
      return `(${sig
        .getParameters()
        .map((p, i) => `${p.getName()}${i < required ? '' : '?'}`)
        .join(', ')})`
    })
    .join(' | ')

/** A string literal at `pos` that is an argument of an SDK-declared function which takes no such value there. */
function sdkRefusedLiteral(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): SdkMisuse | null {
  const ts = compiler()
  for (const arg of chain) {
    if (!ts.isStringLiteralLike(arg) || arg.getStart(sf) !== pos) continue
    const call = arg.parent
    if (!ts.isCallExpression(call) || !call.arguments.includes(arg)) continue
    if (!declaredInSdk(checker.getSymbolAtLocation(calleeNameOf(call)))) continue
    const at = call.arguments.indexOf(arg)
    const params = checker
      .getTypeAtLocation(call.expression)
      .getCallSignatures()
      .flatMap(sig => sig.getParameters()[at] ?? [])
    const values = new Set(
      params.flatMap(p => stringValuesOf(checker, checker.getTypeOfSymbolAtLocation(p, call))),
    )
    const got = JSON.stringify(arg.text)
    // An overload takes the value itself, so the refusal is about the arguments beside it.
    if (values.has(got))
      return {
        note: `${got} is taken here, but not with these arguments: ${paramsOf(checker, call)}`,
      }
    const taken =
      values.size === 0 ? 'no string is taken here' : `values: ${[...values].join(', ')}`
    return { note: `got ${got}; ${taken}` }
  }
  return null
}

/** Arguments a declared signature cannot run without (no `?`, no default, no rest); `null`: no declaration to read. */
function requiredArgCountOf(sig: ts.Signature): number | null {
  const ts = compiler()
  const decl = sig.getDeclaration() as ts.SignatureDeclaration | undefined
  if (decl === undefined) return null
  return decl.parameters.filter(
    p =>
      p.questionToken === undefined &&
      p.initializer === undefined &&
      p.dotDotDotToken === undefined &&
      !(ts.isIdentifier(p.name) && p.name.text === 'this'),
  ).length
}

/**
 * A call of an SDK-declared function reported at its callee name or one of its arguments that omits an argument EVERY
 * declared signature requires. Excess arguments stay advisory: JavaScript ignores them unless the callee checks, and a
 * checking callee refuses them at run time with its own usage line.
 */
function sdkMissingArgument(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): SdkMisuse | null {
  const ts = compiler()
  const omits = chain.some(n => {
    if (!ts.isCallExpression(n) && !ts.isNewExpression(n)) return false
    const callee = calleeNameOf(n)
    const args = n.arguments ?? []
    const anchored =
      n.getStart(sf) === pos ||
      callee.getStart(sf) === pos ||
      args.some(a => a.getStart(sf) === pos)
    if (!anchored || !declaredInSdk(checker.getSymbolAtLocation(callee))) return false
    if (args.some(a => ts.isSpreadElement(a))) return false
    const type = checker.getTypeAtLocation(n.expression)
    const sigs = ts.isNewExpression(n) ? type.getConstructSignatures() : type.getCallSignatures()
    const required = sigs.map(requiredArgCountOf)
    return required.length > 0 && required.every(r => r !== null && args.length < r)
  })
  return omits ? { note: 'a required argument is missing' } : null
}

/** The identifier at `pos` when it is a value read no declaration (script, SDK, realm) resolves; else `null`. */
function undefinedValueAt(
  checker: ts.TypeChecker,
  chain: readonly ts.Node[],
  pos: number,
  sf: ts.SourceFile,
): ts.Identifier | null {
  const ts = compiler()
  const id = chain.at(-1)
  if (id === undefined || !ts.isIdentifier(id) || id.getStart(sf) !== pos) return null
  const p = id.parent
  if (ts.isPartOfTypeNode(id) || (ts.isPropertyAccessExpression(p) && p.name === id)) return null
  const symbol = checker.getSymbolAtLocation(id)
  return symbol !== undefined && (symbol.flags & ts.SymbolFlags.Value) !== 0 ? null : id
}

/** `id` roots an unconditional call / `new` (`id()`, `new id()`, `id.member()`), no optional-chain link on the way. */
function rootsCall(id: ts.Identifier): boolean {
  const ts = compiler()
  let n: ts.Expression = id
  for (;;) {
    const p: ts.Node = n.parent
    if (ts.isNewExpression(p)) return p.expression === n
    if (ts.isCallExpression(p)) return p.expression === n && p.questionDotToken === undefined
    const link =
      ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)
        ? p.expression === n && p.questionDotToken === undefined
        : ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p)
    if (!link) return false
    n = p as ts.Expression
  }
}

/** `&&` / `||` / `??` and their assignments evaluate the right operand only on some paths. */
const shortCircuits = (kind: ts.SyntaxKind): boolean => {
  const ts = compiler()
  return (
    kind === ts.SyntaxKind.AmpersandAmpersandToken ||
    kind === ts.SyntaxKind.BarBarToken ||
    kind === ts.SyntaxKind.QuestionQuestionToken ||
    kind === ts.SyntaxKind.AmpersandAmpersandEqualsToken ||
    kind === ts.SyntaxKind.BarBarEqualsToken ||
    kind === ts.SyntaxKind.QuestionQuestionEqualsToken
  )
}

/** `n` under `p` runs only on some paths (a branch, a short-circuit operand, a loop body, a handler), or a throw there lands in a `catch`. */
function isConditionalOrCaught(p: ts.Node, n: ts.Node): boolean {
  const ts = compiler()
  if (ts.isIfStatement(p)) return n !== p.expression
  if (ts.isConditionalExpression(p)) return n !== p.condition
  if (ts.isBinaryExpression(p)) return n === p.right && shortCircuits(p.operatorToken.kind)
  if (ts.isWhileStatement(p)) return n === p.statement
  if (ts.isForStatement(p)) return n === p.statement || n === p.incrementor
  if (ts.isForInStatement(p) || ts.isForOfStatement(p)) return n !== p.expression
  if (ts.isTryStatement(p)) return n === p.tryBlock && p.catchClause !== undefined
  if (ts.isOptionalChain(p)) return n !== p.expression
  return ts.isCaseBlock(p) || ts.isCatchClause(p) || ts.isClassLike(p)
}

/**
 * An earlier statement of `block` than `n` can complete the block before `n`: a `return`, a `break` / `continue` leaving
 * it, or a `throw` a `catch` inside that statement absorbs (an uncaught throw fails the round on that path anyway).
 */
function exitsBefore(block: ts.Block, n: ts.Node): boolean {
  const ts = compiler()
  const exits = (s: ts.Node, nested: boolean, caught: boolean): boolean => {
    if (ts.isFunctionLike(s) || ts.isClassLike(s)) return false
    if (ts.isReturnStatement(s)) return true
    if (ts.isThrowStatement(s)) return caught
    if (ts.isBreakOrContinueStatement(s)) return !nested || s.label !== undefined
    const loop = nested || ts.isIterationStatement(s, false) || ts.isSwitchStatement(s)
    return (
      ts.forEachChild(s, c => {
        const inTry = ts.isTryStatement(s) && c === s.tryBlock && s.catchClause !== undefined
        return exits(c, loop, caught || inTry) || undefined
      }) ?? false
    )
  }
  const at = block.statements.findIndex(s => s === n)
  return block.statements.some((s, i) => i < at && exits(s, false, false))
}

/** `e` with the parentheses wrapping it. */
function outerOf(e: ts.Node): ts.Node {
  const ts = compiler()
  let n = e
  while (ts.isParenthesizedExpression(n.parent)) n = n.parent
  return n
}

/** The `await` of promise `e` (parenthesized or not): the round sees its rejection there; `null` when nothing awaits it. */
function awaitOf(e: ts.Expression): ts.AwaitExpression | null {
  const ts = compiler()
  const p = outerOf(e).parent
  return ts.isAwaitExpression(p) ? p : null
}

/** The unconditional call of an SDK-declared function taking `arg` directly or as an object-literal argument property. */
function sdkCallTaking(checker: ts.TypeChecker, arg: ts.Node): ts.CallExpression | null {
  const ts = compiler()
  let a = arg
  if (ts.isPropertyAssignment(a.parent) && a.parent.initializer === a) a = outerOf(a.parent.parent)
  const call = a.parent
  if (!ts.isCallExpression(call) || call.questionDotToken !== undefined) return null
  if (!call.arguments.some(x => x === a)) return null
  return declaredInSdk(checker.getSymbolAtLocation(calleeNameOf(call))) ? call : null
}

/**
 * Where a throw in the body of nested function `f` surfaces in its caller: the call of a sync IIFE, or the `await` of
 * an async IIFE / of a `new Promise(executor)` (the standard constructor runs its executor synchronously and turns a
 * throw into a rejection), or the `await` of a `kovo.*` call handed `f` as an argument or an object-literal argument's
 * property (`kovo.probe(fn, { observe: () => ... })`: the host runs it and the call rejects with its throw). `null`: nothing
 * proves `f` runs or its throw escapes (a non-SDK callback, a declared function, a promise left to `.then` / `.catch`).
 */
function surfaceOf(checker: ts.TypeChecker, f: ts.SignatureDeclaration): ts.Expression | null {
  const ts = compiler()
  if (!ts.isArrowFunction(f) && !ts.isFunctionExpression(f)) return null
  if (f.asteriskToken !== undefined) return null
  const isAsync = f.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword) ?? false
  const outer = outerOf(f)
  const p = outer.parent
  if (ts.isCallExpression(p) && p.expression === outer && p.questionDotToken === undefined)
    return isAsync ? awaitOf(p) : p
  const sdkCall = sdkCallTaking(checker, outer)
  if (sdkCall !== null) return awaitOf(sdkCall)
  if (!ts.isNewExpression(p) || p.arguments?.[0] !== outer || isAsync) return null
  const ctor = checker.getSymbolAtLocation(p.expression)
  const standard =
    ctor?.getName() === 'Promise' &&
    (ctor.declarations ?? []).every(d => d.getSourceFile().fileName !== SCRIPT_FILE)
  return standard ? awaitOf(p) : null
}

/**
 * A throw at `node` fails the round whenever the round runs: every hop up to the round's own async body is unconditional
 * and uncaught, no earlier statement can leave the block first, and each nested function on the way provably runs with
 * its throw surfacing in its caller (`surfaceOf`). Code that may never run, or a `.catch()`-swallowed callback, is not.
 */
function failsRound(checker: ts.TypeChecker, node: ts.Node): boolean {
  const ts = compiler()
  let n = node
  for (let p = n.parent; p !== undefined; p = n.parent) {
    if (ts.isFunctionLike(p)) {
      if (ts.findAncestor(p.parent, ts.isFunctionLike) === undefined) return true
      const surface = surfaceOf(checker, p)
      if (surface === null) return false
      n = surface
      continue
    }
    if (isConditionalOrCaught(p, n) || (ts.isBlock(p) && exitsBefore(p, n))) return false
    n = p
  }
  return true
}

const isAssignment = (n: ts.Node): n is ts.BinaryExpression =>
  compiler().isBinaryExpression(n) &&
  n.operatorToken.kind >= compiler().SyntaxKind.FirstAssignment &&
  n.operatorToken.kind <= compiler().SyntaxKind.LastAssignment

/**
 * The script itself tests for or creates global `name`: `typeof name`, any `globalThis.name` / `globalThis['name']` /
 * `'name' in ...` mention, or a bare assignment to it (sloppy mode creates the global). Its calls may then be reachable.
 */
function scriptProbesOrDefines(sf: ts.SourceFile, name: string): boolean {
  const ts = compiler()
  const names = (n: ts.Node): boolean =>
    (ts.isIdentifier(n) && n.text === name) || (ts.forEachChild(n, names) ?? false)
  const literal = (n: ts.Node): boolean => ts.isStringLiteralLike(n) && n.text === name
  const visit = (n: ts.Node): boolean => {
    if (ts.isTypeOfExpression(n) && names(n.expression)) return true
    if (isAssignment(n) && names(n.left)) return true
    if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && names(n.initializer)) return true
    if (ts.isPropertyAccessExpression(n) && n.name.text === name)
      if (ts.isIdentifier(n.expression) && n.expression.text === 'globalThis') return true
    if (ts.isElementAccessExpression(n) && literal(n.argumentExpression)) return true
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.InKeyword)
      if (literal(n.left)) return true
    return ts.forEachChild(n, visit) ?? false
  }
  return visit(sf)
}

/** The SDK misuse `d` proves, or `null` (then it is advisory, or an undefined global). */
function sdkMisuseOf(
  checker: ts.TypeChecker,
  sf: ts.SourceFile,
  d: ts.Diagnostic,
  sdk: ts.SourceFile,
): SdkMisuse | null {
  if (d.start === undefined) return null
  const chain = nodesAt(sf, d.start)
  if (UNKNOWN_MEMBER_CODES.has(d.code)) return sdkUnknownMember(checker, chain, d.start, sf, sdk)
  if (ARITY_CODES.has(d.code)) return sdkMissingArgument(checker, chain, d.start, sf)
  if (ARGUMENT_CODES.has(d.code))
    return (
      sdkRefusedLiteral(checker, chain, d.start, sf) ??
      sdkControlOption(checker, chain, d.start, sf)
    )
  return EXCESS_KEY_CODES.has(d.code) ? sdkExcessKey(checker, chain, d.start, sf) : null
}

/** The first sentence of a diagnostic: an overload error repeats every candidate signature below it. */
const headOf = (d: ts.Diagnostic): string =>
  typeof d.messageText === 'string' ? d.messageText : d.messageText.messageText

/** The script position of wrapper offset `pos`. */
function pointAt(sf: ts.SourceFile, pos: number): ScriptPoint {
  const { line, character } = sf.getLineAndCharacterOfPosition(pos)
  // Wrapper line 0 is the IIFE header: wrapper line N (0-based) is script line N (1-based), clamped onto the script.
  return { line: Math.max(1, line), column: character + 1 }
}

const findingOf = (sf: ts.SourceFile, d: ts.Diagnostic): TsPreflightFinding => ({
  at: pointAt(sf, d.start ?? 0),
  code: d.code,
  message: compiler().flattenDiagnosticMessageText(d.messageText, ' '),
})

/** The phase blocks every round of the script would refuse for their order or count. */
const phaseShapeRefusalsOf = (
  checker: ts.TypeChecker,
  sf: ts.SourceFile,
): readonly TsPreflightHardError[] =>
  phaseShapeErrorsOf(sf, {
    checker,
    declaredInSdk,
    awaitOf,
    isConditionalOrCaught,
    failsRound: n => failsRound(checker, n),
  }).map(({ call, message }) => ({
    at: pointAt(sf, call.getStart(sf)),
    code: PHASE_SHAPE_CODE,
    message,
    kind: 'phase_shape',
  }))

/** One diagnostic as a refusal (`hard`) or an advisory; an undefined name reads as the realm fact, not a tsc lib tip. */
function classify(
  checker: ts.TypeChecker,
  sf: ts.SourceFile,
  d: ts.Diagnostic,
  sdk: ts.SourceFile,
): { readonly hard: TsPreflightHardError } | { readonly warning: TsPreflightFinding } {
  const finding = findingOf(sf, d)
  const misuse = sdkMisuseOf(checker, sf, d, sdk)
  if (misuse !== null)
    return { hard: { ...finding, message: `${headOf(d)} (${misuse.note})`, kind: 'sdk_misuse' } }
  const id =
    d.start === undefined ? null : undefinedValueAt(checker, nodesAt(sf, d.start), d.start, sf)
  if (id === null) return { warning: finding }
  const near = d.code === SPELLING_SUGGESTION_CODE ? ` (${finding.message})` : ''
  const undefinedName = {
    ...finding,
    message: `'${id.text}' is not defined in the proof-script realm${near}`,
  }
  return rootsCall(id) && failsRound(checker, id) && !scriptProbesOrDefines(sf, id.text)
    ? { hard: { ...undefinedName, kind: 'undefined_global', name: id.text } }
    : { warning: undefinedName }
}

/** `script:<line>:<col> TS<code> <message>`: one finding as a single worker-facing line (a phase refusal has no code). */
export const tsPreflightLineOf = (f: TsPreflightFinding): string => {
  const code = f.code === PHASE_SHAPE_CODE ? '' : `TS${f.code} `
  return `script:${f.at.line}:${f.at.column} ${code}${f.message}`
}

/**
 * `tsc --strict` of `source` against `kovo.d.ts`, the `personas` of its run and the realm's globals: `ok: false` only on
 * SDK misuse (an unknown member or key, a refused string literal, a missing required argument), phase blocks every
 * round refuses for their order, or an unguarded call of a name the realm does not define; every
 * other diagnostic is an advisory warning. Deterministic in its input (the thread keeps only parse caches;
 * `surface` is the same for the whole process, so its first value is parsed once). Synchronous
 * and CPU-bound: the scan calls it through `preflightProofTypeScript`, never on its own event loop.
 */
export function checkProofTypeScript(
  source: string,
  form: ScriptForm,
  personas: KovoPersonaBinding,
  surface: ProveTypeSurface,
): TsPreflightResult {
  const personaDts = `export {}\ndeclare global {\n${personaIdDeclaration(personas)}\n}\n`
  const round = asRound(source, form)
  const program = programOf(personaDts, round, surface)
  const sf = program.getSourceFile(SCRIPT_FILE)!
  const sdk = program.getSourceFile(SDK_FILE)!
  const checker = program.getTypeChecker()
  const hard: TsPreflightHardError[] = []
  const warnings: TsPreflightFinding[] = []
  for (const d of [...program.getSyntacticDiagnostics(sf), ...program.getSemanticDiagnostics(sf)]) {
    const c = classify(checker, sf, d, sdk)
    if ('hard' in c) hard.push(c.hard)
    else warnings.push(c.warning)
  }
  hard.push(...phaseShapeRefusalsOf(checker, sf))
  const [first, ...rest] = hard
  return first === undefined
    ? { ok: true, hardErrors: [], warnings }
    : { ok: false, hardErrors: [first, ...rest], warnings }
}
