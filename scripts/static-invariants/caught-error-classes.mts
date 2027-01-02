/**
 * CAUGHT-ERROR-CLASSES: no new error class of `src/**` is thrown in one file and recognised by its class in another.
 *
 * A signature does not say what a function throws, so a caller that must know the class learns of a new failure only when
 * it happens. A failure the caller acts on is a value: a `Result` with a named failure (`src/server/core/fx/result.ts`).
 *
 *   - Error class: a class whose base classes end in a built-in error.
 *   - Thrown: constructed (`new X(..)`), itself or as a subclass; a class nobody constructs by name counts where it stands.
 *   - Recognised: `instanceof X`; handed to an `isXError(err, X)` helper; or a file that imports such a helper whose body
 *     does one of the two. A helper is a function named `is..`.
 *
 * The classes that stood when the rule came are in {@link LISTED}. The list only shrinks: no name may be added to it.
 * Signals that a run was stopped are in {@link STOP_SIGNALS}: they unwind every caller, so none of them has a result to
 * return.
 *
 * Syntax only. Not seen: recognition by a `name` or `code` text, by a helper of another shape, through a class renamed
 * where it is exported again, and outside `src/`. A new subclass of a listed class is not refused while only the listed
 * class is asked for.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SELF = 'scripts/static-invariants/caught-error-classes.mts'

/** One class name a line. Delete the line with the class; a line that outlives its class does no harm. */
const LISTED: readonly string[] = [
  'AddressRefusedError',
  'Auth0ManagementRefusal',
  'BrokerCircuitOpen',
  'BrokerDenied',
  'BrokerThrottled',
  'BrowserRefreshAbortedError',
  'BrowserResponseTruncated',
  'BrowserSessionRefreshBlockedError',
  'BudgetExceededError',
  'ComposeParseError',
  'ContentDecodeError',
  'ContractViolationError',
  'CookiesUnknown',
  'CorsPreflightRefused',
  'CoveredFormError',
  'CrossTenantSelfGrantBlocked',
  'DbPlantProtocolError',
  'EgressDeniedError',
  'EngineArgvExitError',
  'ExploreStateError',
  'FactorStepSpentError',
  'FailedReturnError',
  'FormNotSentError',
  'H2UnavailableError',
  'HostQuarantinedError',
  'KisExchangeIntegrityError',
  'LabBootError',
  'LlmCallOverBudgetError',
  'MailNotRequestedError',
  'NoRoomForFilesError',
  'NoSessionError',
  'NonAuthzLeafDepthExceededError',
  'OriginQuiesceError',
  'PatchOverBudgetError',
  'PermissionDeniedError',
  'PersonaAuthError',
  'ProtocolParamError',
  'ProveHttpBodyError',
  'ProveHttpTransportError',
  'ProveSandboxApiMisuseError',
  'ProveSettlementPhaseEndedError',
  'ProveWsRequestError',
  'ProviderFailureError',
  'RequestCarrierError',
  'ReviewWallExhaustedError',
  'RouteFulfillForbiddenError',
  'RunIntakeRefusedError',
  'RunNotFoundError',
  'RuntimeModelProfileError',
  'SeedApplyDriftError',
  'SeedCliUsageError',
  'SeedRecipeDriftError',
  'SessionExecFaultError',
  'SwarmRunFailedError',
  'TarReject',
  'TransportConfigError',
  'TurnOverBudgetError',
  'UnansweredChangeError',
  'UnprovenSessionHeadersError',
  'V9BrokerPolicyRejection',
  'WorkerSandboxStartupError',
]

/** The name of each signal that a run or a part of it was stopped, and why it stays an exception. */
const STOP_SIGNALS: Readonly<Record<string, string>> = {
  SwarmTurnRefusedError: 'the run stopped before this turn: budget, deadline or abort',
  KillSwitchTrippedError: 'the operator tripped the kill switch',
  UntrustedComputeAbortedError: "the task's own abort signal fired",
  RunStoppedError: "the reason of the run's stop signal",
  WorkerStopRequest: "the reason of one worker's stop signal",
  RunLimitError: "the run's deadline passed or its signal aborted",
  RunAbortError: 'the run was aborted or torn down',
  ProveRoundCancelledError: 'the run was cancelled while a proof round ran',
}

/** The built-in errors a class can extend. */
const BUILT_IN: ReadonlySet<string> = new Set([
  ...['Error', 'AggregateError', 'DOMException', 'EvalError', 'RangeError'],
  ...['ReferenceError', 'SuppressedError', 'SyntaxError', 'TypeError', 'URIError'],
])

/** A file that declares a derived class or checks a class. */
const DECLARES_OR_CHECKS = /\binstanceof\b|\bclass\b[^{};]*\bextends\b/
/** What the text of a file builds, renames on import, or asks by an `is..` function. */
const NAMED = /\bnew\s+(?:\w+\.)*(\w+)|\b(\w+)\s+as\s+\w|\b(is[A-Z]\w*)/g
/** The words of everything {@link scanFile} looks for. */
const MARKS = /\b(?:class|instanceof|new|is[A-Z])/g

interface Place {
  readonly file: string
  readonly line: number
}
interface Declared extends Place {
  readonly name: string
}
interface ClassDecl extends Declared {
  readonly base: string
}
/** A class named in a file: by `new`, or by a check of its class inside the helper `helper` (or in none). */
interface Use extends Place {
  readonly name: string
  readonly helper: string | null
}
interface Import extends Place {
  readonly name: string
  readonly specifier: string
}
/** What one file declares, builds and checks. */
interface FileFacts {
  readonly classes: readonly ClassDecl[]
  readonly built: readonly Use[]
  readonly checked: readonly Use[]
  /** What it imports, by local name. */
  readonly imports: readonly (readonly [string, Import])[]
}
interface Scan {
  readonly classes: ClassDecl[]
  readonly built: Use[]
  readonly checked: Use[]
  /** What each file imports, by local name. */
  readonly imports: Map<string, ReadonlyMap<string, Import>>
}

/** `X` of `X` and of `module.X`. */
function className(expr: ts.Expression): string | null {
  const e = unwrapExpression(expr)
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return ts.isIdentifier(e) ? e.text : null
}

/** The name of the variable a function or class expression is given to. */
function givenName(n: ts.Node): string | null {
  const to = n.parent
  return ts.isVariableDeclaration(to) && ts.isIdentifier(to.name) ? to.name.text : null
}

const isHelperName = (name: string): boolean => /^is[A-Z]/.test(name)

/** The name of `n` when it is a helper that answers whether its argument is of some class. */
function helperName(n: ts.Node): string | null {
  if (!ts.isFunctionDeclaration(n) && !ts.isArrowFunction(n) && !ts.isFunctionExpression(n))
    return null
  const name = ts.isFunctionDeclaration(n) ? (n.name?.text ?? null) : givenName(n)
  return name !== null && isHelperName(name) ? name : null
}

/** Whether one of the ascending `marks` is in `[from, to)`. */
function someWithin(marks: readonly number[], from: number, to: number): boolean {
  let low = 0
  for (let high = marks.length; low < high;) {
    const mid = (low + high) >>> 1
    if (marks[mid]! < from) low = mid + 1
    else high = mid
  }
  return low < marks.length && marks[low]! < to
}

function scanFile(file: string, sf: ts.SourceFile): FileFacts {
  const classes: ClassDecl[] = []
  const built: Use[] = []
  const checked: Use[] = []
  const at = (n: ts.Node): Place => ({
    file,
    line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
  })
  const imports = new Map<string, Import>()
  for (const s of sf.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) continue
    const bindings = s.importClause?.namedBindings
    if (bindings === undefined || !ts.isNamedImports(bindings)) continue
    for (const e of bindings.elements) {
      const name = (e.propertyName ?? e.name).text
      imports.set(e.name.text, { ...at(e), name, specifier: s.moduleSpecifier.text })
    }
  }

  // Only the branches of the tree that hold one of these words are walked.
  const marks = [...sf.text.matchAll(MARKS)].map(m => m.index)
  const visit = (n: ts.Node, outer: string | null): void => {
    if (!someWithin(marks, n.pos, n.end)) return
    const helper = helperName(n) ?? outer
    if (ts.isClassLike(n)) {
      const name = n.name?.text ?? givenName(n)
      const heritage = n.heritageClauses?.find(h => h.token === ts.SyntaxKind.ExtendsKeyword)
      const base = heritage?.types[0] && className(heritage.types[0].expression)
      if (name !== null && base) classes.push({ ...at(n), name, base })
    } else if (ts.isNewExpression(n)) {
      const name = className(n.expression)
      if (name !== null) built.push({ ...at(n), name, helper })
    } else if (ts.isBinaryExpression(n)) {
      const name =
        n.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword ? className(n.right) : null
      if (name !== null) checked.push({ ...at(n), name, helper })
    } else if (ts.isCallExpression(n) && isHelperName(className(n.expression) ?? '')) {
      for (const arg of n.arguments) {
        const name = ts.isIdentifier(arg) ? arg.text : null
        if (name !== null) checked.push({ ...at(arg), name, helper })
      }
    }
    ts.forEachChild(n, c => visit(c, helper))
  }
  visit(sf, null)
  return { classes, built, checked, imports: [...imports] }
}

interface Caught extends Declared {
  /** A file that throws it and a place of another file that recognises it; null when there is no such pair. */
  readonly apart: { readonly thrown: string; readonly recognised: Place } | null
}

/** Every error class of `src/**`. */
function errorClasses(ctx: RepoInvariantContext): readonly Caught[] {
  const scan: Scan = { classes: [], built: [], checked: [], imports: new Map() }
  const add = (file: string): void => {
    const facts = ctx.scan(import.meta.url, 'facts', file, (_rel, _text, sf) =>
      scanFile(file, sf()),
    )
    scan.classes.push(...facts.classes)
    scan.built.push(...facts.built)
    scan.checked.push(...facts.checked)
    scan.imports.set(file, new Map(facts.imports))
  }
  const files = ctx
    .files('src')
    .filter(f => /\.[cm]?tsx?$/.test(f) && !/\.(?:test|d)\.[cm]?tsx?$/.test(f))
  const rest: string[] = []
  for (const file of files)
    if (DECLARES_OR_CHECKS.test(ctx.read(file))) add(file)
    else rest.push(file)

  /** What `name` means in `file` among the declarations `all`: its own, else what it imports, else every one so named. */
  const meant = <T extends Declared>(
    all: ReadonlyMap<string, readonly T[]>,
    name: string,
    file: string,
  ): readonly T[] => {
    const own = (all.get(name) ?? []).filter(d => d.file === file)
    if (own.length > 0) return own
    const imported = scan.imports.get(file)?.get(name)
    const named = all.get(imported?.name ?? name) ?? []
    if (imported === undefined || named.length === 0) return named
    const edge = ctx.imports(file).find(e => e.specifier === imported.specifier)
    // The same name in a package or the platform is another class.
    if (edge === undefined || edge.resolved === null) return []
    const exact = named.filter(d => d.file === edge.resolved)
    return exact.length > 0 ? exact : named
  }

  const classes = Map.groupBy(scan.classes, c => c.name)
  const isError = (c: ClassDecl, below: readonly ClassDecl[] = []): boolean => {
    if (below.includes(c)) return false
    const bases = meant(classes, c.base, c.file).filter(b => b !== c)
    return bases.length === 0 ? BUILT_IN.has(c.base) : bases.some(b => isError(b, [...below, c]))
  }
  const errors = scan.classes.filter(c => isError(c))

  // Of the other files only those that build an error class or name a helper can matter: the rest is never parsed.
  const names = new Set(errors.map(c => c.name))
  for (const { helper } of scan.checked) if (helper !== null) names.add(helper)
  for (const file of rest)
    for (const [, built, renamed, helper] of ctx.read(file).matchAll(NAMED))
      if (names.has(built ?? renamed ?? helper ?? '')) {
        add(file)
        break
      }

  const thrown = new Map(errors.map(c => [c, new Set<string>()]))
  const recognised = new Map(errors.map((c): [ClassDecl, Place[]] => [c, []]))
  for (const use of scan.built) {
    const seen = new Set<ClassDecl>()
    const queue = [...meant(classes, use.name, use.file)]
    for (let c = queue.pop(); c !== undefined; c = queue.pop()) {
      if (seen.has(c)) continue
      seen.add(c)
      thrown.get(c)?.add(use.file)
      queue.push(...meant(classes, c.base, c.file))
    }
  }

  const helpers: (Declared & { readonly of: ClassDecl })[] = []
  for (const use of scan.checked)
    for (const c of meant(classes, use.name, use.file)) {
      recognised.get(c)?.push({ file: use.file, line: use.line })
      if (use.helper !== null && recognised.has(c))
        helpers.push({ name: use.helper, file: use.file, line: use.line, of: c })
    }
  const helpersByName = Map.groupBy(helpers, h => h.name)
  for (const [file, imports] of scan.imports)
    for (const [local, { name, line }] of imports)
      if (helpersByName.has(name))
        for (const h of meant(helpersByName, local, file))
          recognised.get(h.of)?.push({ file, line })

  return [...thrown].map(([c, files]) => {
    const from = files.size > 0 ? [...files] : [c.file]
    const pairs = from.flatMap(file =>
      recognised
        .get(c)!
        .filter(r => r.file !== file)
        .map(r => ({ thrown: file, recognised: r })),
    )
    const { name, file, line } = c
    return { name, file, line, apart: pairs[0] ?? null }
  })
}

/** The lines of {@link LISTED} whose class name the list of the base does not hold. */
function added(ctx: RepoInvariantContext): readonly string[] {
  const loaded = ctx.base()
  if (loaded.kind === 'no_base')
    return [`${SELF}: could not judge whether the list grew: ${loaded.reason}`]
  const was = loaded.base.old.get(SELF)
  if (was === undefined) return []
  return LISTED.filter(name => !was.includes(`'${name}'`)).map(
    name => `${SELF}: '${name}' was added to LISTED, which only shrinks. Return a named failure.`,
  )
}

function check(ctx: RepoInvariantContext): readonly string[] {
  const classes = errorClasses(ctx)
  const known = new Set([...LISTED, ...Object.keys(STOP_SIGNALS)])
  const fresh = classes.flatMap(c =>
    c.apart === null || known.has(c.name)
      ? []
      : [
          `${c.file}:${c.line} new error class ${c.name} is thrown in ${c.apart.thrown} and recognised by its class in ` +
            `${c.apart.recognised.file}:${c.apart.recognised.line}. No signature tells a caller that it can come. Return ` +
            "the failure by name instead: `Result<T, { kind: 'not_found' }>` with `return err({ kind: 'not_found' })` " +
            '(src/server/core/fx/result.ts), and let the caller read `result.error.kind`',
        ],
  )
  return [...fresh, ...added(ctx)]
}

const PARSE = [
  "import { Unreadable } from './errors.ts'",
  'export function parse(text: string) {',
  '  try { if (text === "") throw new Unreadable(); return text }',
  '  catch (e) { if (e instanceof Unreadable) return "unreadable"; throw e }',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'caught-error-classes',
  description:
    'no new error class of src/ is thrown in one file and recognised by its class in another: return a named failure',
  check,
  fixtures: {
    clean: {
      'src/errors.ts': 'export class Unreadable extends Error {}\n',
      'src/parse.ts': PARSE,
      'src/package.ts':
        "import { Unreadable } from 'some-package'\nexport const isForeign = (e: unknown) => e instanceof Unreadable\n",
    },
    violating: {
      'src/errors.ts': 'export class Unreadable extends Error {}\n',
      'src/parse.ts': PARSE,
      'src/reader.ts':
        "import { Unreadable } from './errors.ts'\nexport const failed = (e: unknown) => e instanceof Unreadable\n",
    },
  },
}
