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
 * The classes that stood when the rule came are in {@link LISTED}. The list only shrinks: a line whose class is gone or no
 * longer recognised elsewhere must be deleted, and no name may be added to it. Signals that a run was stopped are in
 * {@link STOP_SIGNALS}: they unwind every caller, so none of them has a result to return.
 *
 * Syntax only. Not seen: recognition by a `name` or `code` text, by a helper of another shape, through a class renamed
 * where it is exported again, and outside `src/`. A new subclass of a listed class is not refused while only the listed
 * class is asked for.
 */
import ts from 'typescript-v6'
import type {
  FixtureFiles,
  RepoInvariant,
  RepoInvariantContext,
} from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SELF = 'scripts/static-invariants/caught-error-classes.mts'

/** One class a line, as `<name> <file>`. To remove a class from the list, delete its line. */
const LISTED: readonly string[] = [
  'PermissionDeniedError src/components/run/run-command.ts',
  'SeedRecipeDriftError src/domain/seed-recipe.ts',
  'SeedCliUsageError src/server/app/cli/seed-cli-args.ts',
  'BrowserSessionRefreshBlockedError src/server/boundary/auth/browser-session-auth-types.ts',
  'PersonaAuthError src/server/boundary/auth/persona-auth-types.ts',
  'PersonaRateLimitedError src/server/boundary/auth/persona-auth-types.ts',
  'PersonaUnreachableError src/server/boundary/auth/persona-auth-types.ts',
  'BrowserRefreshAbortedError src/server/boundary/auth/refresh-abort.ts',
  'UnprovenSessionHeadersError src/server/boundary/auth/session-header-settlement.ts',
  'SessionLivenessError src/server/boundary/auth/session-liveness.ts',
  'CoveredFormError src/server/boundary/auth/sign-in-cover.ts',
  'MailNotRequestedError src/server/boundary/auth/sign-in-mail-form.ts',
  'NoSessionError src/server/boundary/auth/sign-in-proof.ts',
  'UnansweredChangeError src/server/boundary/auth/sign-in-proof.ts',
  'FailedReturnError src/server/boundary/auth/sign-in-return.ts',
  'FormNotSentError src/server/boundary/auth/sign-in-submit.ts',
  'SignInTurnTimeoutError src/server/boundary/auth/sign-in-turns.ts',
  'CookiesUnknown src/server/boundary/browser/cors-fulfill-parity.ts',
  'CorsPreflightRefused src/server/boundary/browser/cors-fulfill-parity.ts',
  'RouteFulfillForbiddenError src/server/boundary/browser/scoped-browser-live-locator.ts',
  'BrowserResponseTruncated src/server/boundary/browser/wire-tap-page-response.ts',
  'ContentDecodeError src/server/boundary/egress/gateway-headers.ts',
  'EgressDeniedError src/server/boundary/egress/gateway-types.ts',
  'TransportConfigError src/server/boundary/egress/wire-stream.ts',
  'BrokerDenied src/server/boundary/transport/broker-errors.ts',
  'BrokerCircuitOpen src/server/boundary/transport/broker-errors.ts',
  'BrokerThrottled src/server/boundary/transport/broker-errors.ts',
  'HostQuarantinedError src/server/boundary/transport/origin-budget-breaker.ts',
  'OriginQuiesceError src/server/boundary/transport/origin-quiesce-barrier.ts',
  'H2UnavailableError src/server/boundary/transport/transport-h2.ts',
  'WebSocketFrameError src/server/boundary/transport/transport-websocket.ts',
  'WebSocketBudgetError src/server/boundary/transport/transport-websocket.ts',
  'TurnOverBudgetError src/server/core/budgets/turn-gate.ts',
  'ComposeParseError src/server/core/compose/compose-parse-types.ts',
  'ContractViolationError src/server/core/contracts/contract.ts',
  'TarReject src/server/core/http/archive-tar.ts',
  'RunNotFoundError src/server/core/ports/oob-drain.ts',
  'AssignmentNotFoundError src/server/core/ports/oob-drain.ts',
  'StageError src/server/core/result/stage-result.ts',
  'RedactionUnavailableError src/server/core/result/stage-result.ts',
  'RepoRootUnreadableError src/server/discovery/repo-topology.ts',
  'V9BrokerPolicyRejection src/server/engine/broker-policy.ts',
  'SwarmRunFailedError src/server/engine/coding-swarm/run-failure-settlement.ts',
  'RunIntakeRefusedError src/server/orchestration/execution-grants.ts',
  'PatchOverBudgetError src/server/orchestration/execution-patch-workflow-guards.ts',
  'RuntimeModelProfileError src/server/orchestration/resolve-runtime-profiles.ts',
  'ReviewWallExhaustedError src/server/orchestration/review-failure.ts',
  'AddressRefusedError src/server/orchestration/run-own-addresses.ts',
  'RequestCarrierError src/server/protocol/request-body-encoder.ts',
  'RepoRestoreFailedError src/server/remediation/github-repo-sync-types.ts',
  'EngineError src/server/runtime/lab-copy-gate/engine.ts',
  'Refused src/server/runtime/lab-copy-gate/refusal.ts',
  'DbPlantProtocolError src/server/runtime/lab/db-engine/stream.ts',
  'EngineArgvExitError src/server/runtime/lab/engine-argv-exit-error.ts',
  'SeedRecipeDriftError src/server/runtime/lab/ext-mock-http.ts',
  'LabCopyGateAway src/server/runtime/lab/lab-copy-gate-client.ts',
  'LabVolumeCloneError src/server/runtime/lab/lab-fork-volume-clone.ts',
  'Auth0ManagementRefusal src/server/runtime/lab/lab-idp-auth0-management-answers.ts',
  'LabBootError src/server/runtime/lab/lab-proxy-spec.ts',
  'SeedApplyDriftError src/server/runtime/lab/seed-apply-drift.ts',
  'ProviderFailureError src/server/runtime/llm/provider-core-errors.ts',
  'QuotaExhaustedError src/server/runtime/llm/provider-core-errors.ts',
  'BudgetExceededError src/server/runtime/llm/provider-core-errors.ts',
  'LlmCallOverBudgetError src/server/runtime/llm/provider-core-errors.ts',
  'ProviderRequestMutationError src/server/runtime/llm/provider-core-errors.ts',
  'StreamFault src/server/runtime/llm/provider-stream-inbound.ts',
  'SessionExecFaultError src/server/runtime/sandbox/worker-backend-exec.ts',
  'WorkerSandboxStartupError src/server/runtime/sandbox/worker-sandbox-startup-error.ts',
  'SessionDbUnreadableError src/server/session-query/session-db.ts',
  'NoRoomForFilesError src/server/storage/files-for-older-kovo.ts',
  'StaleApprovalScopeError src/server/storage/repos/runs-approval-decisions.ts',
  'BlobMissingError src/server/storage/store-session-artifacts.ts',
  'ChainAblationNotSent src/server/verify/coding-prove/prove-chain-ablation.ts',
  'ExploreStateError src/server/verify/coding-prove/prove-explore-state.ts',
  'FactorStepSpentError src/server/verify/coding-prove/prove-hop-vault-secrets.ts',
  'ProveHttpBodyError src/server/verify/coding-prove/prove-http-body.ts',
  'ProtocolParamError src/server/verify/coding-prove/prove-protocol-state-contracts.ts',
  'ProveSandboxApiMisuseError src/server/verify/coding-prove/prove-sandbox-misuse.ts',
  'ProveSettlementPhaseEndedError src/server/verify/coding-prove/prove-settlement-clock.ts',
  'ProveHttpTransportError src/server/verify/coding-prove/prove-transport-error.ts',
  'ProveWsRequestError src/server/verify/coding-prove/prove-ws-external.ts',
  'NonAuthzLeafDepthExceededError src/server/verify/coding-prove/support/json-leaves.ts',
  'CrossTenantSelfGrantBlocked src/server/verify/cross-tenant-self-grant-guard.ts',
  'KisExchangeIntegrityError src/server/verify/replay/kis-v3-store-codec.ts',
]

/** `<name> <file>` of each signal that a run or a part of it was stopped, and why it stays an exception. */
const STOP_SIGNALS: Readonly<Record<string, string>> = {
  'SwarmTurnRefusedError src/server/core/budgets/turn-gate.ts':
    'the run stopped before this turn: budget, deadline or abort',
  'KillSwitchTrippedError src/server/core/kill-switch/kill-switch-state.ts':
    'the operator tripped the kill switch',
  'UntrustedComputeAbortedError src/server/core/ports/runtime-discovery.ts':
    "the task's own abort signal fired",
  'RunStoppedError src/server/engine/coding-swarm/run-stop-gate.ts':
    "the reason of the run's stop signal",
  'WorkerStopRequest src/server/engine/coding-swarm/worker-stop-cause.ts':
    "the reason of one worker's stop signal",
  'RunLimitError src/server/engine/run-limit-error.ts':
    "the run's deadline passed or its signal aborted",
  'RunAbortError src/server/run-context.ts': 'the run was aborted or torn down',
  'ProveRoundCancelledError src/server/verify/coding-prove/prove-round-lifecycle.ts':
    'the run was cancelled while a proof round ran',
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

function scanFile(file: string, sf: ts.SourceFile, out: Scan): void {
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
  out.imports.set(file, imports)

  // Only the branches of the tree that hold one of these words are walked.
  const marks = [...sf.text.matchAll(MARKS)].map(m => m.index)
  const visit = (n: ts.Node, outer: string | null): void => {
    if (!someWithin(marks, n.pos, n.end)) return
    const helper = helperName(n) ?? outer
    if (ts.isClassLike(n)) {
      const name = n.name?.text ?? givenName(n)
      const heritage = n.heritageClauses?.find(h => h.token === ts.SyntaxKind.ExtendsKeyword)
      const base = heritage?.types[0] && className(heritage.types[0].expression)
      if (name !== null && base) out.classes.push({ ...at(n), name, base })
    } else if (ts.isNewExpression(n)) {
      const name = className(n.expression)
      if (name !== null) out.built.push({ ...at(n), name, helper })
    } else if (ts.isBinaryExpression(n)) {
      const name =
        n.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword ? className(n.right) : null
      if (name !== null) out.checked.push({ ...at(n), name, helper })
    } else if (ts.isCallExpression(n) && isHelperName(className(n.expression) ?? '')) {
      for (const arg of n.arguments) {
        const name = ts.isIdentifier(arg) ? arg.text : null
        if (name !== null) out.checked.push({ ...at(arg), name, helper })
      }
    }
    ts.forEachChild(n, c => visit(c, helper))
  }
  visit(sf, null)
}

interface Caught extends Declared {
  readonly key: string
  /** A file that throws it and a place of another file that recognises it; null when there is no such pair. */
  readonly apart: { readonly thrown: string; readonly recognised: Place } | null
}

/** Every error class of `src/**`. */
function errorClasses(ctx: RepoInvariantContext): readonly Caught[] {
  const scan: Scan = { classes: [], built: [], checked: [], imports: new Map() }
  const files = ctx
    .files('src')
    .filter(f => /\.[cm]?tsx?$/.test(f) && !/\.(?:test|d)\.[cm]?tsx?$/.test(f))
  const rest: string[] = []
  for (const file of files)
    if (DECLARES_OR_CHECKS.test(ctx.read(file))) scanFile(file, ctx.sourceFile(file), scan)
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
        scanFile(file, ctx.sourceFile(file), scan)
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
    return { name, file, line, key: `${name} ${file}`, apart: pairs[0] ?? null }
  })
}

/** Why line `key` of a list must go, or null while it still holds. */
function stale(key: string, classes: readonly Caught[]): string | null {
  const now = classes.filter(c => c.key === key)
  if (now.some(c => c.apart !== null)) return null
  if (now.length > 0) return 'no other file recognises this class any more'
  const [name] = key.split(' ')
  const moved = classes.find(c => c.name === name && c.apart !== null)
  return moved ? `the class moved: change the line to '${moved.key}'` : 'the class is gone'
}

/** The lines of {@link LISTED} whose class name the list of the base does not hold. */
function added(ctx: RepoInvariantContext): readonly string[] {
  const loaded = ctx.base()
  if (loaded.kind === 'no_base')
    return [`${SELF}: could not judge whether the list grew: ${loaded.reason}`]
  const was = loaded.base.old.get(SELF)
  if (was === undefined) return []
  return LISTED.filter(key => !was.includes(`'${key.split(' ')[0]} `)).map(
    key => `${SELF}: '${key}' was added to LISTED, which only shrinks. Return a named failure.`,
  )
}

function check(ctx: RepoInvariantContext): readonly string[] {
  const classes = errorClasses(ctx)
  const known = new Set([...LISTED, ...Object.keys(STOP_SIGNALS)])
  const fresh = classes.flatMap(c =>
    c.apart === null || known.has(c.key)
      ? []
      : [
          `${c.file}:${c.line} new error class ${c.name} is thrown in ${c.apart.thrown} and recognised by its class in ` +
            `${c.apart.recognised.file}:${c.apart.recognised.line}. No signature tells a caller that it can come. Return ` +
            "the failure by name instead: `Result<T, { kind: 'not_found' }>` with `return err({ kind: 'not_found' })` " +
            '(src/server/core/fx/result.ts), and let the caller read `result.error.kind`',
        ],
  )
  const gone = [...known].flatMap(key => {
    const why = stale(key, classes)
    return why === null
      ? []
      : [`${SELF}: stale line '${key}': ${why}. Delete or correct that one line`]
  })
  return [...fresh, ...gone, ...added(ctx)]
}

/** A tree in which every class of both lists is declared, thrown in `src/raise.ts` and recognised in `src/handle.ts`. */
function listedTree(): FixtureFiles {
  const files: Record<string, string> = {}
  const imports: string[] = []
  const raise: string[] = []
  const handle: string[] = []
  for (const [i, key] of [...LISTED, ...Object.keys(STOP_SIGNALS)].entries()) {
    const [name, file] = key.split(' ') as [string, string]
    files[file] = `${files[file] ?? ''}export class ${name} extends Error {}\n`
    imports.push(`import { ${name} as E${i} } from './${file.slice('src/'.length)}'\n`)
    raise.push(`export const raise${i} = () => { throw new E${i}() }\n`)
    handle.push(`export const handle${i} = (e: unknown) => e instanceof E${i}\n`)
  }
  files['src/raise.ts'] = [...imports, ...raise].join('')
  files['src/handle.ts'] = [...imports, ...handle].join('')
  return files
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
      ...listedTree(),
      'src/errors.ts': 'export class Unreadable extends Error {}\n',
      'src/parse.ts': PARSE,
      'src/package.ts':
        "import { Unreadable } from 'some-package'\nexport const isForeign = (e: unknown) => e instanceof Unreadable\n",
    },
    violating: {
      ...listedTree(),
      'src/errors.ts': 'export class Unreadable extends Error {}\n',
      'src/parse.ts': PARSE,
      'src/reader.ts':
        "import { Unreadable } from './errors.ts'\nexport const failed = (e: unknown) => e instanceof Unreadable\n",
    },
  },
}
