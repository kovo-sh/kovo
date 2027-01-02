/**
 * Live parts with one half missing (`scripts/check-unwired.ts`). A live part is a field of a type declared in
 * `src/server/**` (outside the kernel) that holds a function, or an object of ours with functions: a port, a journal, a
 * sensor, a callback. Two faults, both silent at run time:
 *   - `unread`: product code fills the part and none reads it, so its consumer was forgotten;
 *   - `unfilled`: product code asks for the part and none fills it, so only tests ever do.
 *
 * Plain data counts in one place: a field of what an asynchronous member of these types answers
 * (`async-answer-fields.ts`). Kovo went to get that fact, so `unread_answer` fails when no product code reads it, filled
 * or not. This kind has no exceptions.
 *
 * Every use is resolved by the TypeChecker to the field's own declaration, never by its name, and the value is followed
 * from type to type (`live-part-flow.ts`). Uses in test files count for nothing.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import ts from 'typescript-v6'
import { openAnswerFields } from './async-answer-fields.ts'
import { followValues, type Part } from './live-part-flow.ts'
import {
  createPerTreeProgramCache,
  gitBlobOid,
  STATIC_PROGRAM_CACHE_MAX_BYTES,
  type StaticCheckContext,
} from './static-program-cache.mts'

type MissingHalf = 'unread' | 'unfilled'

export interface LivePartFinding {
  readonly kind: MissingHalf | 'unread_answer'
  /** `TypeName.field`. */
  readonly part: string
  /** `file:line` of the field. */
  readonly declared: string
  /** `file:line` of the half that is there; `null` when it lies outside our types, or an answer field has none. */
  readonly other: string | null
}

/** An entry below whose part is connected or gone. A note, never a failure: another landing may have connected it. */
export interface OutdatedException {
  readonly half: MissingHalf
  readonly part: string
}

export interface LivePartReport {
  readonly partsChecked: number
  readonly answerFieldsChecked: number
  readonly findings: readonly LivePartFinding[]
  readonly outdated: readonly OutdatedException[]
}

/** Parts that miss a half today. One entry excuses one part of that name. */
export type LivePartExceptions = Readonly<Record<MissingHalf, readonly string[]>>

/**
 * What main had when the check landed. Removal-only: nobody adds to these lists
 * (`scripts/check-zero-contention-registries.ts` holds their length). An entry whose part is connected or gone is a note,
 * so a landing that connects one need not edit this file.
 */
const UNREAD_LIVE_PARTS: readonly string[] = [
  'AttorneyBurstPacer.target',
  'BrokerPort.disposeRun',
  'BrokerPort.executeHttp',
  'BrokerPort.probeWebsocket',
  'DisposableListener.close',
  'DisposableStreamListener.close',
  'DisposableUnixListener.close',
  'FrontierBacking.count',
  'FrontierBacking.get',
  'FrontierBacking.put',
  'FrontierBacking.scan',
  'FrontierBacking.transaction',
  'Gate6BaselineCallerParams.storage',
  'KovoProveDeps.canaries',
  'LedgeredSwarmRuntime.roundLedger',
  'ProbeVisitResultInput.secondOrderStorage',
  'ProveBrowserCustody.exchangeCount',
  'ProveBrowserCustody.remainingRoundMs',
  'PublicEgressProxy.acceptStream',
  'QaAnomalyRecorder.size',
  'QmpPostMigrateSession.close',
  'QmpPostMigrateSession.queryStatus',
  'RunBrowserPort.browser',
  'RunProjectionQueryDeps.inArray',
  'RunSession.digest',
  'SessionQuery.diff',
  'SessionQuery.exchange',
  'SessionQuery.toolCall',
  'SessionQuery.why',
  'StreamingTier2Coordinator.dispose',
  'V9CoverageLedger.noteAttempt',
  'WorkerHost.dockerEnv',
]
const UNFILLED_LIVE_PARTS: readonly string[] = [
  'AgentTurnJob.onUsage',
  'AgentTurnJob.record',
  'AppRuntimeOptions.canaryBroker',
  'AppRuntimeOptions.killSwitchOptions',
  'AppRuntimeOptions.oobRelay',
  'AppRuntimeOptions.storeFactory',
  'AttemptRetryPolicy.isTransient',
  'CanaryRelayOptions.now',
  'CheckForKovoUpdateOptions.fetchImpl',
  'CheckForKovoUpdateOptions.now',
  'CodingProveHostOptions.onOutcome',
  'CodingProveHostOptions.onRejected',
  'ContainerSupervisorOptions.docker',
  'ContainerSupervisorOptions.isPidAlive',
  'ContainerSupervisorOptions.readPidStartTime',
  'ContainerSupervisorOptions.vmProcesses',
  'CreateBrowserPortOptions.broker',
  'CreateBrowserPortOptions.browserOptions',
  'DbContextOptions.reportError',
  'EgressSanitizerOptions.capabilityVaults',
  'ExchangeInterceptor.after',
  'ExecutionOptions.broker',
  'ExecutionOptions.browser',
  'ExecutionOptions.engine',
  'ExecutionOptions.hostRuntime',
  'ExecutionOptions.personaAuth',
  'ExecutionOptions.serverPlace',
  'ExportAdvisoryBundleInput.now',
  'HostTimeoutOptions.now',
  'LabRunnerEngine.docker',
  'LabRunnerEngine.listSqliteFiles',
  'LabSignalHookOptions.reap',
  'LabSignalHookOptions.reraise',
  'LabSignalHookOptions.target',
  'LabSignalHookTarget.listenerCount',
  'LabSignalHookTarget.once',
  'LabSignalHookTarget.prependOnceListener',
  'LabSignalHookTarget.removeListener',
  'LinuxWorkerBackendInput.isPidAlive',
  'LinuxWorkerBackendInput.readPidStartTime',
  'MintOperationKeyOptions.normalizePath',
  'NonceLedgerOptions.now',
  'NonceLedgerOptions.persistence',
  'PatchWorkflowParams.authorLlmCall',
  'PrincipalCustodyStoreOptions.now',
  'PrincipalCustodyStoreOptions.vault',
  'PrincipalCustodyStoreOptions.vaultOptions',
  'ProviderOptions.circuitBreaker',
  'ProviderOptions.governor',
  'ProviderOptions.onCandidatePolicy',
  'ProviderOptions.streamTelemetry',
  'ProviderOptionsForInput.onCandidatePolicy',
  'ProviderStreamTelemetry.recordCompletedTurn',
  'ProviderStreamTelemetry.recordStallAbort',
  'PublicEgressNetwork.dial',
  'PublicEgressNetwork.localAddresses',
  'PublicEgressNetwork.resolveHost',
  'RecordBrokerExchangeOptions.markCoverage',
  'RecordBrokerExchangeOptions.onSaved',
  'RepoExecOptions.docker',
  'RepoExecOptions.egress',
  'ScanStartRepoSyncOptions.hasCredential',
  'ScanStartRepoSyncOptions.resync',
  'ScanStartRepoSyncOptions.syncOptions',
  'StartInteractiveCaptureOptions.launchBrowser',
  'StartInteractiveCaptureOptions.resolveHost',
  'TeamAuthOptions.now',
  'TelemetryOptions.fetchImpl',
]

const TYPED_OPTIONS: ts.CompilerOptions = {
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  target: ts.ScriptTarget.ES2024,
  lib: ['lib.es2024.d.ts', 'lib.esnext.disposable.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
  jsx: ts.JsxEmit.ReactJSX,
  types: ['node'],
  allowImportingTsExtensions: true,
  strict: true,
  skipLibCheck: true,
  noEmit: true,
}

const declaresLiveParts = (relPath: string): boolean =>
  relPath.startsWith('src/server/') && !relPath.startsWith('src/server/kernel/')

/**
 * Outside `src/server/**` a part is used in a file that imports from there, not just from the kernel, and in what such a
 * file imports: so the program starts from these. One that adds to the types of others stays in too: without it some of
 * them would be unknown.
 */
const CAN_USE_PARTS_RE =
  /\b(?:from|import)\s*\(?\s*['"][^'"\n]*\/server(?!\/kernel\/)\b|\bdeclare\s+(?:global|module)\b/

interface LivePart {
  /** `answer`: a plain field of an asynchronous answer, which only has to be read. */
  readonly kind: 'live' | 'answer'
  readonly name: string
  /** One per member of a union that declares the field. */
  readonly declarations: ts.Declaration[]
}

/** The checks over `files` of `program`, all of them product code. */
export function checkLiveParts(input: {
  readonly program: ts.Program
  readonly rootDir: string
  readonly files: readonly string[]
  readonly exceptions: LivePartExceptions
  /** Also follows the parts whose verdict the exceptions decide: it can only find that an entry is outdated. */
  readonly followExcused: boolean
}): LivePartReport {
  const { program, files } = input
  const root = `${resolve(input.rootDir)}/`
  const checker = program.getTypeChecker()
  const isOurs = (file: ts.SourceFile) =>
    !file.isDeclarationFile &&
    file.fileName.startsWith(root) &&
    !file.fileName.includes('/node_modules/')
  const sources = files.map(rel => {
    const file = program.getSourceFile(root + rel)
    if (!file) throw new Error(`live-part program is missing ${rel}`)
    return { rel, file }
  })

  const isFunctionMember = (member: ts.Symbol): boolean => {
    const d = member.declarations?.[0]
    return (
      d !== undefined &&
      isOurs(d.getSourceFile()) &&
      (ts.isMethodSignature(d) ||
        ts.isMethodDeclaration(d) ||
        (ts.isPropertySignature(d) && d.type !== undefined && ts.isFunctionTypeNode(d.type)))
    )
  }
  const isLive = (declared: ts.Type): boolean => {
    const type = checker.getNonNullableType(declared)
    if (type.isUnion()) return type.types.some(isLive)
    if (type.getCallSignatures().length > 0) return true
    const isObject = (type.flags & ts.TypeFlags.Object) !== 0 || type.isIntersection()
    return isObject && checker.getPropertiesOfType(type).some(isFunctionMember)
  }

  const parts: LivePart[] = []
  const live = new Set<ts.Declaration>()
  const answers = openAnswerFields(checker)
  for (const { rel, file } of sources) {
    if (!declaresLiveParts(rel)) continue
    const ofFile = new Map<string, LivePart>()
    const visit = (node: ts.Node, owner: string | null): void => {
      const inside =
        ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node) ? node.name.text : owner
      if (
        inside !== null &&
        (ts.isPropertySignature(node) || ts.isMethodSignature(node)) &&
        (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name))
      ) {
        const type = checker.getTypeAtLocation(node)
        if (isLive(type)) {
          live.add(node)
          answers.addMember(type)
          const name = `${inside}.${node.name.text}`
          const part = ofFile.get(name) ?? { kind: 'live', name, declarations: [] }
          ofFile.set(name, part)
          part.declarations.push(node)
        }
      }
      ts.forEachChild(node, child => visit(child, inside))
    }
    visit(file, null)
    parts.push(...ofFile.values())
  }
  const isHome = (file: ts.SourceFile) =>
    isOurs(file) && declaresLiveParts(file.fileName.slice(root.length))
  parts.push(...answers.fields(d => isHome(d.getSourceFile()) && !live.has(d)))

  const partOf = new Map(parts.map(p => [p.declarations as Part, p]))
  /** One missing half with an entry for every open part of the name: the other half can only settle it. */
  const undecided: Parameters<typeof followValues>[0]['undecided'] = (open, missing) => {
    const openOfName = Map.groupBy(open, part => partOf.get(part)?.name)
    return open.filter(part => {
      const { unread, unfilled } = missing(part)
      const { kind, name } = partOf.get(part)!
      if (kind === 'answer') return unread
      if (input.followExcused || (unread && unfilled)) return true
      const entries = input.exceptions[unread ? 'unread' : 'unfilled'].filter(e => e === name)
      return entries.length < (openOfName.get(name)?.length ?? 0)
    })
  }
  const flow = followValues({
    program,
    files: sources.map(s => s.file),
    parts: parts.map(p => p.declarations),
    undecided,
    isOurs,
    isHome,
  })
  const placeOf = (node: ts.Node): string => {
    const file = node.getSourceFile()
    const { line } = file.getLineAndCharacterOfPosition(node.getStart(file))
    return `${file.fileName.slice(root.length)}:${line + 1}`
  }
  const findings: LivePartFinding[] = []
  const report = (
    kind: LivePartFinding['kind'],
    part: string,
    declarations: Part,
    at: ts.Node | null | undefined,
  ) =>
    findings.push({
      kind,
      part,
      declared: placeOf(declarations[0]!),
      other: at ? placeOf(at) : null,
    })
  const excused = {
    unread: [...input.exceptions.unread],
    unfilled: [...input.exceptions.unfilled],
  }
  for (const { kind: of, name, declarations } of parts) {
    const filled = declarations.map(flow.filled).find(use => use !== null)
    const read = declarations.map(flow.read).find(use => use !== null)
    if (of === 'answer') {
      if (!read) report('unread_answer', name, declarations, filled?.at)
      continue
    }
    if (Boolean(filled) === Boolean(read)) continue
    const kind: MissingHalf = filled ? 'unread' : 'unfilled'
    const exception = excused[kind].indexOf(name)
    if (exception !== -1) {
      excused[kind].splice(exception, 1)
      continue
    }
    report(kind, name, declarations, (filled ?? read)?.at)
  }
  const outdated = (['unread', 'unfilled'] as const).flatMap(half =>
    [...excused[half]].map(part => ({ half, part })),
  )
  const partsChecked = parts.filter(p => p.kind === 'live').length
  return { partsChecked, answerFieldsChecked: parts.length - partsChecked, findings, outdated }
}

/** The repo's live parts over `files`, on the runner's shared per-tree program when it has one. */
export function checkRepoLiveParts(input: {
  readonly rootDir: string
  readonly files: readonly string[]
  readonly isProduction: (relPath: string) => boolean
  /** False in a fixture tree: the exceptions name parts of this checkout only. */
  readonly isOwnCheckout: boolean
  readonly followExcused: boolean
  readonly ctx: StaticCheckContext | undefined
}): LivePartReport {
  const { rootDir, ctx } = input
  const product = input.files.filter(input.isProduction)
  const files = product.filter(
    rel =>
      rel.startsWith('src/server/') ||
      CAN_USE_PARTS_RE.test(readFileSync(join(rootDir, rel), 'utf8')),
  )
  const exceptions = input.isOwnCheckout
    ? { unread: UNREAD_LIVE_PARTS, unfilled: UNFILLED_LIVE_PARTS }
    : { unread: [], unfilled: [] }
  if (!files.some(declaresLiveParts))
    return { partsChecked: 0, answerFieldsChecked: 0, findings: [], outdated: [] }
  let program: ts.Program
  if (ctx && resolve(ctx.tree.root) === resolve(rootDir))
    program = ctx.programs.program(ctx.tree, files, TYPED_OPTIONS)
  else {
    const lockfile = join(rootDir, 'package-lock.json')
    const programs = createPerTreeProgramCache({
      lockfileSha: gitBlobOid(existsSync(lockfile) ? readFileSync(lockfile, 'utf8') : ''),
      maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
      onEvict: e =>
        process.stderr.write(
          `check-unwired: static-program-cache evicted ${e.treeOid} (${e.freedBytes}B)\n`,
        ),
    })
    const checkerTreeOid = gitBlobOid(JSON.stringify(TYPED_OPTIONS))
    program = programs.program(
      { root: rootDir, treeOid: `worktree:${gitBlobOid(rootDir)}`, checkerTreeOid },
      files,
      TYPED_OPTIONS,
    )
  }
  return checkLiveParts({
    program,
    rootDir,
    // A file that none of them imports is handed nothing.
    files: product.filter(rel => program.getSourceFile(join(resolve(rootDir), rel))),
    exceptions,
    followExcused: input.followExcused,
  })
}

export function renderLivePartFinding(finding: LivePartFinding): string {
  switch (finding.kind) {
    case 'unread':
      return (
        `FAIL [unread-live-part]: live part ${finding.part} (${finding.declared}) is written at ` +
        `${finding.other ?? 'a place outside our types'} and no product code reads it: connect it or delete it`
      )
    case 'unfilled':
      return (
        `FAIL [unfilled-live-part]: live part ${finding.part} (${finding.declared}) is read at ` +
        `${finding.other ?? 'a place outside our types'} and no product code fills it: connect it or delete it`
      )
    case 'unread_answer':
      return (
        `FAIL [unread-answer-field]: ${finding.part} (${finding.declared}) ` +
        `${finding.other ? `is written at ${finding.other} and` : 'is declared, but'} ` +
        'no product code reads it: read it or delete it'
      )
  }
}

export const renderOutdatedException = ({ half, part }: OutdatedException): string =>
  `NOTE [outdated-live-part-exception]: ${part} is no longer ${half}: its entry in ` +
  `${half === 'unread' ? 'UNREAD_LIVE_PARTS' : 'UNFILLED_LIVE_PARTS'} ` +
  '(scripts/lib/check-unwired-capability-ports.ts) can go'
