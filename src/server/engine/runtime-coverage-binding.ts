/**
 * C39-W1-A — run-scoped earned-completion coverage binding shared by `createKovoScanRuntime` and the production
 * `Execution` seam bridge (`coding-swarm/seam-runtime-bridge.ts`): ONE wiring of ledger + gate + estimator.
 *
 * Owns the run's `HostCoverageLedger` (which owns the single replay-proof `BlackBoxSaturationEstimator`) and its
 * `HostCompletionGate`, and feeds them passively from the host ports — no engine ceremony:
 *   - seeds   projected `route-ir.json` / `sink-hypotheses.json` / `source-modules.json` (white-box) and every
 *             multiplexed (`#<protocol>:<opId>`) projected wire template after every `projectSurface`, or a prior
 *             `exportSnapshot()` for `--resume-run`;
 *   - C39-E3  every broker hop and attached-page navigation is mined by `extractResponseDiscoveryEdges`;
 *   - C39-E4  every `kernel.prove` / proof-script verdict is classified (`classifyProveOutcome`) and settled on the
 *             exact attempt signature of its decisive host-recorded exchange;
 *   - C39-E5  `repo.readSlice` and successful workspace reads through `sandbox.execBash` mark source modules inspected.
 * Oracle families seeded per surface come from structural facts only (RFC 9110 method safety, guard-chain presence,
 * a sink hypothesis' compiled oracle), canonicalised through the prove oracle route table.
 */
import { isStateChangingMethod } from '../core/http/method-semantics.ts'
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { CoverageLedgerSnapshot, CoverageSummary } from '../core/coverage/coverage-summary.ts'
import { impactTier, type CoverageSurface } from '../core/coverage/coverage-summary.ts'
import {
  HostCompletionGate,
  HostCoverageLedger,
  paramShapeHash,
  type CompletionDirective,
  type CoverageWorkItem,
  type HostCoverageLedgerPorts,
  type RouteSurfaceSeed,
  type SinkSurfaceSeed,
} from '../core/coverage/host-coverage-ledger.ts'
import {
  operationProtocolOpId,
  type FamilyPriorityRanks,
} from '../core/coverage/obligation-priority.ts'
import type { ProveOutcomeEvidence } from '../core/coverage/prove-outcome-classifier.ts'
import type { SourceModuleRank } from '../core/coverage/source-map-frontier.ts'
import type {
  CoverageObligationSignature,
  KovoScanRuntime,
  ProofScriptOutcome,
  RuntimeCoveragePort,
  RuntimeSandboxPort,
  RuntimeSurfaceSnapshot,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import {
  extractResponseDiscoveryEdges,
  type ResponseExchange,
} from '../discovery/blackbox/response-frontier-extractor.ts'
import type { HostExchangeFact, HostFactLog } from '../host-fact-log.ts'
import {
  protocolOpIdOf,
  splitOperationSuffix,
  withOperationSuffix,
} from '../protocol/operation-key.ts'
import { resolveOracleRoute, tenancyRouteForMethod } from '../verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'

/** A coverage port that accepts a model route-family ranking (claim order; the hosted completion gate). */
export interface FamilyRankSink {
  setFamilyPriorityRanks(ranks: FamilyPriorityRanks): void
}

/**
 * `rt.coverage`: the ledger port plus the completion barrier, summary, resumable snapshot, and the family-rank sink
 * (`setFamilyPriorityRanks`) that orders claims.
 */
export interface HostedRuntimeCoveragePort extends RuntimeCoveragePort, FamilyRankSink {
  /** Two-phase quiescence barrier: `continue` with work, `park_quiescent` (await `wake`), or a terminal decision. */
  requestYieldOrComplete(workerId: string): CompletionDirective
  /** Non-parking claim of the best claimable work item; `null` (worker stays active) when nothing is claimable. */
  claimNextObligation(workerId: string): CoverageWorkItem | null
  getSummary(): CoverageSummary
  /** Versioned ledger snapshot; pass back as `coverageResume` to resume the open frontier. */
  exportSnapshot(): CoverageLedgerSnapshot
}

export interface RuntimeCoverageDeps {
  /** Canonical target origin the projected static-layer routes are served from. */
  readonly origin: string
  readonly personas: readonly { readonly id: string; readonly authenticated: boolean }[]
  readonly whiteBox: boolean
  readonly factLog: HostFactLog
  readonly bump: (name: string, delta?: number) => void
  /** Untrusted (`JSON.parse`d) prior `exportSnapshot()`; hydrated fail-closed. */
  readonly resume?: unknown
}

export interface RuntimeCoverageBinding {
  readonly port: HostedRuntimeCoveragePort
  /**
   * Seed the ledger from the projected `/surface/` static layers plus the read-back snapshot's multiplexed wire
   * templates (`null` = the projection is unreadable: fail closed); returns the projection unchanged.
   */
  seedFromProjection<R extends CoverageProjectionSeed>(
    result: R,
    snapshot: Pick<RuntimeSurfaceSnapshot, 'templates'> | null,
  ): R
  /** C39-E3: mine one observed response for discovery edges. */
  observeExchange(exchange: ResponseExchange): void
  /** C39-E4: settle every `kernel.prove` verdict on its last (by fact-log seq) evidence exchange. */
  observeKernel<K extends KovoScanRuntime['kernel']>(kernel: K): K
  /** C39-E4: settle a proof-script verdict on its decisive probe exchange (`CodingProveHost` `onOutcome`). */
  observeProofScript(outcome: ProofScriptOutcome, probeExchangeId: string | null): void
  /** C39-E5: a repo-relative (or workspace-absolute) file the worker read. */
  observeSourceRead(path: string): void
  /** C39-E5: wrap the sandbox port with a passive workspace read-path observer. */
  observeSandbox(fields: { readonly sandbox?: RuntimeSandboxPort }): {
    readonly sandbox?: RuntimeSandboxPort
  }
  dispose(): void
}

/** Canonical prove-route name (aliases fold onto one family); non-route (v8) families keep their own id. */
const canonicalFamily = (name: string): string =>
  resolveOracleRoute(name)?.canonical ?? name.trim().toLowerCase()
const routedFamily = (name: string): string => {
  const route = resolveOracleRoute(name)
  if (route === null) throw new Error(`coverage: '${name}' is not a routable prove oracle`)
  return route.canonical
}
const ROLE_GUARD = routedFamily('intra_tenant_rbac')

/** Object-level isolation by method safety on every surface, plus the role guard where a guard chain exists. */
const structuralFamilies: HostCoverageLedgerPorts['oracleFamiliesFor'] = surface => [
  tenancyRouteForMethod(surface.method).canonical,
  ...(surface.guarded ? [ROLE_GUARD] : []),
]

// ---- projected static-layer docs (fail closed on malformed rows) ------------------------------------------------

/** Structural slice of the app layer's `/surface/` projection result the ledger seeds from (engine may not import app). */
export interface CoverageProjectionSeed {
  /** The projected `/surface/` directory. */
  readonly dir: string
  readonly routeIr: object | null
  readonly sourceModules: object | null
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
function field<T>(row: unknown, key: string, ok: (v: unknown) => v is T, doc: string): T {
  const v = isRecord(row) ? row[key] : undefined
  if (!ok(v)) throw new Error(`coverage seed: ${doc} row has a malformed '${key}'`)
  return v
}
const isStr = (v: unknown): v is string => typeof v === 'string'
const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isStrList = (v: unknown): v is string[] => Array.isArray(v) && v.every(isStr)
const isWalkTier = (v: unknown): v is 0 | 1 | 2 => v === 0 || v === 1 || v === 2

function surfaceRows(dir: string, name: string, key: string): readonly unknown[] {
  const doc: unknown = JSON.parse(readFileSync(join(dir, name), 'utf8'))
  if (!isRecord(doc) || !Array.isArray(doc[key]))
    throw new Error(`coverage seed: ${name} has no '${key}' array`)
  return doc[key]
}

/**
 * Operation path of a route-IR `opKey` (`<protocol>:<METHOD> <path>[#<op>]`): the record's template plus its operation
 * suffix, so distinct Server Actions (`#action:<export>`) on one page stay distinct surfaces (same key shape the sink
 * hypotheses seed). Fails closed when the key does not name the record's own template.
 */
function opKeyPath(r: unknown): string {
  const pathTemplate = field(r, 'pathTemplate', isStr, 'route-ir.json')
  const { path } = splitLeadOperationKey(field(r, 'opKey', isStr, 'route-ir.json'))
  if (!path.startsWith(pathTemplate))
    throw new Error(`coverage seed: route-ir.json row has a malformed 'opKey'`)
  return path
}

/** `route-ir.json` carries no parameter slots, so every projected route seeds the empty slot shape. */
const routeSeed = (r: unknown): RouteSurfaceSeed => ({
  method: field(r, 'method', isStr, 'route-ir.json'),
  pathTemplate: opKeyPath(r),
  sourceFile: field(r, 'sourceFile', isStr, 'route-ir.json'),
  guardChain: field(r, 'guardChain', isStrList, 'route-ir.json'),
  paramSlots: [],
})
const sinkSeed = (h: unknown): SinkSurfaceSeed => ({
  operationKey: field(h, 'operationKey', isStr, 'sink-hypotheses.json'),
  entrypointFile: field(h, 'entrypointFile', isStr, 'sink-hypotheses.json'),
  suggestedOracle: canonicalFamily(field(h, 'suggestedOracle', isStr, 'sink-hypotheses.json')),
  unboundParams: field(h, 'unboundParams', isStrList, 'sink-hypotheses.json'),
})
const moduleSeed = (m: unknown): SourceModuleRank => ({
  rel: field(m, 'rel', isStr, 'source-modules.json'),
  ext: field(m, 'ext', isStr, 'source-modules.json'),
  score: field(m, 'score', isNum, 'source-modules.json'),
  routeRegistrations: field(m, 'routeRegistrations', isNum, 'source-modules.json'),
  pathLiteralCalls: field(m, 'pathLiteralCalls', isNum, 'source-modules.json'),
  walkTier: field(m, 'walkTier', isWalkTier, 'source-modules.json'),
})

/**
 * Ledger path of a wire template: concrete ids collapse through the canonical normalizer and a canonical protocol opId
 * attaches exactly as an attempt signature keys the live exchange (`withOperationSuffix`), so a prove settles on the
 * seeded obligation; a non-canonical multiplexed opId (`#action:<export>`) is kept verbatim.
 */
export function ledgerTemplatePath(t: RuntimeWireTemplate): string {
  const path = normalizeRouteTemplate(splitOperationSuffix(t.pathTemplate).path)
  const opId = operationProtocolOpId(t.pathTemplate, t.opId)
  if (!opId) return path
  return protocolOpIdOf(opId) ? withOperationSuffix(path, opId) : `${path}#${opId}`
}

const ledgerOperation = (t: RuntimeWireTemplate): string =>
  `${t.method.trim().toUpperCase()} ${ledgerTemplatePath(t)}`

// ---- attempt signatures -----------------------------------------------------------------------------------------

const headerValue = (headers: Readonly<Record<string, string>>, name: string): string =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? ''

/** Top-level body field names (JSON object / form-encoded); `null` when a declared body does not parse. */
function bodyFieldNames(fact: HostExchangeFact): readonly string[] | null {
  const body = fact.rawRequestBody
  if (body === null || body.length === 0) return []
  const type = headerValue(fact.requestHeaders, 'content-type').toLowerCase()
  if (type.includes('x-www-form-urlencoded')) return [...new URLSearchParams(body).keys()]
  if (!type.includes('json')) return []
  try {
    const parsed: unknown = JSON.parse(body)
    return isRecord(parsed) ? Object.keys(parsed) : []
  } catch {
    return null
  }
}

/** Exact attempt signature of one host-recorded exchange (slot NAMES only, never values). */
function attemptSignature(
  fact: HostExchangeFact,
  oracleFamily: string,
  bump: RuntimeCoverageDeps['bump'],
): CoverageObligationSignature | null {
  if (!URL.canParse(fact.url)) return null
  const url = new URL(fact.url)
  const bodyFields = bodyFieldNames(fact)
  if (bodyFields === null) bump('coverage.attempt_body_unparsed')
  const slots = [
    ...[...url.searchParams.keys()].map(name => ({ name, location: 'query' })),
    ...(bodyFields ?? []).map(name => ({ name, location: 'body' })),
  ]
  // A Server Action POST is keyed on its `#next-action:<id>` operation (as the response frontier seeds it).
  const action = headerValue(fact.requestHeaders, 'next-action').trim().toLowerCase()
  return {
    origin: fact.origin,
    method: fact.method,
    pathTemplate: withOperationSuffix(
      normalizeRouteTemplate(url.pathname),
      action ? `next-action:${action}` : '',
    ),
    actorRole: fact.actor ?? ANONYMOUS_PERSONA,
    oracleFamily,
    paramOrBodyShapeHash: paramShapeHash(slots),
  }
}

// ---- passive shell read-path observer ---------------------------------------------------------------------------

/** Workspace file readers whose operands are paths the worker inspected. */
const READ_COMMANDS: ReadonlySet<string> = new Set([
  'cat',
  'sed',
  'head',
  'tail',
  'rg',
  'grep',
  'nl',
  'awk',
  'less',
  'bat',
])
const SHELL_SEGMENT_RE = /\|\||&&|[|;&\n]/
const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/

/** Operand paths of reader commands in a shell line (flags skipped; relative operands resolved against `cwd`). */
function shellReadPaths(command: string, cwd?: string): string[] {
  const paths: string[] = []
  for (const segment of command.split(SHELL_SEGMENT_RE)) {
    const words = segment
      .trim()
      .split(/\s+/)
      .map(w => w.replace(/^["']|["']$/g, ''))
      .filter(w => w.length > 0 && w !== '<')
    const at = words.findIndex(w => !ENV_ASSIGN_RE.test(w))
    if (at < 0 || !READ_COMMANDS.has(posix.basename(words[at]!))) continue
    for (const word of words.slice(at + 1)) {
      if (word.startsWith('-') || word.includes('>')) continue
      paths.push(cwd !== undefined && !word.startsWith('/') ? posix.join(cwd, word) : word)
    }
  }
  return paths
}

// ---- open frontier as wire templates -----------------------------------------------------------------------------

/**
 * The ledger's open frontier (`pending` + `blocked`) as one wire template per distinct operation, so engines rank and
 * project the full host-seeded surface (route IR, sink hypotheses, black-box response edges), not only the captured
 * wire. An operation-suffixed path (`#next-action:<id>`, `#action:<export>`, `#gql:…`) keeps its exact key as `opId`.
 * Operations `wire` (the engine's vault / `/surface/` rows) already carries — compared in ledger-key form, so a
 * concrete-id wire row covers its normalized ledger row — are not re-emitted as id-normalized duplicates.
 */
export function coverageFrontierTemplates(
  coverage: Pick<RuntimeCoveragePort, 'frontier'> | undefined,
  wire: readonly RuntimeWireTemplate[],
): RuntimeWireTemplate[] {
  if (coverage === undefined) return []
  const { pending, blocked } = coverage.frontier()
  const wired = new Set(wire.map(ledgerOperation))
  const byOp = new Map<string, RuntimeWireTemplate>()
  for (const o of [...pending, ...blocked]) {
    const method = o.method.toUpperCase()
    const key = `${method} ${o.pathTemplate}`
    if (byOp.has(key) || wired.has(ledgerOperation(o))) continue
    byOp.set(key, {
      method,
      pathTemplate: o.pathTemplate,
      ...(o.pathTemplate.includes('#') ? { opId: key } : {}),
    })
  }
  return [...byOp.values()]
}

// ---- binding ----------------------------------------------------------------------------------------------------

export function createRuntimeCoverageBinding(deps: RuntimeCoverageDeps): RuntimeCoverageBinding {
  const { factLog, bump } = deps
  const ports: HostCoverageLedgerPorts = {
    actors: deps.personas.map(p => ({ role: p.id, authenticated: p.authenticated })),
    oracleFamiliesFor: structuralFamilies,
  }
  const ledger =
    deps.resume === undefined
      ? new HostCoverageLedger({
          ...ports,
          whiteBox: deps.whiteBox,
          dynamicDiscovery: !deps.whiteBox,
        })
      : HostCoverageLedger.hydrateFromSnapshot(deps.resume, ports)
  if (deps.resume !== undefined) bump('coverage.resumed')
  const gate = new HostCompletionGate(ledger)

  const settle = (fact: HostExchangeFact | undefined, family: string, ev: ProveOutcomeEvidence) => {
    const sig = fact === undefined ? null : attemptSignature(fact, family, bump)
    const settled = sig === null ? null : ledger.recordProveAttempt(sig, ev)
    if (settled === null) {
      bump('coverage.prove_outcomes_unkeyed')
      return
    }
    bump('coverage.prove_outcomes_classified')
    bump(`coverage.prove_outcome.${settled.outcome}`)
  }
  /**
   * One obligation per (multiplexed wire operation, structural oracle family, actor) through the ledger's idempotent
   * `register`, tiered by the same `impactTier` facts as every other seed (no handler / guard chain is known).
   */
  const seedWireTemplates = (templates: readonly RuntimeWireTemplate[]): number => {
    let seeded = 0
    for (const t of templates) {
      if (!operationProtocolOpId(t.pathTemplate, t.opId)) continue // REST rows: route IR / response edges
      const pathTemplate = ledgerTemplatePath(t)
      const method = t.method.trim().toUpperCase()
      const surface: CoverageSurface = {
        origin: deps.origin,
        method,
        pathTemplate,
        paramOrBodyShapeHash: paramShapeHash([]),
        handlerRef: null,
        guarded: false,
        callerControlledInput: false,
      }
      const stateChanging = isStateChangingMethod(method)
      for (const oracleFamily of ports.oracleFamiliesFor(surface)) {
        for (const actor of ports.actors) {
          const facts = {
            stateChanging,
            sinkBound: false,
            guarded: false,
            callerControlledInput: false,
          }
          ledger.register(
            {
              origin: deps.origin,
              method,
              pathTemplate,
              actorRole: actor.role,
              oracleFamily,
              paramOrBodyShapeHash: surface.paramOrBodyShapeHash,
            },
            impactTier({ ...facts, actorAuthenticated: actor.authenticated }),
          )
        }
      }
      seeded += 1
    }
    return seeded
  }
  const inspect = (path: string): void => {
    if (ledger.recordSourceInspection(path)) bump('coverage.source_modules_inspected')
  }

  const port: HostedRuntimeCoveragePort = {
    register: (signature, tier, resumed) => ledger.register(signature, tier, resumed),
    settle: (key, outcome, reasonCode, receiptId) =>
      ledger.settle(key, outcome, reasonCode, receiptId),
    frontier: () => ledger.frontier(),
    yieldDecision: () => ledger.yieldDecision(),
    requestYieldOrComplete: workerId => gate.requestYieldOrComplete(workerId),
    claimNextObligation: workerId => gate.claim(workerId),
    setFamilyPriorityRanks: ranks => gate.setFamilyPriorityRanks(ranks),
    getSummary: () =>
      gate.decision === 'coverage_converged' || gate.decision === 'blocked_fixed_point'
        ? ledger.exportSummary(gate.decision)
        : ledger.exportSummary(),
    exportSnapshot: () => ledger.exportSnapshot(),
  }

  return {
    port,
    seedFromProjection(result, snapshot) {
      if (result.routeIr !== null) {
        const routes = surfaceRows(result.dir, 'route-ir.json', 'records').map(routeSeed)
        bump('coverage.seeded.route_ir', ledger.seedRouteIr(deps.origin, routes))
        const sinks = surfaceRows(result.dir, 'sink-hypotheses.json', 'hypotheses').map(sinkSeed)
        bump('coverage.seeded.sink_hypotheses', ledger.seedSinkHypotheses(deps.origin, sinks))
      }
      if (result.sourceModules !== null) {
        const modules = surfaceRows(result.dir, 'source-modules.json', 'modules').map(moduleSeed)
        bump('coverage.seeded.source_modules', ledger.seedSourceModules(modules))
      }
      if (snapshot === null)
        throw new Error('coverage seed: projected /surface/ snapshot is unreadable')
      bump('coverage.seeded.wire_templates', seedWireTemplates(snapshot.templates))
      return result
    },
    observeExchange(exchange) {
      const edges = extractResponseDiscoveryEdges(exchange)
      if (edges.length === 0) return
      const before = ledger.discoveryStats().observations
      ledger.observeDiscoveryEdges(edges)
      bump('coverage.blackbox.discovery_edges', edges.length)
      const observed = ledger.discoveryStats().observations - before
      if (observed > 0) bump('coverage.blackbox.discovery_observations', observed)
    },
    observeKernel(kernel) {
      return {
        ...kernel,
        async prove(input) {
          const result = await kernel.prove(input)
          const refs = Array.isArray(input?.evidenceRefs) ? input.evidenceRefs : []
          // Minimal fact-log stubs may omit `orderedExchanges`: no ordered exchange => nothing to settle against.
          const ordered =
            typeof factLog?.orderedExchanges === 'function' ? factLog.orderedExchanges(refs) : []
          settle(ordered.at(-1), canonicalFamily(result.oracle), result)
          return result
        },
      }
    },
    observeProofScript(outcome, probeExchangeId) {
      const fact = probeExchangeId === null ? undefined : factLog.getExchange(probeExchangeId)
      settle(fact, canonicalFamily(outcome.oracle), outcome)
    },
    observeSourceRead: inspect,
    observeSandbox(fields) {
      const inner = fields.sandbox
      if (inner === undefined) return fields
      return {
        sandbox: {
          async execBash(req) {
            const res = await inner.execBash(req)
            if (res.exitCode === 0 && res.timedOut !== true) {
              for (const path of shellReadPaths(req.command, req.cwd)) inspect(path)
            }
            return res
          },
        },
      }
    },
    dispose() {
      gate.dispose()
      ledger.dispose()
    },
  }
}
