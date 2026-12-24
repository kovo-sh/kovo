/**
 * C39-W1-A — run-scoped earned-completion coverage binding of the production `Execution` seam bridge
 * (`coding-swarm/seam-runtime-bridge.ts`): ONE wiring of ledger + gate + estimator.
 *
 * Owns the run's `HostCoverageLedger` (which owns the single replay-proof `BlackBoxSaturationEstimator`) and feeds it
 * passively from the host ports — no engine ceremony:
 *   - seeds   projected `source-modules.json` (white-box) and every projected wire template, REST and multiplexed
 *             (`#<protocol>:<opId>`), after every `projectSurface`, or a prior `exportSnapshot()` for `--resume-run`. The
 *             advisory declared-spec `openapi-routes.jsonl` is never seeded: no exchange shows the target serves a spec
 *             row, so an undeployed one would hold `coverage_converged` open forever;
 *   - C39-E3  every broker hop and attached-page navigation is mined by `extractResponseDiscoveryEdges`;
 *   - C39-E4  every `kernel.prove` / proof-script verdict is classified (`classifyProveOutcome`) and settled on the
 *             exact attempt signature of its decisive host-recorded exchange;
 *   - C39-E5  `repo.readSlice` and successful workspace reads through `sandbox.execBash` mark source modules inspected.
 * Oracle families seeded per surface come from structural facts only (RFC 9110 method safety, guard-chain presence),
 * canonicalised through the prove oracle route table.
 */
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { CoverageLedgerSnapshot, CoverageSummary } from '../core/coverage/coverage-summary.ts'
import {
  HostCoverageLedger,
  paramShapeHash,
  type HostCoverageLedgerPorts,
} from '../core/coverage/host-coverage-ledger.ts'
import { operationProtocolOpId } from '../core/coverage/obligation-priority.ts'
import {
  reachedNoProveRound,
  type ProveOutcomeEvidence,
} from '../core/coverage/prove-outcome-classifier.ts'
import type { SourceModuleRank } from '../core/coverage/source-map-frontier.ts'
import type {
  CoverageObligationSignature,
  KovoScanRuntime,
  ProofScriptOutcome,
  RuntimeCoveragePort,
  RuntimeSandboxExecRequest,
  RuntimeSandboxExecResult,
  RuntimeSandboxPort,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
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
import { shellSegmentWords } from './coding-swarm/builtin-command-parser.ts'

/** `rt.coverage`: the ledger port plus the run summary and resumable snapshot. */
export interface HostedRuntimeCoveragePort extends RuntimeCoveragePort {
  getSummary(): CoverageSummary
  /** Versioned ledger snapshot; pass back as `coverageResume` to resume the open frontier. */
  exportSnapshot(): CoverageLedgerSnapshot
}

export interface RuntimeCoverageDeps {
  readonly personas: readonly { readonly id: string; readonly authenticated: boolean }[]
  readonly whiteBox: boolean
  readonly factLog: HostFactLog
  readonly bump: (name: string, delta?: number) => void
  /** Untrusted (`JSON.parse`d) prior `exportSnapshot()`; hydrated fail-closed. */
  readonly resume?: unknown
}

/**
 * A captured wire operation with the approved origin that served it: seeded under that exact origin, the one its
 * attempts key on (`HostExchangeFact.origin`), so a secondary-origin operation is never owed under the primary origin.
 */
export interface CoverageWireSeed extends RuntimeWireTemplate {
  readonly origin: string
}

/** A sandbox port producing `R` (the run port's legacy result, or a swarm shell's `RuntimeSandboxExecOutcome`). */
export interface SandboxPortOf<R extends RuntimeSandboxExecResult> extends RuntimeSandboxPort {
  execBash(req: RuntimeSandboxExecRequest): Promise<R>
}

export interface RuntimeCoverageBinding {
  readonly port: HostedRuntimeCoveragePort
  /**
   * Seed the ledger from the projected `/surface/` static layers plus the read-back snapshot's wire
   * templates (`null` = the projection is unreadable: fail closed); returns the projection unchanged.
   */
  seedFromProjection<R extends CoverageProjectionSeed>(
    result: R,
    snapshot: { readonly templates: readonly CoverageWireSeed[] } | null,
  ): R
  /**
   * Seed white-box source modules (`indexSourceModules` ranks) as uninspected obligations; idempotent per repo-relative
   * path, so the live bridge's boot seed and a later `/surface/` projection seed never double-count.
   */
  seedSourceModules(modules: readonly SourceModuleRank[]): void
  /** C39-E3: mine one observed response for discovery edges. */
  observeExchange(exchange: ResponseExchange): void
  /** C39-E4: settle every `kernel.prove` verdict on its last (by fact-log seq) evidence exchange. */
  observeKernel<K extends KovoScanRuntime['kernel']>(kernel: K): K
  /** C39-E4: settle a proof-script verdict on its decisive probe exchange (`CodingProveHost` `onOutcome`). */
  observeProofScript(outcome: ProofScriptOutcome, probeExchangeId: string | null): void
  /** C39-E5: a repo-relative (or workspace-absolute) file the worker read. */
  observeSourceRead(path: string): void
  /**
   * C39-E5: wrap the sandbox port with a passive workspace read-path observer. The producer's result type passes
   * through untouched (a workspace shell's `RuntimeSandboxExecOutcome` stays the lossless ADT).
   */
  observeSandbox<R extends RuntimeSandboxExecResult>(fields: {
    readonly sandbox?: SandboxPortOf<R>
  }): { readonly sandbox?: SandboxPortOf<R> }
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

function surfaceRows(dir: string, name: string, key: string): readonly unknown[] {
  const doc: unknown = JSON.parse(readFileSync(join(dir, name), 'utf8'))
  if (!isRecord(doc) || !Array.isArray(doc[key]))
    throw new Error(`coverage seed: ${name} has no '${key}' array`)
  return doc[key]
}

const moduleSeed = (m: unknown): SourceModuleRank => ({
  rel: field(m, 'rel', isStr, 'source-modules.json'),
  ext: field(m, 'ext', isStr, 'source-modules.json'),
  score: field(m, 'score', isNum, 'source-modules.json'),
  routeRegistrations: field(m, 'routeRegistrations', isNum, 'source-modules.json'),
  pathLiteralCalls: field(m, 'pathLiteralCalls', isNum, 'source-modules.json'),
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

// ---- attempt signatures -----------------------------------------------------------------------------------------

const headerValue = (headers: Readonly<Record<string, string>>, name: string): string =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? ''

/** Top-level body field names (JSON object / form-encoded); `null` when a declared body does not parse. */
function bodyFieldNames(fact: HostExchangeFact): readonly string[] | null {
  const body = fact.rawRequestBody
  if (body === null || body.length === 0) return []
  // systemic-7f3a7c1298: a body under an unrecorded header plane has no declared media type to parse by.
  if (fact.requestHeaders === null) return null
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
  // Keyed on the host-stamped operation (C42-W1-09, decoded once at custody): a multiplexed exchange keeps its protocol
  // opId (`#gql:<op>`, `#next-action:<id>`, `#jsonrpc:<m>`, ...), so distinct operations on one URL never collapse.
  const { opId } = splitOperationSuffix(fact.operation.operationKey)
  return {
    origin: fact.origin,
    method: fact.method,
    pathTemplate: withOperationSuffix(normalizeRouteTemplate(url.pathname), opId),
    actorRole: fact.actor ?? ANONYMOUS_PERSONA,
    oracleFamily,
    paramOrBodyShapeHash: paramShapeHash(slots),
  }
}

// ---- passive shell read-path observer ---------------------------------------------------------------------------

/** Workspace file readers whose operands are paths the worker inspected. */
const READ_COMMANDS: Readonly<Record<string, true>> = {
  cat: true,
  sed: true,
  head: true,
  tail: true,
  rg: true,
  grep: true,
  nl: true,
  awk: true,
  less: true,
  bat: true,
}
/** The script operand of `bash -c '...'` / `sh -lc '...'`, else `undefined`. */
function nestedShellScript(words: readonly string[]): string | undefined {
  const name = posix.basename(words[0] ?? '')
  if (name !== 'bash' && name !== 'sh') return undefined
  const at = words.findIndex(w => /^-[a-z]*c$/.test(w))
  return at < 0 ? undefined : words[at + 1]
}

/**
 * Operand paths of reader commands in a shell line (flags skipped; relative operands resolved against `cwd`). Segments
 * come from the shared shell lexer, so `rg "a|b" x.ts` is one command; a line it cannot lex credits nothing.
 */
export function shellReadPaths(command: string, cwd?: string): string[] {
  const paths: string[] = []
  for (const words of shellSegmentWords(command) ?? []) {
    const nested = nestedShellScript(words)
    if (nested !== undefined) paths.push(...shellReadPaths(nested, cwd))
    if (!Object.hasOwn(READ_COMMANDS, posix.basename(words[0] ?? ''))) continue
    for (const word of words.slice(1)) {
      if (word === '' || word === '<' || word.startsWith('-') || word.includes('>')) continue
      paths.push(cwd !== undefined && !word.startsWith('/') ? posix.join(cwd, word) : word)
    }
  }
  return paths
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

  const settle = (fact: HostExchangeFact | undefined, family: string, ev: ProveOutcomeEvidence) => {
    // A dry-run checklist / preflight refusal / origin outage ran no kernel round: counted apart, never an attempt.
    if (reachedNoProveRound(ev)) return bump('coverage.prove_outcomes_no_round')
    const sig = fact === undefined ? null : attemptSignature(fact, family, bump)
    const settled = sig === null ? null : ledger.recordProveAttempt(sig, ev)
    if (settled === null) {
      bump('coverage.prove_outcomes_unkeyed')
      return
    }
    bump('coverage.prove_outcomes_classified')
    bump(`coverage.prove_outcome.${settled.outcome}`)
  }
  /** Seed every captured wire operation (REST and multiplexed); returns the operations that added owed work. */
  const seedWireTemplates = (templates: readonly CoverageWireSeed[]): number =>
    templates.filter(t => {
      const op = { origin: t.origin, method: t.method, pathTemplate: ledgerTemplatePath(t) }
      return ledger.seedWireOperation(op) > 0
    }).length
  const seedSourceModules = (modules: readonly SourceModuleRank[]): void => {
    bump('coverage.seeded.source_modules', ledger.seedSourceModules(modules))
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
    getSummary: () => ledger.exportSummary(),
    exportSnapshot: () => ledger.exportSnapshot(),
  }

  return {
    port,
    seedSourceModules,
    seedFromProjection(result, snapshot) {
      if (result.sourceModules !== null)
        seedSourceModules(surfaceRows(result.dir, 'source-modules.json', 'modules').map(moduleSeed))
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
      ledger.dispose()
    },
  }
}
