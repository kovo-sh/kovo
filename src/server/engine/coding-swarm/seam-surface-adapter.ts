/**
 * The engine side of the run's one surface ledger (`RunSurfaceLedger`, `rt.surfaceLedger`). It feeds the ledger every
 * operation the run learns of (declared specs, served specs, browser frames, source-attested routes) and every answer
 * its hops drew, and appends one raw JSONL line per explored exchange to `/kovo-shared/route-ledger.jsonl` (`O_APPEND`,
 * never rewritten: workers slice it with `jq` / `rg`). It holds no second copy of the surface: `route-coverage.json`,
 * the footer counts and every differential below are reads of the ledger.
 *
 * A fold returns the arithmetic differentials its operations hold, whichever lane drew the answers, that no fold returned yet:
 * a status-bucket split (unauthenticated against the rest, and among authenticated principals), and a state-changing
 * method answered 2xx for two or more personas. Raw wire facts only (Harness Law 3): no verdict, no coaching, no gate.
 *
 * Each wire anomaly (`WireAnomalyKind`: those differentials, a full-body foreign canary, a `3xx` to the minted redirect
 * canary, a browser template no round sent) must rest on host fact-log exchange ids (browser: the capture's
 * `visit#L<line>` ref) or it fails closed (`wire_lead.unbound`). Each bound anomaly no settled verdict retired is handed
 * ONCE to `onAnomaly` (a count and an acquittal guard, never a board post). Settlements come solely from
 * `proveDispositionOf`, keyed by origin, operation AND oracle, and retire an anomaly only as its kind's `ANOMALY_RETIREMENT` row allows.
 */
import { join } from 'node:path'
import type {
  OperationIdentity,
  OperationSpelling,
  ScopedOperationKey,
} from '../../core/coverage/operation-identity.ts'
import {
  classifyProveSettlement,
  reachedNoProveRound,
  proofSettlementStateOf,
} from '../../core/coverage/prove-outcome-classifier.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import {
  surfaceOutcomeOf,
  type ObservedMountFact,
  type SurfaceAnswer,
  type SurfaceDiscoverySource,
  type SurfaceOperationRecord,
  type SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  ExplorePriorRow,
  ExploreScriptExchange,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import { sentSpellingOf, type CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import { verticalCanaryHitsOf } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import { declaredTemplateOf } from '../../discovery/declared-spec-operation.ts'
import {
  declaredMultiplexOf,
  multiplexSuffixOf,
} from '../../discovery/route-ir/declared-spec-routes.ts'
import { frontierItemsOf, type FrontierItem, type SourceDirRow } from './board-frontier.ts'
import { CodeGraphFrontier, type GraphAvailability } from './code-graph-frontier.ts'
import { DeclaredGraphqlSurface, type DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import {
  MethodSiblingFrontier,
  wasSent,
  type GetOnlyPathRow,
  type MethodSiblings,
  type SiblingPersona,
  type UnsentAllowedRow,
  type UnsentMutatingRow,
} from './method-sibling-frontier.ts'
import type { Phase0ServedDocument } from './phase0-served-spec-rows.ts'
import { attestedOperationOf, type ProveDisposition } from './prove-rejection-disposition.ts'
import { OPENAPI_ROUTES_DOC, type OpenapiRouteRow } from './seam-surface.ts'
import {
  differentialsOf,
  renderSighting,
  RouteLedgerSettlement,
  type OperationDifferential,
  type RouteLedgerFactKind,
  type WireAnomaly,
} from './seam-surface-anomaly.ts'
import {
  servedDocumentKey,
  servedSpecOpsOf,
  type ServedSpecFold,
  type ServedSpecScan,
} from './served-openapi-ops.ts'
import { hopFactsOf, RoutePriorIndex, type RouteHop, type RouteUniverse } from './swarm-hop-tap.ts'
import {
  unprovedOperationsOf,
  unprovedTallyOf,
  type CrossPersonaRow,
  type OpenOperationRow,
  type PartlyJudgedRow,
  type RedirectOnlyRow,
  type RefusedCollectionRow,
  type SinglePersonaRow,
  type UnprovedOperationRow,
  type UnprovedTally,
} from './unproved-operations.ts'
import { isMissingFile, readFrom, wireIndexFrameOf } from './wire-index-tail.ts'

/** `/kovo-shared/<file>`: one raw JSONL line per explored exchange of the whole run. */
export const ROUTE_LEDGER_FILE = 'route-ledger.jsonl'

/** One route named by its method and path template (a declared-spec row or a source-read route). */
interface NamedRoute {
  readonly method: string
  /** A rooted template, or an absolute one for an operation off the run's target. */
  readonly pathTemplate: string
}

/** One operation of the run's surface as `route-coverage.json` lists it: every raw fact the ledger holds on it. */
export interface SurfaceOperationRow {
  /** `METHOD /template[?dispatch][#protocol-op]`, parameters and ids as `:id`. */
  readonly op: string
  readonly origin: CanonicalOrigin
  /** `unsent`: something named it and no request reached it yet. */
  readonly state: 'unsent' | 'sent'
  /** What named it (`[]`: only the wire did). */
  readonly sources: readonly SurfaceDiscoverySource[]
  /** Each distinct answer: who asked, whether authenticated, and the exchange that shows it. */
  readonly authEvidence: readonly SurfaceAnswer[]
  readonly proofs: readonly SurfaceProof[]
  readonly liveExemplar: string | null
}

/** Every operation (first-seen order), mount sighting and raw spec / file fact: complete, unclipped, never a gate. */
export interface SurfaceCoverage {
  readonly operations: readonly SurfaceOperationRow[]
  readonly mounts: readonly ObservedMountFact[]
  /** `UnprovedOperations`, spelled as the footer spells each count. */
  readonly unproved_source_routes: readonly UnprovedOperationRow[]
  readonly unproved_cross_persona_2xx: readonly CrossPersonaRow[]
  readonly unproved_single_persona_2xx: readonly SinglePersonaRow[]
  readonly unproved_redirect_only: readonly RedirectOnlyRow[]
  readonly unproved_delete_beside_collection_403: readonly RefusedCollectionRow[]
  readonly partly_judged: readonly PartlyJudgedRow[]
  /** Every operation with a proof family still open: the `OP` rows of `kovo-board open`, claimed ones included. */
  readonly open_operations: readonly OpenOperationRow[]
  /** `MethodSiblings`: writes nobody sent, paths only `GET` tried, and server-declared methods nobody tried. */
  readonly unsent_mutating_ops: readonly UnsentMutatingRow[]
  readonly get_only_paths: readonly GetOnlyPathRow[]
  readonly unsent_allowed_methods: readonly UnsentAllowedRow[]
  /** `RunSurfaceSnapshot.declaredSpecOps` plus the unplaced GraphQL operations, spelled as the footer spells it. */
  readonly declared_spec_ops: number
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplaced_graphql_operations: readonly DeclaredGraphqlRow[]
  /** `RunSurfaceSnapshot.unanchoredSiblingFiles`: every path the footer's count stands for. */
  readonly unanchored_sibling_files: readonly string[]
  /** Directories holding a file the code graph indexed and no file a verified anchor names (`null`: no graph). */
  readonly unvisited_graph_dirs: readonly string[] | null
  /** Source files the code graph indexed, or has no grammar for, that no verified anchor names (`null`: no graph). */
  readonly unvisited_graph_files: readonly string[] | null
  /** Every indexed directory with its raw file counts: the `DIR` rows of `kovo-board open` (`null`: no graph). */
  readonly source_dirs: readonly SourceDirRow[] | null
}

/** Raw surface counts (the footer's `unproved_*`, `siblings`, and `route_ledger` through `unvisited_graph_files`). */
export interface RouteLedgerTally {
  /** Operations no kernel round has judged yet, by what is known of them. */
  readonly unproved: UnprovedTally
  /** Distinct operations something named. */
  readonly discovered: number
  /** Distinct operations a request reached. */
  readonly wireSent: number
  /** Distinct operations something named and no request reached. */
  readonly unsent: number
  /** Distinct operations the wire answered `2xx` / `3xx`. */
  readonly live: number
  /** Answered sends per effective HTTP method (every send counted, not distinct operations; unsent methods absent). */
  readonly verbsSent: Readonly<Record<string, number>>
  /** Paths `GET` was sent to and no state-changing method was. */
  readonly getOnlyPaths: number
  /** Paths whose server declared a method in `Allow` that no request used there. */
  readonly unsentAllowedPaths: number
  /** The rows behind `unsent_mutating_ops`, `get_only_paths` and `unsent_allowed_methods`. */
  readonly siblings: MethodSiblings
  /** Distinct operations a declared or served spec names, the unplaced GraphQL ones included. */
  readonly declaredSpecOps: number
  /** Files beside a route's handler file that hold no registered route. */
  readonly unanchoredSiblingFiles: number
  /** Unvisited over indexed code-graph directories and files (`null`: the run has no ready graph). */
  readonly codeGraph: UnvisitedGraphTally | null
}

/** The counts behind `unvisited_graph_dirs` / `unvisited_graph_files`. */
export interface UnvisitedGraphTally {
  readonly unvisitedDirs: number
  readonly indexedDirs: number
  readonly unvisitedFiles: number
  readonly indexedFiles: number
}

/** One cross-round differential on one exact operation; `sightings` in first-seen order. */
export interface RouteLedgerFact {
  readonly kind: RouteLedgerFactKind
  /** `METHOD /template`, the template absolute off the run's target. */
  readonly route: string
  readonly sightings: readonly SurfaceAnswer[]
}

/** The differentials one fold newly opened (`[]`: nothing changed across rounds). */
export interface RouteLedgerDelta {
  readonly roundId: string
  readonly facts: readonly RouteLedgerFact[]
  /** What the run had drawn on the round's operations before it, from every tapped hop (floor and proofs included). */
  readonly prior: readonly ExplorePriorRow[]
  /** The universes the round's sends reached (`RoundHops.universes`). */
  readonly universes: readonly RouteUniverse[]
}

/** One explore round to fold: its exchanges, the run's configured persona count, and the run plane host dir. */
export interface RouteLedgerFold {
  readonly workerId: string
  readonly roundId: string
  readonly exchanges: readonly ExploreScriptExchange[]
  readonly personaCount: number
  /** Host directory of the run-shared plane (`/kovo-shared`) the JSONL line lands in. */
  readonly plane: string
}

export interface RunSurfaceAdapterOptions {
  readonly target: string
  /** The run's one surface ledger: the adapter records into it and never keeps a copy. */
  readonly ledger: RunSurfaceLedger
  readonly counter: (name: string, delta?: number) => void
  /** The run's attested persona roster (`SwarmFloorPersona`): tags sightings `authenticated`, tells admins apart. */
  readonly personas: readonly SiblingPersona[]
  /** Receives each bound, unretired anomaly exactly once. */
  readonly onAnomaly: (anomaly: WireAnomaly) => void
}

/** The live answers of one operation: any other cites an exchange this session cannot replay. */
const liveAnswersOf = (o: SurfaceOperationRecord): SurfaceAnswer[] =>
  o.answers.filter(a => a.phase === 'live')

/** `route` without its dispatch query and protocol op: the transport several operations may share. */
const transportOf = (key: string): string => splitOperationSuffix(key).path.split('?', 1)[0]!

/** One named route on its own origin (`target` for a rooted template); its placeholders stay as spelled. */
function spellingOf({ method, pathTemplate }: NamedRoute, target: string): OperationSpelling {
  const scheme = pathTemplate.startsWith('/') ? -1 : pathTemplate.indexOf('://')
  if (scheme < 0) return { origin: target, method, path: pathTemplate }
  // Sliced, never parsed: a URL parse would percent-encode `{id}`.
  const slash = pathTemplate.indexOf('/', scheme + 3)
  return slash < 0
    ? { origin: pathTemplate, method, path: '/' }
    : { origin: pathTemplate.slice(0, slash), method, path: pathTemplate.slice(slash) }
}

/** A spec row's identity: the ledger key drops a query no wire request is keyed by, the row's own suffix keeps it. */
const publishedSpecKeyOf = (key: ScopedOperationKey, { pathTemplate }: NamedRoute): string =>
  `${key} ${multiplexSuffixOf(declaredMultiplexOf(pathTemplate))}`

/** The operation a tapped hop was stamped with, on the origin it reached. */
const hopSpellingOf = (hop: RouteHop): OperationSpelling => ({
  origin: hop.origin,
  method: hop.method,
  path: hop.surfacePath,
})

/** The concrete path a tapped hop proves live (`null`: not a `2xx`, a lab fork's, or a host value was scrubbed out of it). */
function liveExemplarOf(hop: RouteHop): string | null {
  if (hop.status < 200 || hop.status >= 300 || hop.fork.kind !== 'canonical') return null
  return hop.wireRoute.split('/').includes(':id') ? null : hop.wireRoute
}

/** Run-scoped: one per run, shared by every worker. */
export class RunSurfaceAdapter {
  private readonly ledger: RunSurfaceLedger
  private readonly target: CanonicalOrigin
  /** Answered sends per effective method: each tapped hop once, plus each folded exchange no tap saw. */
  private readonly verbsSent = new Map<string, number>()
  /** Last rendered fact per operation, kind and universe: a fact resurfaces only when its sightings change. */
  private readonly surfaced = new Map<string, string>()
  private readonly settlement: RouteLedgerSettlement
  /** Declared operations (`publishedSpecKeyOf`) whose row this run's `openapi-routes.jsonl` already holds. */
  private readonly publishedSpecOps = new Set<string>()
  private readonly servedSpecs: ServedSpecScan
  /** Bytes of the run's `wire-index.jsonl` already folded (complete lines only). */
  private wireIndexOffset = 0
  /** Every tapped hop by operation: what the run drew before a round (`RouteLedgerDelta.prior`). */
  private readonly priors: RoutePriorIndex
  private readonly codeGraph: CodeGraphFrontier
  private readonly siblings: MethodSiblingFrontier
  private readonly graphql = new DeclaredGraphqlSurface()
  private readonly counter: (name: string, delta?: number) => void
  private readonly authenticated: ReadonlySet<string>
  private readonly onAnomaly: (anomaly: WireAnomaly) => void

  constructor(o: RunSurfaceAdapterOptions) {
    const target = toCanonicalOrigin(o.target)
    if (target === null) throw new Error(`run surface: '${o.target}' is not an http(s) target`)
    this.target = target
    this.ledger = o.ledger
    this.priors = new RoutePriorIndex(target)
    this.servedSpecs = {
      target,
      wireOrigins: new Set<string>([target]),
      digests: new Set(),
      recordMount: path => this.recordServedMount(path),
      counter: o.counter,
    }
    this.counter = o.counter
    this.codeGraph = new CodeGraphFrontier(o.counter)
    this.settlement = new RouteLedgerSettlement(target, o.counter)
    this.siblings = new MethodSiblingFrontier(o.personas)
    this.authenticated = new Set(o.personas.filter(p => p.authenticated).map(p => p.id))
    this.onAnomaly = o.onAnomaly
  }

  /**
   * One settled prove's disposition: a `confirmed` / operation-scoped `not_applicable` verdict closes its method-exact
   * operation under its oracle and retires the handed-off anomalies in that verdict's scope (`RouteLedgerSettlement`). A
   * prove that settled nothing (a refused actor, a setup gap, a transient failure), a read's included, closes nothing.
   */
  settleProve(d: ProveDisposition): void {
    this.settlement.settle(d)
  }

  /** Record the plane's `openapi-routes.jsonl` rows (`planeOpenapiRoutesOf`) as `declared_spec` operations. */
  seedDeclaredRoutes(rows: readonly NamedRoute[]): void {
    for (const r of rows) {
      const key = this.discover(spellingOf(r, this.target), 'declared_spec')
      if (key !== null) this.publishedSpecOps.add(publishedSpecKeyOf(key, r))
    }
    this.counter('route_ledger.declared_routes_seeded', rows.length)
  }

  /**
   * Take the repo's declared GraphQL root fields (`planeDeclaredGraphqlOf`): each waits for the path that serves it, which a
   * resumed run's earlier answers may already show.
   */
  seedDeclaredGraphql(rows: readonly DeclaredGraphqlRow[]): void {
    if (rows.length === 0) return
    this.graphql.seed(rows)
    for (const { identity, answers } of this.ledger.snapshot().operations)
      for (const { status } of answers) this.placeGraphql(identity, status)
  }

  /** Record the declared GraphQL operations an answered request shows the path of. */
  private placeGraphql(identity: OperationIdentity, status: number): void {
    if (status < 200 || status >= 300) return
    const { origin, operations } = this.graphql.observe(identity)
    for (const op of operations)
      this.discover(
        { origin, method: 'POST', path: declaredTemplateOf(op, origin) },
        'declared_spec',
      )
    if (operations.length > 0)
      this.counter('route_ledger.graphql_operations_placed', operations.length)
  }

  /**
   * Record routes a worker read in the source, as the source spells them (a mount is its own fact, never a prefix).
   * Returns the rows the ledger took.
   */
  declareSource(rows: readonly NamedRoute[]): ReadonlySet<NamedRoute> {
    const taken = new Set<NamedRoute>()
    for (const r of rows)
      if (this.discover(spellingOf(r, this.target), 'source_attested') !== null) taken.add(r)
    this.counter('route_ledger.source_routes_registered', rows.length)
    return taken
  }

  /** Record that the file a taken route is anchored at spells its words (`sourceSpellsRoute`). */
  recordSourceSpelling(row: NamedRoute): void {
    if (this.ledger.recordSourceSpelling(spellingOf(row, this.target)).kind === 'recorded')
      this.counter('route_ledger.source_routes_spelled')
  }

  /** Record the handler file of a route the ledger took; an unreadable directory is counted, never an empty one. */
  recordRouteFile(file: string, filesIn: (dir: string) => readonly string[]): void {
    try {
      this.ledger.recordRouteFile(file, filesIn)
    } catch {
      this.counter('route_ledger.route_dir_unreadable')
    }
  }

  /** Record the file a followed lead's verified anchor names. */
  recordLeadFile(file: string): void {
    this.ledger.recordLeadFile(file)
  }

  /** Keep the repo-relative paths a successful shell command of a session named (`source_dirs[].readFiles`). */
  noteNamedSource(paths: readonly string[]): void {
    this.codeGraph.noteNamed(paths)
  }

  /** Bind the reader of the plane's code graph, whose indexed files the unvisited lists start from. */
  bindCodeGraph(read: () => GraphAvailability): void {
    this.codeGraph.bind(read)
  }

  /**
   * Live wire OpenAPI feedback: every `2xx` exchange whose full archived body (JSON or YAML) is an OpenAPI 3.x / Swagger 2.x
   * document records its operations (`servers[0].url` pathname / `basePath` mounted) as `served_spec` and appends their
   * rows to the plane's `openapi-routes.jsonl` (created when not yet published). Any other body is ignored, an unarchived
   * or clipped body is never parsed (`route_ledger.served_body_*`, fail closed).
   */
  foldServedSpecs(f: ServedSpecFold): void {
    const rows: OpenapiRouteRow[] = []
    for (const { row } of servedSpecOpsOf(f, this.servedSpecs)) {
      const key = this.discover(spellingOf(row, this.target), 'served_spec')
      if (key === null) continue
      const published = publishedSpecKeyOf(key, row)
      if (this.publishedSpecOps.has(published)) continue
      this.publishedSpecOps.add(published)
      rows.push(row)
    }
    if (rows.length === 0) return
    this.counter('route_ledger.served_spec_ops', rows.length)
    mkdirShared(f.plane) // a live-captured spec always persists, published or not
    appendLineShared(join(f.plane, OPENAPI_ROUTES_DOC), rows.map(r => JSON.stringify(r)).join('\n'))
  }

  /** Mark the documents Phase-0 already published as folded (a worker re-reading one adds no rows) and keep their mounts. */
  seedServedSpecDocuments(documents: readonly Phase0ServedDocument[]): void {
    for (const { bodyDigest, mount } of documents) {
      this.servedSpecs.digests.add(servedDocumentKey(this.target, bodyDigest))
      if (mount !== null) this.recordServedMount(mount)
    }
  }

  /**
   * Fold the complete wire-index lines appended since the previous fold (a missing file has no frames yet): each
   * template no explore round has sent opens an `unexplored_template` anomaly bound to its capture line.
   */
  foldWireIndex(file: string): void {
    let bytes: Buffer
    try {
      bytes = readFrom(file, this.wireIndexOffset)
    } catch (err) {
      if (isMissingFile(err)) return
      this.counter('wire_lead.wire_index_read_error')
      return
    }
    const end = bytes.lastIndexOf(0x0a) // a line still being appended waits for the next fold
    if (end < 0) return
    this.wireIndexOffset += end + 1
    for (const line of bytes.subarray(0, end).toString('utf8').split('\n'))
      if (line.trim() !== '') this.foldWireIndexLine(line)
  }

  private foldWireIndexLine(line: string): void {
    let rec: unknown
    try {
      rec = JSON.parse(line)
    } catch {
      this.counter('wire_lead.wire_index_unparsable')
      return
    }
    const f = wireIndexFrameOf(rec)
    const url = f === null ? null : URL.parse(f.url, this.target)
    if (f === null || url === null) {
      this.counter('wire_lead.wire_index_unparsable')
      return
    }
    // The frame's own decoded operation; one carrying a host marker is dropped, as the hop tap drops it.
    const { opId } = splitOperationSuffix(f.operationKey)
    const path = withOperationSuffix(`${url.pathname}${url.search}`, opId)
    const spelling = { origin: url.origin, method: f.method, path }
    const key = this.discover(spelling, 'wire_index')
    const known = key === null ? null : this.ledger.operation(key)
    if (known !== null && f.status !== null) this.placeGraphql(known.identity, f.status)
    if (known === null || wasSent(known)) return
    const { origin, operation } = known.identity
    // Handed off already: the per-line transport scan below is only worth it once.
    if (this.settlement.holds('unexplored_template', { origin, route: operation.key })) return
    if (this.transportSent(known.identity)) return
    const bound = f.visit !== null && f.line !== null
    this.open(known.identity, {
      kind: 'unexplored_template',
      exchangeIds: bound ? [`${f.visit}#L${f.line}`] : [],
      origin: { kind: 'browser', visit: f.visit ?? '', line: f.line ?? 0 },
      detail: `browser persona=${f.persona ?? 'none'}${this.authTag(f.persona)} status=${f.status}`,
    })
  }

  /** Whether `at` names a bare transport (a browser frame without a protocol op) some sent operation rides on. */
  private transportSent({ key, operation }: OperationIdentity): boolean {
    if (operation.dispatch !== '' || operation.opId !== '') return false
    return this.ledger
      .snapshot()
      .operations.some(o => transportOf(o.identity.key) === key && wasSent(o))
  }

  private discover(
    spelling: OperationSpelling,
    source: SurfaceDiscoverySource,
  ): ScopedOperationKey | null {
    const out = this.ledger.recordDiscovery({ ...spelling, source })
    if (out.kind === 'recorded') return out.key
    this.counter(`route_ledger.discovery_${out.reason}`)
    return null
  }

  private recordServedMount(path: string): void {
    // `''`: the document declares its operations at the root.
    this.ledger.recordMount({ kind: 'served_spec', origin: this.target, path: path || '/' })
  }

  private authTag(persona: string | null): string {
    return persona !== null && this.authenticated.has(persona) ? ':auth' : ':unauth'
  }

  /**
   * Hand one anomaly to the sink once per kind and operation: an empty / blank exchange id fails closed
   * (`wire_lead.unbound`, retried by a later bound sighting), an operation a settled verdict already
   * answered for this kind is never handed off.
   */
  private open(
    { origin, operation }: OperationIdentity,
    a: Omit<WireAnomaly, 'servedBy' | 'route'>,
  ): void {
    if (a.exchangeIds.length === 0 || a.exchangeIds.some(id => id.trim() === '')) {
      this.counter('wire_lead.unbound')
      return
    }
    const route = operation.key
    if (!this.settlement.admit(a.kind, { origin, route })) return
    this.counter('wire_lead.posted')
    if (a.kind === 'unexplored_template') this.counter('wire_lead.browser_unexplored')
    this.onAnomaly({ ...a, servedBy: { origin, target: origin === this.target }, route })
  }

  private countVerb(method: string): void {
    this.verbsSent.set(method, (this.verbsSent.get(method) ?? 0) + 1)
  }

  /** Raw operation and per-method send counts: `0` / `0` is an empty ledger, never a covered one. */
  tally(): RouteLedgerTally {
    const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = this.ledger.snapshot()
    const count = (is: (o: SurfaceOperationRecord) => boolean): number =>
      operations.filter(is).length
    const graph = this.codeGraph.unvisited(this.ledger.anchoredFiles())
    const siblings = this.siblings.read(operations, mounts)
    return {
      unproved: unprovedTallyOf(unprovedOperationsOf(operations, mounts)),
      discovered: count(o => o.sources.length > 0),
      wireSent: count(wasSent),
      unsent: count(o => !wasSent(o)),
      live: count(o => o.answers.some(a => a.status >= 200 && a.status < 400)),
      verbsSent: Object.fromEntries(this.verbsSent),
      getOnlyPaths: siblings.getOnlyPaths.length,
      unsentAllowedPaths: siblings.unsentAllowed.length,
      siblings,
      declaredSpecOps: declaredSpecOps + this.graphql.unplaced().length,
      unanchoredSiblingFiles: unanchoredSiblingFiles.length,
      codeGraph:
        graph === null
          ? null
          : {
              unvisitedDirs: graph.dirs.length,
              indexedDirs: graph.indexedDirs,
              unvisitedFiles: graph.files.length,
              indexedFiles: graph.indexedFiles,
            },
    }
  }

  /** Every raw operation row, mount sighting and spec / file fact in one read (the `route-coverage.json` spill). */
  coverage(): SurfaceCoverage {
    const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = this.ledger.snapshot()
    const anchored = this.ledger.anchoredFiles()
    const graph = this.codeGraph.unvisited(anchored)
    const unproved = unprovedOperationsOf(operations, mounts)
    const unplaced = this.graphql.unplaced()
    const { unsentMutating, getOnlyPaths, unsentAllowed } = this.siblings.read(operations, mounts)
    return {
      operations: operations.map(o => ({
        op: o.identity.operation.key,
        origin: o.identity.origin,
        state: wasSent(o) ? 'sent' : 'unsent',
        sources: o.sources,
        authEvidence: o.answers,
        proofs: o.proofs,
        liveExemplar: o.liveExemplar,
      })),
      mounts,
      unproved_source_routes: unproved.sourceRoutes,
      unproved_cross_persona_2xx: unproved.crossPersona2xx,
      unproved_single_persona_2xx: unproved.singlePersona2xx,
      unproved_redirect_only: unproved.redirectOnly,
      unproved_delete_beside_collection_403: unproved.deleteBesideCollection403,
      partly_judged: unproved.partlyJudged,
      open_operations: unproved.open,
      unsent_mutating_ops: unsentMutating,
      get_only_paths: getOnlyPaths,
      unsent_allowed_methods: unsentAllowed,
      declared_spec_ops: declaredSpecOps + unplaced.length,
      unplaced_graphql_operations: unplaced,
      unanchored_sibling_files: unanchoredSiblingFiles,
      unvisited_graph_dirs: graph?.dirs ?? null,
      unvisited_graph_files: graph?.files ?? null,
      source_dirs: this.codeGraph.dirRows(anchored),
    }
  }

  /** The run's open work, one typed row each (`kovo-board open`). */
  frontier(): readonly FrontierItem[] {
    const { operations, mounts } = this.ledger.snapshot()
    const { unsentMutating, unsentAllowed } = this.siblings.read(operations, mounts)
    return frontierItemsOf({
      open: unprovedOperationsOf(operations, mounts).open,
      unsentMutating,
      unsentAllowed,
      dirs: this.codeGraph.dirRows(this.ledger.anchoredFiles()),
    })
  }

  foldExplore(fold: RouteLedgerFold): RouteLedgerDelta {
    const lines: string[] = []
    const touched = new Set<ScopedOperationKey>()
    const { workerId, roundId } = fold
    const ids = fold.exchanges.map(ex => ex.exchangeId)
    const { byExchange, prior, universes } = this.priors.claimRound(workerId, roundId, ids)
    for (const ex of fold.exchanges) {
      const hop = byExchange.get(ex.exchangeId)
      // The tapped hop's scrubbed route: `ex.path` is the resolved wire path and may spell a round mint.
      const url = URL.parse(
        hop === undefined ? ex.path : `${hop.origin}${hop.wireRoute}`,
        this.target,
      )
      // The tapped hop's effective method (an override carrier applied); the JSONL line keeps the raw wire one.
      const method = hop?.method ?? canonicalMethod(ex.method)
      const identified =
        url === null
          ? null
          : this.ledger.identityOf(
              hop === undefined
                ? { origin: url.origin, method, path: url.pathname }
                : hopSpellingOf(hop),
            )
      if (url === null || identified?.kind !== 'identified') {
        this.counter('route_ledger.unparsable_exchange_path')
        continue
      }
      if (hop === undefined) this.countVerb(method) // a tapped hop was counted when it landed (`recordHop`)
      const { persona, status, bodyDigest, bytes, exchangeId } = ex
      const locationTemplate =
        hop === undefined ? (ex.redirectLocationTemplate ?? null) : hop.redirectLocationTemplate
      lines.push(
        JSON.stringify({
          workerId,
          roundId,
          method: canonicalMethod(ex.method),
          pathTemplate: normalizePathTemplate(url.pathname),
          persona,
          status,
          bytes,
          bodyDigest,
          redirectLocationTemplate: locationTemplate,
          ...hopFactsOf(hop),
          origin: url.origin,
        }),
      )
      const { identity } = identified
      this.openExchangeAnomalies(ex, identity, fold)
      const by = { persona, status, locationTemplate, workerId, roundId, exchangeId }
      this.sight(identity, by, hop)
      // Not only a new answer's operation: a hop of another lane may have drawn it first (`recordHop`) and opened nothing.
      touched.add(identity.key)
    }
    if (lines.length > 0) {
      mkdirShared(fold.plane) // a workspace-less worker's host-only plane may not exist before its first round
      appendLineShared(join(fold.plane, ROUTE_LEDGER_FILE), lines.join('\n'))
    }
    const facts: RouteLedgerFact[] = []
    const origin = { kind: 'round', workerId, roundId } as const
    for (const key of touched) {
      const record = this.ledger.operation(key)
      if (record === null) continue
      const { identity } = record
      const answers = liveAnswersOf(record)
      for (const differential of differentialsOf(identity, answers, fold.personaCount)) {
        const { kind, sightings } = differential
        if (this.changed(key, differential))
          facts.push({ kind, route: this.shownRoute(identity), sightings })
        // A lead is decided on the operation's FULL sightings at every fold, never on the deduped delta fact.
        const exchangeIds = sightings.map(s => s.exchangeId)
        const detail = `sightings: ${sightings.map(renderSighting).join(', ')}`
        this.open(identity, { kind, exchangeIds, origin, detail })
      }
    }
    if (facts.length > 0) this.counter('route_ledger.cross_round_diff', facts.length)
    return { roundId, facts, prior, universes }
  }

  /**
   * One tapped, already scrubbed hop (`routeHopOf`). A proof-round hop is a plain sighting at once: it surfaces in the
   * coverage like an explored route and never settles an operation (only `settleProve` does). It posts no lead: a proof
   * sends its own controls, so a split there is routine until an explore round visits the operation. An explore hop waits
   * for `foldExplore`, which sights its round's exchanges.
   */
  recordHop(hop: RouteHop): void {
    const { lane, method, persona, status, exchangeId } = hop
    this.countVerb(method)
    if (lane.kind === 'explore_round') return this.priors.hold(hop)
    const { workerId, roundId } = lane
    this.priors.add(hop, workerId, roundId)
    const identified = this.ledger.identityOf(hopSpellingOf(hop))
    if (identified.kind === 'rejected') return this.counter('route_ledger.unparsable_exchange_path')
    const locationTemplate = hop.redirectLocationTemplate
    const by = { persona, status, locationTemplate, workerId, roundId, exchangeId }
    this.sight(identified.identity, by, hop)
  }

  /** Record one answer of an operation, and what its tapped hop shows beside it (a refused answer is counted). */
  private sight(
    identity: OperationIdentity,
    s: Omit<SurfaceAnswer, 'authenticated' | 'phase' | 'universe'>,
    hop: RouteHop | undefined,
  ): void {
    const { origin, operation } = identity
    const { method, path } = spelledOperation(operation.key)
    const authenticated = this.authenticated.has(s.persona)
    const out = this.ledger.recordExchange({
      origin,
      method,
      path,
      ...s,
      // No tapped hop, no attested universe: the answer stays a fact and is compared with none.
      universe: hop?.fork ?? { kind: 'unattested' },
      authenticated,
      liveExemplar: hop === undefined ? null : liveExemplarOf(hop),
    })
    if (out.kind === 'rejected') return this.counter(`route_ledger.${out.reason}`)
    if (hop === undefined) this.counter('route_ledger.universe_unattested')
    else this.siblings.observe(identity, hop.allowedMethods, hop.exchangeId)
    this.placeGraphql(identity, s.status)
  }

  /** One exchange's structural wire signals: a full-body foreign canary and a `3xx` to the minted redirect canary. */
  private openExchangeAnomalies(
    ex: ExploreScriptExchange,
    identity: OperationIdentity,
    { workerId, roundId }: RouteLedgerFold,
  ): void {
    const origin = { kind: 'round', workerId, roundId } as const
    const actor = `actor=${ex.persona}${this.authTag(ex.persona)} status=${ex.status}`
    const exchangeIds = [ex.exchangeId]
    const vertical = verticalCanaryHitsOf(ex.foreignCanaryHits)
    const tiers = [...new Set(vertical.map(h => h.actorPrivilege))].sort().join(',')
    for (const kind of ['foreign_canary', 'vertical_canary'] as const) {
      const hits =
        kind === 'vertical_canary'
          ? vertical
          : ex.foreignCanaryHits.filter(h => h.relation === kind)
      if (hits.length === 0) continue
      const owners = [...new Set(hits.map(h => `${h.persona}(${h.source})`))].sort()
      const tier = kind === 'vertical_canary' ? ` actor_privilege=${tiers}` : ''
      const detail = `${actor} ${kind}_owners=${owners.join(',')}${tier}`
      this.open(identity, { kind, exchangeIds, origin, detail })
    }
    if (ex.redirectCanaryOrigin !== undefined) {
      const detail = `${actor} redirect_canary_origin=${ex.redirectCanaryOrigin}`
      this.open(identity, { kind: 'redirect_canary', exchangeIds, origin, detail })
    }
  }

  /** Whether a differential's sightings differ from the ones last surfaced on the operation in its universe. */
  private changed(
    key: ScopedOperationKey,
    { kind, universe, sightings }: OperationDifferential,
  ): boolean {
    const slot = `${kind} ${universe} ${key}`
    const rendered = JSON.stringify(sightings)
    if (this.surfaced.get(slot) === rendered) return false
    this.surfaced.set(slot, rendered)
    return true
  }

  /** `METHOD /template` on the target, `METHOD https://other/template` elsewhere. */
  private shownRoute({ origin, operation }: OperationIdentity): string {
    if (origin === this.target) return operation.key
    const { method, path } = spelledOperation(operation.key)
    return `${method} ${origin}${path}`
  }
}

/** One canonical `METHOD /path` key split into the method and path that spell it. */
function spelledOperation(key: CanonicalOperationKey): Omit<OperationSpelling, 'origin'> {
  const at = key.indexOf(' ')
  return { method: key.slice(0, at), path: key.slice(at + 1) }
}

/**
 * Record one final prove verdict on the operation its decisive exchange attests, as the persona that sent it. A verdict no
 * kernel round produced (dry run, preflight refusal, origin outage) is counted apart, never an attempt; one attesting no
 * method-exact operation is counted and never keyed by the model's `--op`.
 */
export function recordProveVerdict(
  {
    ledger,
    factLog,
    bump,
  }: {
    readonly ledger: RunSurfaceLedger
    readonly factLog: Pick<HostFactLog, 'getExchange'>
    readonly bump: (name: string) => void
  },
  outcome: ProofScriptOutcome,
  probeExchangeId: string | null,
): void {
  if (reachedNoProveRound(outcome)) return bump('surface.prove_outcomes_no_round')
  const fact = probeExchangeId === null ? undefined : factLog.getExchange(probeExchangeId)
  const operation = attestedOperationOf(outcome)
  if (fact === undefined || operation === null) return bump('surface.prove_outcomes_unkeyed')
  const verdict = proofSettlementStateOf(outcome)
  const recorded = ledger.recordProve({
    ...sentSpellingOf(operation, fact.pathAndQuery),
    origin: fact.origin,
    oracle: resolveOracleRoute(outcome.oracle)?.canonical ?? outcome.oracle,
    persona: fact.actor ?? ANONYMOUS_PERSONA,
    attestedOwners: outcome.attestedOwners ?? [],
    verdict,
    reasonCode: classifyProveSettlement(outcome).reasonCode,
  })
  bump(
    recorded.kind === 'recorded'
      ? `surface.prove_outcome.${surfaceOutcomeOf(verdict)}`
      : 'surface.prove_outcomes_unkeyed',
  )
}
