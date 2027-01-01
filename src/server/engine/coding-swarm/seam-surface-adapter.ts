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
import {
  sourceIdentityOf,
  type OperationIdentity,
  type OperationSpelling,
  type ScopedOperationKey,
} from '../../core/coverage/operation-identity.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  SurfaceAnswer,
  SurfaceDiscoverySource,
} from '../../core/coverage/surface-ledger-types.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { signInMountsOf } from '../../core/http/prg-write-redirect.ts'
import { locationTemplateOf } from '../../core/http/redirect-location.ts'
import {
  requireCanonicalOrigin,
  toCanonicalOrigin,
  type CanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import type {
  ExploreForeignCanaryHit,
  ExploreScriptExchange,
} from '../../core/ports/kovo-scan-runtime.ts'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import { foldSecretSegments } from '../../core/redact/redact-path-projection.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import type { ParamName, SentParams } from '../../protocol/sent-params.ts'
import { verticalCanaryHitsOf } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import type { SinkLanding } from '../../verify/coding-prove/prove-markup-trace.ts'
import { declaredPersonaRank } from '../../verify/coding-prove/prove-persona-privilege.ts'
import { graphqlOperationSuffix } from '../../discovery/declared-spec-operation.ts'
import type { PersonaGrade } from './access-settlement.ts'
import { frontierItemsOf, getOnlyWorkOf } from './board-frontier.ts'
import type { FrontierItem, TracedSink } from './board-frontier.ts'
import {
  DeclaredGraphqlSurface,
  readIntrospection,
  type DeclaredGraphqlRow,
} from './declared-graphql-surface.ts'
import {
  createGraphqlIntrospectionProbe,
  type GraphqlIntrospectionProbe,
  type IntrospectionAnswer,
} from './graphql-introspection-probe.ts'
import { MethodSiblingFrontier, wasSent, type SiblingPersona } from './method-sibling-frontier.ts'
import { openWorkRowsOf } from './open-work-rows.ts'
import { ParamFrontier } from './param-frontier.ts'
import type { Phase0ServedDocument } from './phase0-served-spec-rows.ts'
import type { ProveDisposition } from './prove-rejection-disposition.ts'
import { OPENAPI_ROUTES_DOC, takeSpecRow, type OpenapiRouteRow } from './seam-surface.ts'
import {
  differentialsOf,
  renderSighting,
  RouteLedgerSettlement,
  type OperationDifferential,
  type WireAnomaly,
} from './seam-surface-anomaly.ts'
import {
  servedDocumentKey,
  servedSpecOpsOf,
  type ServedBody,
  type ServedSpecFold,
  type ServedSpecScan,
} from './served-openapi-ops.ts'
import { readScopedOperation, type ScopedOperationSpelling } from './scoped-operation-spelling.ts'
import { graphqlErrorsOf, hopFactsOf, RoutePriorIndex, type RouteHop } from './swarm-hop-tap.ts'
import { SourceReadRanges } from './source-read-ranges.ts'
import { surfaceCoverageOf, surfaceTallyOf } from './surface-readings.ts'
import type {
  RouteLedgerDelta,
  RouteLedgerFact,
  RouteLedgerFold,
  RouteLedgerTally,
  SurfaceCoverage,
} from './surface-rows.ts'
import {
  answerFactsOf,
  exploredRedirectOf,
  exploredUrlOf,
  hopSpellingOf,
  liveAnswersOf,
  liveExemplarOf,
  mountPathOf,
  publishedSpecKeyOf,
  servedPathOf,
  spelledOperation,
  spellingOf,
  transportOf,
  type NamedRoute,
} from './surface-spelling.ts'
import type { RecordedExchange } from './fact-evidence-basis.ts'
import { tracedSinksOf, type SightedExchange } from './traced-sinks.ts'
import { unplacedGraphqlRowsOf } from './unplaced-graphql-frontier.ts'
import { isMissingFile, readFrom, wireIndexFrameOf } from './wire-index-tail.ts'

export { recordProveVerdict } from './prove-verdict-record.ts'
export type {
  RouteLedgerDelta,
  RouteLedgerFact,
  RouteLedgerFold,
  RouteLedgerTally,
  SurfaceCoverage,
  SurfaceOperationRow,
} from './surface-rows.ts'

/**
 * A declared-spec row as the ledger takes it (`paramSlots` left out: the row says nothing of its parameters; `paramRead` left
 * out: nobody attests the list is whole, so an empty one is no word that it takes none).
 */
type DeclaredRoute = NamedRoute & Partial<Pick<OpenapiRouteRow, 'paramSlots' | 'paramRead'>>

/** `/kovo-shared/<file>`: one raw JSONL line per explored exchange of the whole run. */
export const ROUTE_LEDGER_FILE = 'route-ledger.jsonl'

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

/** Run-scoped: one per run, shared by every worker. */
export class RunSurfaceAdapter {
  /** The source lines the run's sessions were served (`SourceRouteSink.noteServedText`). */
  readonly sourceReads = new SourceReadRanges()
  private readonly ledger: RunSurfaceLedger
  private readonly params: ParamFrontier
  private readonly target: CanonicalOrigin
  /** Where a worker may place a route: the target alone until {@link bindAllowedOrigins}. */
  private allowedOrigins: ReadonlySet<CanonicalOrigin>
  /** The project's own addresses the run does not cover: a refusal there says so. */
  private uncoveredOrigins: ReadonlySet<string> = new Set()
  /** Answered sends per effective method: each tapped hop once, plus each folded exchange no tap saw. */
  private readonly verbsSent = new Map<string, number>()
  /** Last rendered fact per operation, kind and universe: a fact resurfaces only when its sightings change. */
  private readonly surfaced = new Map<string, string>()
  private readonly settlement: RouteLedgerSettlement
  /** What this run's `openapi-routes.jsonl` already says of the declared operations (`publishedSpecKeyOf`, `takeSpecRow`). */
  private readonly publishedSpecOps = new Set<string>()
  private readonly servedSpecs: ServedSpecScan
  /** Bytes of the run's `wire-index.jsonl` already folded (complete lines only). */
  private wireIndexOffset = 0
  /** Every tapped hop by operation: what the run drew before a round (`RouteLedgerDelta.prior`). */
  private readonly priors: RoutePriorIndex
  /** The operation and persona of every recorded exchange, which a marker landing or a board fact names by id; `op` is as sent. */
  private readonly sighted = new Map<
    string,
    { readonly at: SightedExchange; readonly op: string }
  >()
  /** The run's marker landings as the last explore round read them (append-only: `MarkupTrace.landings`). */
  private landings: readonly SinkLanding[] = []
  private readonly siblings = new MethodSiblingFrontier()
  private readonly personas: readonly string[]
  /** A persona's declared rank and attested tenant (`null`: none, so it orders no pair and shares none). */
  private readonly gradeOf: (persona: string) => PersonaGrade
  private readonly graphql: DeclaredGraphqlSurface
  /** Asks a path that answered as GraphQL for its schema; sends nothing until {@link bindIntrospection}. */
  private probe: GraphqlIntrospectionProbe
  private readonly counter: (name: string, delta?: number) => void
  private readonly authenticated: ReadonlySet<string>
  private readonly onAnomaly: (anomaly: WireAnomaly) => void

  constructor(o: RunSurfaceAdapterOptions) {
    const target = toCanonicalOrigin(o.target)
    if (target === null) throw new Error(`run surface: '${o.target}' is not an http(s) target`)
    this.target = target
    this.allowedOrigins = new Set([target])
    this.ledger = o.ledger
    this.graphql = new DeclaredGraphqlSurface(o.ledger, o.counter)
    this.params = new ParamFrontier(o.ledger)
    this.priors = new RoutePriorIndex(target)
    this.servedSpecs = {
      target,
      wireOrigins: new Set<string>([target]),
      digests: new Set(),
      recordMount: path => this.recordServedMount(path),
      counter: o.counter,
    }
    this.counter = o.counter
    this.probe = createGraphqlIntrospectionProbe({
      ...{ binding: { kind: 'unavailable' }, fold: () => 0, counter: o.counter },
    })
    this.settlement = new RouteLedgerSettlement(target, o.counter)
    this.personas = o.personas.map(p => p.id)
    const grades = new Map<string, PersonaGrade>()
    for (const { tenant = null, role = null, ...p } of o.personas)
      grades.set(p.id, { rank: declaredPersonaRank({ ...p, role }), tenant })
    this.gradeOf = persona => grades.get(persona) ?? { rank: null, tenant: null }
    this.authenticated = new Set(o.personas.filter(p => p.authenticated).map(p => p.id))
    this.onAnomaly = o.onAnomaly
  }

  /** Bind the run's approved origins; the target is always one. */
  bindAllowedOrigins(origins: readonly string[], uncovered: readonly string[] = []): void {
    this.allowedOrigins = new Set([this.target, ...origins.map(requireCanonicalOrigin)])
    this.uncoveredOrigins = new Set(uncovered)
  }

  /** Bind the run's introspection probe, whose answers come back through {@link foldHostIntrospection}. */
  bindIntrospection(probe: GraphqlIntrospectionProbe): void {
    this.probe = probe
  }

  /** The run's introspection probe. */
  get introspection(): GraphqlIntrospectionProbe {
    return this.probe
  }

  /** Read an operation a worker named against the run's origins (`named`: its `--origin`). */
  readOperation(
    { method, pathTemplate }: NamedRoute,
    named: string | null,
  ): ScopedOperationSpelling {
    const op = { method, path: foldSecretSegments(pathTemplate) } // as the ledger keys a sent one
    return readScopedOperation(op, named, this.allowedOrigins, this.uncoveredOrigins)
  }

  /** `path` as a {@link NamedRoute} spells it: rooted on the target, absolute elsewhere. */
  templateOn(origin: CanonicalOrigin, path: string): string {
    return origin === this.target ? path : `${origin}${path}`
  }

  /**
   * One settled prove's disposition: a `confirmed` / operation-scoped `not_applicable` verdict closes its method-exact
   * operation under its oracle and retires the handed-off anomalies in that verdict's scope (`RouteLedgerSettlement`). A
   * prove that settled nothing (a refused actor, a setup gap, a transient failure), a read's included, closes nothing.
   */
  settleProve(d: ProveDisposition): void {
    this.settlement.settle(d)
  }

  /**
   * Record the plane's `openapi-routes.jsonl` rows (`planeOpenapiRoutesOf`) as `declared_spec` operations, each with the
   * request parameters its row declares.
   */
  seedDeclaredRoutes(rows: readonly DeclaredRoute[]): void {
    for (const r of rows) {
      const key = this.discover(spellingOf(r, this.target), 'declared_spec')
      if (key === null) continue
      this.recordSpecInputs(key, r)
      takeSpecRow(this.publishedSpecOps, publishedSpecKeyOf(key, r), r)
    }
    this.counter('route_ledger.declared_routes_seeded', rows.length)
  }

  /**
   * Record what a spec row declares. An empty list read whole says that a read takes no parameter; on a write it may also
   * stand for a body the spec does not describe, so nothing is known there. A list read in part bounds nothing.
   */
  private recordSpecInputs(
    key: ScopedOperationKey,
    { method, paramSlots, paramRead }: DeclaredRoute,
  ): void {
    if (paramSlots !== undefined) this.ledger.recordParamSlots(key, paramSlots)
    if (paramRead === 'partial') this.ledger.recordUnreadParams(key)
    else if (paramRead === 'whole' && paramSlots?.length === 0 && !isStateChangingMethod(method))
      this.ledger.recordNoInput(key)
  }

  /**
   * Take the repo's declared GraphQL root fields (`planeDeclaredGraphqlOf`): each waits for the path that serves it, which a
   * resumed run's earlier answers may already show.
   */
  seedDeclaredGraphql(rows: readonly DeclaredGraphqlRow[]): void {
    this.graphql.seed(rows)
  }

  /**
   * Record the schema a GraphQL endpoint answered an introspection query with, on that endpoint. A schema dump served as a
   * file names no endpoint and is only counted, as is one whose path the ledger cannot spell. The repo's own copy of that
   * schema is placed there too.
   */
  private foldIntrospection({ exchange, origin: served, text }: ServedBody): void {
    const route = this.sighted.get(exchange.exchangeId)?.at.route
    const { opId } = splitOperationSuffix(route)
    const read = readIntrospection(text, { path: exchange.path, opId })
    if (read.kind === 'none') return
    if (read.kind === 'unparsable') return this.counter('route_ledger.introspection_unparsable')
    if (read.path === null) return this.counter('route_ledger.introspection_unplaced')
    const origin = toCanonicalOrigin(served)
    // What the worker did not ask for, the host still does.
    const isWhole = read.fields.every(f => f.paramRead === 'whole')
    if (origin !== null && isWhole) this.probe.markIntrospected(origin, read.path)
    const named =
      route === undefined
        ? null
        : this.ledger.identityOf({ origin: served, ...spelledOperation(route) })
    const exemplar =
      named?.kind === 'identified'
        ? (this.ledger.operation(named.identity.key)?.liveExemplar ?? null)
        : null
    this.graphql.observeIntrospection(served, read.path, read.fields, exemplar)
  }

  /** Record the schema a path answered the host's own introspection query with; the number of operations recorded. */
  foldHostIntrospection({ origin, path, text }: IntrospectionAnswer): number {
    const read = readIntrospection(text, { path, opId: '' })
    return read.kind === 'schema'
      ? this.graphql.observeIntrospection(origin, path, read.fields, path)
      : 0
  }

  /**
   * Record routes a worker read in the source, as the source spells them (a mount is its own fact, never a prefix).
   * A row on an origin out of scope is counted, never recorded. Returns the rows the ledger took.
   */
  declareSource(rows: readonly NamedRoute[]): ReadonlySet<NamedRoute> {
    const taken = new Set<NamedRoute>()
    for (const r of rows) {
      const read = this.readOperation(r, null)
      if (read.kind === 'refused') {
        this.counter(`route_ledger.source_route_${read.code}`)
        continue
      }
      const origin = read.kind === 'scoped' ? read.origin : this.target
      const { method, path } = read
      if (this.discover({ origin, method, path }, 'source_attested') !== null) taken.add(r)
    }
    this.counter('route_ledger.source_routes_registered', rows.length)
    return taken
  }

  /** Record that the file a taken route is anchored at spells its words (`sourceSpellsRoute`). */
  recordSourceSpelling(row: NamedRoute): void {
    if (this.ledger.recordSourceSpelling(spellingOf(row, this.target)).kind === 'recorded')
      this.counter('route_ledger.source_routes_spelled')
  }

  /** Record the verified `path:line` a taken route is anchored at, and its guard note. */
  recordSourceHandler(row: NamedRoute, at: string, note: string): void {
    this.ledger.recordSourceHandler(spellingOf(row, this.target), at, note)
  }

  /** Record the inputs a worker read a taken route's handler take, each spelled in its anchored file. */
  recordSourceInputs(row: NamedRoute, inputs: readonly ParamName[]): void {
    const named = sourceIdentityOf(spellingOf(row, this.target))
    if (named.kind === 'rejected') return this.counter(`route_ledger.${named.reason}`)
    this.params.declare(named.identity.key, inputs, ['source_read_input'])
    this.counter('route_ledger.source_inputs_registered', inputs.length)
  }

  /** Record the handler file of a route the ledger took; an unreadable directory is counted, never an empty one. */
  recordRouteFile(file: string, filesIn: (dir: string) => readonly string[]): void {
    try {
      this.ledger.recordRouteFile(file, filesIn)
    } catch {
      this.counter('route_ledger.route_dir_unreadable')
    }
  }

  /**
   * Live wire OpenAPI feedback: every `2xx` exchange whose full archived body (JSON or YAML) is an OpenAPI 3.x / Swagger 2.x
   * document records its operations (`servers[0].url` pathname / `basePath` mounted) as `served_spec` and appends their
   * rows to the plane's `openapi-routes.jsonl` (created when not yet published). Any other body is ignored, an unarchived
   * or clipped body is never parsed (`route_ledger.served_body_*`, fail closed). A GraphQL introspection answer records its
   * root fields too (`foldIntrospection`).
   */
  foldServedSpecs(f: ServedSpecFold): void {
    const rows: OpenapiRouteRow[] = []
    for (const { row } of servedSpecOpsOf(f, this.servedSpecs, b => this.foldIntrospection(b))) {
      const key = this.discover(spellingOf(row, this.target), 'served_spec')
      if (key === null) continue
      this.recordSpecInputs(key, row)
      if (takeSpecRow(this.publishedSpecOps, publishedSpecKeyOf(key, row), row)) rows.push(row)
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
    const url = f === null ? null : URL.parse(foldSecretSegments(f.url), this.target)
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
    if (known !== null && f.status !== null) this.graphql.observeStatus(known.identity, f.status)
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
    if (!this.settlement.admit(a.kind, { origin, route }, a.exchangeIds)) return
    this.counter('wire_lead.posted')
    if (a.kind === 'unexplored_template') this.counter('wire_lead.browser_unexplored')
    this.onAnomaly({ ...a, servedBy: { origin, target: origin === this.target }, route })
  }

  private countVerb(method: string): void {
    this.verbsSent.set(method, (this.verbsSent.get(method) ?? 0) + 1)
  }

  /** Raw operation and per-method send counts: `0` / `0` is an empty ledger, never a covered one. */
  tally(): RouteLedgerTally {
    const snapshot = this.ledger.snapshot()
    return surfaceTallyOf({
      snapshot,
      params: this.params,
      siblings: this.siblings.read(snapshot.operations, snapshot.mounts),
      ...{ personas: this.personas, gradeOf: this.gradeOf },
      unplaced: this.graphql.unplaced(),
      sourceReads: this.sourceReads,
      ...{ verbsSent: this.verbsSent, tracedSinks: this.tracedSinks() },
    })
  }

  /** Every raw operation row, mount sighting and spec / file fact in one read (the `route-coverage.json` spill). */
  coverage(): SurfaceCoverage {
    const snapshot = this.ledger.snapshot()
    return surfaceCoverageOf({
      snapshot,
      params: this.params,
      siblings: this.siblings.read(snapshot.operations, snapshot.mounts),
      ...{ personas: this.personas, gradeOf: this.gradeOf },
      unplaced: this.graphql.unplaced(),
      sourceReads: this.sourceReads,
    })
  }

  /** The run's open work, one typed row each (`kovo-board open`). */
  frontier(): readonly FrontierItem[] {
    const { operations, mounts } = this.ledger.snapshot()
    const open = openWorkRowsOf(operations, mounts, this.params, this.personas, this.gradeOf)
    const siblings = this.siblings.read(operations, mounts)
    const getOnlyPaths = getOnlyWorkOf(siblings.getOnlyPaths, open, operations)
    return frontierItemsOf({
      ...{ ...siblings, open, getOnlyPaths, wireAnomalies: this.settlement.openOn(operations) },
      paramsOf: ({ origin, route }) => this.params.coverageOn([], origin, route, []),
      unplacedGraphql: unplacedGraphqlRowsOf(this.graphql.unplaced(), operations),
      tracedSinks: this.tracedSinks(),
      rankOf: persona => this.gradeOf(persona).rank,
    })
  }

  /** Keep the run's marker landings: the open work names the operations of each that crossed personas. */
  noteSinkLandings(landings: readonly SinkLanding[]): void {
    this.landings = landings
  }

  private tracedSinks(): readonly TracedSink[] {
    return tracedSinksOf(this.landings, id => this.sighted.get(id)?.at)
  }

  /** The exchange the run recorded under `exchangeId`, whatever its lane (`null`: none). */
  recordedExchange(exchangeId: string): RecordedExchange | null {
    const sighted = this.sighted.get(exchangeId)
    return sighted === undefined ? null : { origin: sighted.at.origin, op: sighted.op }
  }

  foldExplore(fold: RouteLedgerFold): RouteLedgerDelta {
    const lines: string[] = []
    const touched = new Set<ScopedOperationKey>()
    const { workerId, roundId } = fold
    const ids = fold.exchanges.map(ex => ex.exchangeId)
    const { byExchange, prior, universes } = this.priors.claimRound(workerId, roundId, ids)
    for (const ex of fold.exchanges) {
      const hop = byExchange.get(ex.exchangeId)
      const url = exploredUrlOf(ex, hop, this.target)
      // The tapped hop's effective method (an override carrier applied); the JSONL line keeps the raw wire one.
      const method = hop?.method ?? canonicalMethod(ex.method)
      const identified =
        url === null
          ? null
          : this.ledger.identityOf(
              hop === undefined
                ? { origin: url.origin, method, path: url.pathname }
                : hopSpellingOf(hop),
              hop?.formPairs,
            )
      if (url === null || identified?.kind !== 'identified') {
        this.counter('route_ledger.unparsable_exchange_path')
        continue
      }
      if (hop === undefined) this.countVerb(method) // a tapped hop was counted when it landed (`recordHop`)
      const { persona, status, bodyDigest, bytes, exchangeId } = ex
      const redirectTarget = exploredRedirectOf(ex, hop)
      const locationTemplate = locationTemplateOf(redirectTarget)
      const attestedOwners = this.ownersOf(ex.foreignCanaryHits)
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
          redirectTarget,
          attestedOwners,
          ...hopFactsOf(hop),
          origin: url.origin,
        }),
      )
      const { identity } = identified
      this.openExchangeAnomalies(ex, identity, fold)
      const by = {
        ...{ persona, status, locationTemplate, attestedOwners },
        ...{ workerId, roundId, exchangeId },
        ...answerFactsOf(hop),
      }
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
    const mountsOn = signInMountsOf(this.ledger.observedMounts())
    for (const key of touched) {
      const record = this.ledger.operation(key)
      if (record === null) continue
      const { identity } = record
      const answers = liveAnswersOf(record)
      for (const differential of differentialsOf(identity, answers, fold.personaCount, mountsOn)) {
        const { kind, sightings } = differential
        if (this.changed(key, differential))
          facts.push({ kind, route: this.shownRoute(identity), sightings })
        if (kind === 'anon_2xx_write' || kind === 'anon_prg_write') continue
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
    const identified = this.ledger.identityOf(hopSpellingOf(hop), hop.formPairs)
    if (identified.kind === 'rejected') return this.counter('route_ledger.unparsable_exchange_path')
    const locationTemplate = locationTemplateOf(hop.redirectTarget)
    // A proof hop is read for no canary here: its round's verdict names the owners (`SurfaceProve.attestedOwners`).
    const by = {
      ...{ persona, status, locationTemplate, attestedOwners: [] },
      ...{ workerId, roundId, exchangeId },
      ...answerFactsOf(hop),
    }
    this.sight(identified.identity, by, hop)
  }

  /**
   * The parameter names one tapped hop sent, whatever its lane. A GraphQL request sends each root field its own arguments,
   * so every field counts as its own operation too, refused or served by itself; what the request sent beside them (a query name, a part the host could
   * not read) counts for each. One request is one observation per operation. A prove round's request, and one the target
   * refused, sent its names without exploring them.
   */
  recordSentParams(hop: RouteHop, sent: readonly SentParams[]): void {
    const spelling = hopSpellingOf(hop)
    const { path } = splitOperationSuffix(spelling.path)
    const beside = sent.filter(s => s.rootField === null)
    const errors = graphqlErrorsOf(hop)
    const byKey = new Map<ScopedOperationKey, SentParams[]>()
    const refused = new Set<ScopedOperationKey>()
    const add = (at: string, entry: readonly SentParams[], isRefused: boolean): void => {
      const named = this.ledger.identityOf({ ...spelling, path: at }, hop.formPairs)
      if (named.kind === 'rejected') return this.counter('route_ledger.unparsable_sent_params')
      const { key } = named.identity
      byKey.set(key, [...(byKey.get(key) ?? []), ...entry])
      if (isRefused) refused.add(key)
    }
    add(spelling.path, beside, errors?.kind === 'refused')
    for (const entry of sent)
      if (entry.rootField !== null) {
        const { opType, field } = entry.rootField
        const isRefused = errors?.erroredFields.includes(field) === true
        add(`${path}${graphqlOperationSuffix(opType, field)}`, [entry, ...beside], isRefused)
      }
    const explored = !hop.isProveRound && hop.status >= 200 && hop.status < 400
    for (const [key, entries] of byKey)
      this.params.observe(
        key,
        { names: entries.flatMap(e => e.names), unread: entries.some(e => e.unread) },
        explored && !refused.has(key),
      )
  }

  /** The roster personas an answer's canary hits name (a seed several personas hold names each of them). */
  private ownersOf(hits: readonly ExploreForeignCanaryHit[]): string[] {
    const named = new Set(hits.flatMap(h => [h.persona, ...h.persona.split(',')]))
    return this.personas.filter(id => named.has(id))
  }

  /** Record one answer of an operation, and what its tapped hop shows beside it (a refused answer is counted). */
  private sight(
    identity: OperationIdentity,
    s: Omit<SurfaceAnswer, 'authenticated' | 'phase' | 'universe' | 'wireObservedServedIdParams'>,
    hop: RouteHop | undefined,
  ): void {
    const authenticated = this.authenticated.has(s.persona)
    const wireObservedServedIdParams = hop?.wireObservedServedIdParams ?? []
    const sighting = {
      // As the hop was sent: the ledger keeps an action nothing has declared yet (`undeclaredAction`).
      ...(hop === undefined
        ? { origin: identity.origin, ...spelledOperation(identity.operation.key) }
        : hopSpellingOf(hop)),
      ...s,
      // No tapped hop, no attested universe: the answer stays a fact and is compared with none.
      universe: hop?.fork ?? { kind: 'unattested' },
      wireObservedServedIdParams,
      authenticated,
      liveExemplar: hop === undefined ? null : liveExemplarOf(hop),
    }
    const out = this.ledger.recordExchange(sighting, hop?.formPairs)
    if (out.kind === 'rejected') return this.counter(`route_ledger.${out.reason}`)
    const { origin, operation } = identity
    this.sighted.set(s.exchangeId, {
      at: { origin, route: operation.key, wireObservedServedIdParams, persona: s.persona },
      op: `${sighting.method} ${sighting.path}`,
    })
    if (hop === undefined) this.counter('route_ledger.universe_unattested')
    else {
      this.ledger.recordMountPath(out.key, mountPathOf(hop))
      this.siblings.observe(identity, hop, a => this.ledger.identityOf(a, a.formPairs))
      for (const action of hop.formActions) {
        const named = this.ledger.identityOf(action, action.formPairs)
        if (named.kind === 'identified')
          this.params.declare(named.identity.key, action.fields, ['html_form'])
      }
    }
    const envelope = hop?.graphqlEnvelope ?? { kind: 'none' }
    this.graphql.observeHop(identity, sighting, envelope)
    // A lab fork serves the target's own paths, and the runs that have one explore there.
    const servedAt = hop === undefined ? null : servedPathOf(hop)
    if (envelope.kind !== 'none' && servedAt !== null)
      this.probe.observe(origin, servedAt, this.signedInPersonaFor(s.persona))
  }

  /** The highest-ranked authenticated persona; `seen` among equals, and when the roster signs nobody in. */
  private signedInPersonaFor(seen: string): string {
    const rankOf = (id: string): number =>
      this.authenticated.has(id) ? (this.gradeOf(id).rank ?? -1) : -Infinity
    return this.personas.reduce((best, id) => (rankOf(id) > rankOf(best) ? id : best), seen)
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
    const { method, path } = spelledOperation(operation.key)
    return `${method} ${this.templateOn(origin, path)}`
  }
}
