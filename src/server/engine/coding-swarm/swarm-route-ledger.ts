/**
 * C98 M1a: the run-shared route ledger. Every explore round of every worker (Root and sub-workers) folds its
 * host-recorded exchanges into ONE run-scoped `(method, pathTemplate[#protocol-op])` index and appends one raw JSONL line per
 * exchange to `/kovo-shared/route-ledger.jsonl` (`O_APPEND`, never rewritten: workers slice it with `jq` / `rg`).
 *
 * A fold returns the arithmetic differentials the new exchanges opened, within one round or across rounds and workers
 * (the ledger is the ONE differential renderer: there is no round-local `[diff]` line): a status-bucket split between
 * sightings, and a state-changing method answered 2xx for two or more personas (`200`-vs-`200` multi-persona writes).
 * Raw wire facts only (Harness Law 3): no verdict, no coaching, no gate. Each rendered fact is surfaced once per change.
 *
 * Flash W1: the ledger is also the run's ONE wire-anomaly index keyed by `(method, pathTemplate)`. Every sighting is
 * tagged `authenticated` from the attested persona roster, and the index folds six raw anomaly kinds: the two
 * differentials above, a full-body foreign canary (`foreign_canary`), a `3xx` to the minted redirect canary
 * (`redirect_canary`), a browser `wire-index.jsonl` template no explore round sent (`unexplored_template`), and an
 * auto-matrix row the kernel rejected although a sweep cell leaked on the wire (`wire_leak_unconfirmed`). Each anomaly
 * must rest on host fact-log exchange ids (browser: the capture's `visit#L<line>` ref) or it fails closed
 * (`wire_lead.unbound`). Each bound anomaly whose operation no settled verdict retired is handed ONCE to the run's
 * `onAnomaly` sink (a host-authored board lead, `postWireFactLead`; `wire_lead.posted`). Settlements are fed
 * solely by `proveDispositionOf` (`confirmed` / `not_applicable`, method-exact) and keyed by operation AND oracle: a
 * settlement retires a posted anomaly on the same operation (`wire_lead.retired.<kind>`) only within the anomaly's
 * `AnomalyRetirement` scope (a differential fact: any oracle's confirmation; an auto-matrix wire leak: its own oracle;
 * a host canary witness, `foreign_canary` / `vertical_canary` / `redirect_canary`: no single-oracle verdict, so it always posts). A
 * `status_split` that is the designed role partition (each attested role one
 * consistent answer, every denial a 401 / 403) stays a raw delta fact but posts no lead
 * (`route_ledger.status_split_role_partitioned`): same-role / cross-tenant splits, anonymous 2xx and unproved 2xx
 * writes keep the board.
 */
import { join } from 'node:path'
import type { ExploreAutoMatrixRow } from '../../core/ports/explore-auto-matrix.ts'
import { exploreAutoMatrixProofsOf } from '../../core/ports/explore-auto-matrix.ts'
import type {
  ExploreHtmlAffordances,
  ExploreScriptExchange,
} from '../../core/ports/kovo-scan-runtime.ts'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { foldHostMarkers } from '../../core/url/host-marker-path.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { verticalCanaryHitsOf } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import { statusBucketOf } from './kovo-run-render.ts'
import { proveDispositionOf, type ProveDisposition } from './prove-rejection-disposition.ts'
import {
  ANY_ORACLE,
  type AnomalyRetirement,
  CANARY_WITNESS,
  RouteLedgerSettlement,
} from './route-ledger-settlement.ts'
import { dispatchQueryOf } from '../../core/http/request-dispatch-identity.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import { declaredTemplateIndexOf } from './declared-template-index.ts'
import {
  declaredPathMatcher,
  discoveredWriteShapeMatcher,
  routeShapeKeyOf,
  unprobedRoutesOf,
  expandMountPrefixAncestors,
  observedLivePrefixCoverageOf,
  specProbePrefixesOf,
  type MountPrefixEvidence,
} from './route-mount-prefix.ts'
import {
  admitRoute,
  declaredOpOf,
  declaredShapesOf,
  owedRoutesOf,
  specShapesOf,
} from './route-provenance.ts'
import { RoundRepeats } from './route-ledger-repeats.ts'
import { hopFactsOf, type RouteHop, RoutePriorIndex } from './swarm-hop-tap.ts'
import { isLiveWriteFoothold, wireRetiresRoute } from './route-write-siblings.ts'
import { methodFamilyOf, observedReadOnlyIdRoutesOf } from './route-write-siblings.ts'
import { isStateChangingOp, liveExemplarOf, writeFootholdJoinOf } from './route-write-siblings.ts'
import { redirectDestinationSplitOf, redirectedWritesOf } from './route-write-siblings.ts'
import { HtmlAffordanceIndex, type HtmlAffordanceFold } from './html-affordance-indexer.ts'
import type { NotFoundOnlyRoute, RouteLedgerProbeCoverage } from './root-route-probe-coverage.ts'
import { OPENAPI_ROUTES_DOC, type OpenapiRouteRow } from './seam-surface.ts'
import { servedSpecOpsOf, type ServedSpecFold, type ServedSpecScan } from './served-openapi-ops.ts'
import { probeObservedMountSpecs, type MountSpecProbePort } from './served-openapi-ops.ts'
import { assertNever } from './seam-contracts.ts'
import { MountPrefixSingleFlight } from './mount-prefix-single-flight.ts'
import { hopTemplateOf, operationShapeKeyOf, transportOf } from './route-ledger-operation.ts'
import { isMissingFile, readFrom, wireIndexFrameOf } from './wire-index-tail.ts'
import type {
  DiscoveredRouteOrigin,
  NamedRoute,
  RouteSighting,
  LedgerPersona,
  UnprovedLive2xxOp,
  RouteStrataGap,
  RouteLedgerCoverage,
  RouteLedgerTally,
  WireAnomalyKind,
  WireAnomalyOrigin,
  WireAnomaly,
  RouteLedgerRoundFold,
  RouteLedgerFactKind,
  RouteLedgerFact,
  RouteLedgerDelta,
  RouteLedgerFold,
  SwarmRouteLedgerOptions,
} from './swarm-route-ledger-types.ts'
export type * from './swarm-route-ledger-types.ts'

/** `/kovo-shared/<file>`: one raw JSONL line per explored exchange of the whole run. */
export const ROUTE_LEDGER_FILE = 'route-ledger.jsonl'

/**
 * A persona's boundary stratum: `tenant=<t>,role=<r>` from the attested roster, `anonymous` for an unauthenticated
 * persona, else `persona=<id>` (an unresolved principal is its own stratum, never guessed).
 */
function stratumOf(persona: LedgerPersona | undefined, id: string): string {
  if (persona !== undefined && !persona.authenticated) return 'anonymous'
  if (persona === undefined || (persona.tenant === null && persona.role === null))
    return `persona=${id}`
  return `tenant=${persona.tenant ?? '-'},role=${persona.role ?? '-'}`
}

interface RouteEntry {
  readonly method: string
  readonly pathTemplate: string
  /** First sighting per `persona status redirect-target`, insertion-ordered. */
  readonly sightings: Map<string, RouteSighting>
  /** The first concrete path that answered `2xx` (`liveExemplarOf`). */
  liveExemplar: string | null
}

/** Run-scoped `(method, pathTemplate)` ledger shared by every worker of one run (disposed with the run). */
export class SwarmRouteLedger {
  private readonly routes = new Map<string, RouteEntry>()
  /** Answered sends per effective method: each tapped hop once, plus each folded exchange no tap saw. */
  private readonly verbsSent = new Map<string, number>()
  /** Last rendered fact per `route kind`: a fact resurfaces only when its sightings change. */
  private readonly surfaced = new Map<string, string>()
  /** What settled proves closed: operations, route families and the handed-off anomalies in their scope. */
  private readonly settlement: RouteLedgerSettlement
  /** Every discovered `METHOD /template` with the strongest origin that named it, first-seen order (`admitRoute`). */
  private readonly discovered = new Map<string, DiscoveredRouteOrigin>()
  /** `<read op> <write op>` pairs already counted by `route_ledger.template_joined_write_siblings`. */
  private readonly templateJoins = new Set<string>()
  /** Served OpenAPI / Swagger scan state: folded document digests + in-scope wire origins (`servedSpecOpsOf`). */
  private readonly servedSpecs: ServedSpecScan
  /** The forms and links of every received HTML page (`/kovo-shared/html-affordances.jsonl`). */
  private readonly html: HtmlAffordanceIndex
  /** Observed mount prefixes (ancestors included): single-flight in-flight + settled probes (`probeMountSpecs`). */
  private readonly mountSpecFlights = new MountPrefixSingleFlight()
  /** Whether the origin root's spec locations are the ledger's to probe (`openRootSpecProbe`); Phase-0 owns them otherwise. */
  private rootSpecProbe: 'phase0_owned' | 'open' = 'phase0_owned'
  /** Bytes of the run's `wire-index.jsonl` already folded (complete lines only). */
  private wireIndexOffset = 0
  /** Every tapped hop by operation: what the run drew before a round (`RouteLedgerDelta.prior`). */
  private readonly priors: RoutePriorIndex
  private readonly target: string
  private readonly counter: (name: string, delta?: number) => void
  private readonly authenticated: ReadonlySet<string>
  private readonly roster: ReadonlyMap<string, LedgerPersona>
  private readonly onAnomaly: (anomaly: WireAnomaly) => void

  constructor(o: SwarmRouteLedgerOptions) {
    this.target = o.target
    this.priors = new RoutePriorIndex(new URL(o.target).origin)
    const wireOrigins = new Set([new URL(o.target).origin])
    this.servedSpecs = {
      target: o.target,
      wireOrigins,
      digests: new Set(),
      mountProbed: new Map(),
      counter: o.counter,
    }
    this.counter = o.counter
    this.settlement = new RouteLedgerSettlement(o.counter)
    this.html = new HtmlAffordanceIndex({
      target: o.target,
      counter: o.counter,
      routeKeyOf: (method, url) => this.routeKeyOf(method, url),
    })
    this.authenticated = new Set(o.personas.filter(p => p.authenticated).map(p => p.id))
    this.roster = new Map(o.personas.map(p => [p.id, p]))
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

  /**
   * One explore round's auto-matrix rows and the run's new browser wire-index lines. A settled row's disposition feeds
   * `settleProve`, except a rejection whose sweep leaked on the wire: that ambiguity never settles its operation and
   * opens a `wire_leak_unconfirmed` anomaly (bound to the route's ledger exchanges). Each wire-index template no
   * explore round has sent opens an `unexplored_template` anomaly bound to its capture line.
   */
  foldRound(r: RouteLedgerRoundFold): void {
    for (const proof of exploreAutoMatrixProofsOf({ autoMatrix: r.autoMatrix })) {
      const v = proof.verdict
      // A wire leak the kernel did not confirm, or a sweep that never completed, judged nothing: it settles nothing.
      const w = v.kind === 'rejected' ? v.witness.kind : null
      if (w === 'wire_leak_unconfirmed' || w === 'sweep_inconclusive') continue
      const method = proof.endpoint.slice(0, Math.max(0, proof.endpoint.indexOf(' ')))
      const opId = method === '' ? {} : { opId: `${method} ${proof.pathTemplate}` }
      const settled =
        v.kind === 'confirmed' ? { receiptId: v.receiptId } : { reasonCode: v.reasonCode }
      this.settleProve(
        proveDispositionOf(
          { oracle: v.oracle, ...opId },
          { confirmed: v.kind === 'confirmed', ...settled },
        ),
      )
    }
    for (const row of r.autoMatrix) this.openLeakAnomaly(r, row)
    if (r.wireIndexFile !== null) this.foldWireIndex(r.wireIndexFile)
  }

  private openLeakAnomaly(r: RouteLedgerRoundFold, row: ExploreAutoMatrixRow): void {
    const v = row.verdict
    if (v.kind !== 'rejected' || v.witness.kind !== 'wire_leak_unconfirmed') return
    const at = row.endpoint.indexOf(' ')
    const route =
      at < 0 ? null : this.routeKeyOf(row.endpoint.slice(0, at), row.endpoint.slice(at + 1))
    const entries = route === null ? [] : this.entriesOn(route)
    const sightings = entries.flatMap(e => [...e.sightings.values()])
    const detail =
      `owner=${row.owner} oracle=${v.oracle} reason=${v.reasonCode} ${v.witness.note} · ` +
      `sightings: ${sightings.map(renderSighting).join(', ')}`
    this.open(
      {
        kind: 'wire_leak_unconfirmed',
        method: route?.method ?? '',
        pathTemplate: route?.pathTemplate ?? '',
        exchangeIds: sightings.map(s => s.exchangeId),
        origin: { kind: 'round', workerId: r.workerId, roundId: r.roundId },
        detail,
      },
      { kind: 'oracle', oracle: v.oracle },
    )
  }

  /**
   * Seed `discovered` with the plane's repo declared-spec `openapi-routes.jsonl` rows (`planeOpenapiRoutesOf`, file
   * order) as normalized `METHOD /template` keys: raw `unprobedRoutes` / `route-coverage.json` telemetry only (no
   * anomaly, no lead, never a gate).
   */
  seedDeclaredRoutes(rows: readonly NamedRoute[]): void {
    for (const r of rows) admitRoute(this.discovered, declaredOpOf(r), 'declared_spec')
    this.counter('route_ledger.declared_routes_seeded', rows.length)
  }

  /** Seed `discovered` with routes a worker read in the source (telemetry only; `owedRoutesOf` drains dead ones). */
  declareSource(rows: readonly NamedRoute[]): void {
    for (const r of rows) admitRoute(this.discovered, declaredOpOf(r), 'source_attested')
    this.counter('route_ledger.source_routes_registered', rows.length)
  }

  /**
   * Live wire OpenAPI feedback: every `2xx` exchange whose full archived body (JSON or YAML) is an OpenAPI 3.x / Swagger 2.x
   * document seeds `discovered` with its operations (`servers[0].url` pathname / `basePath` mounted) and appends their
   * rows to the plane's `openapi-routes.jsonl` (created when not yet published). Raw `unprobedRoutes` telemetry only; any
   * other body is ignored, an unarchived or clipped body is never parsed (`route_ledger.served_body_*`, fail closed).
   */
  foldServedSpecs(f: ServedSpecFold): void {
    this.admitServedOps(servedSpecOpsOf(f, this.servedSpecs), f.plane)
  }

  /**
   * Index one round's received HTML and seed `discovered` with its state-changing form operations (raw `unprobedRoutes`
   * / `no_write_sibling` telemetry). A link or a `GET` form only reaches the file; nothing here opens an anomaly.
   */
  foldHtmlAffordances(f: HtmlAffordanceFold): ExploreHtmlAffordances | null {
    const { writeOps, shown } = this.html.fold(f)
    for (const op of writeOps) admitRoute(this.discovered, op, 'html_form')
    return shown
  }

  /** Phase-0 read no served spec off the target: the origin root's spec locations join every `probeMountSpecs` round. */
  openRootSpecProbe(): void {
    this.rootSpecProbe = 'open'
  }

  /**
   * Probe the spec locations of every observed (+ `extra` boot evidence) mount prefix: one probe per prefix over its not
   * yet probed ancestors, single-flight. A declared spec, or one served elsewhere, never suppresses another prefix; a
   * document already folded is skipped by digest. The run's stop or a broker refusal ends the remaining prefixes too.
   * An open origin root (`openRootSpecProbe`) is probed beside the mounts, as the prefix `''`: Turn 0 waits for
   * the longer of the two walks, never their sum.
   */
  async probeMountSpecs(
    port: MountSpecProbePort,
    plane: string,
    extra: readonly MountPrefixEvidence[] = [],
  ) {
    const probe = async (batch: readonly string[]): Promise<'stopped' | 'walked'> => {
      let end: 'stopped' | 'walked' = 'walked'
      await this.mountSpecFlights.run(batch, async fresh => {
        this.counter('route_ledger.mount_spec_probe_prefixes', fresh.length)
        const probed = await probeObservedMountSpecs(port, fresh, this.servedSpecs)
        this.admitServedOps(probed.kind === 'absent' ? [] : probed.rows, plane)
        if (probed.kind === 'unsettled' && probed.reason !== 'send_failed') end = 'stopped'
        return probed.kind === 'unsettled' ? 'unsettled' : 'settled'
      })
      return end
    }
    const mounts = async (): Promise<void> => {
      for (const prefix of specProbePrefixesOf(this.routes, port.authPaths, extra))
        if ((await probe(expandMountPrefixAncestors([prefix]))) === 'stopped') return
    }
    await Promise.all([mounts(), ...(this.rootSpecProbe === 'open' ? [probe([''])] : [])])
  }

  /** Seed `discovered` with served-spec ops and append their rows to the plane's `openapi-routes.jsonl`. */
  private admitServedOps(ops: readonly { op: string; row: OpenapiRouteRow }[], dir: string): void {
    const rows: OpenapiRouteRow[] = []
    for (const { op, row } of ops) {
      // A served op is a live mounted spelling, never a map shape: it drives the declared-mount projection.
      const known = admitRoute(this.discovered, op, 'served_spec')
      if (known === null || known === 'source_attested') rows.push(row)
    }
    if (rows.length === 0) return
    this.counter('route_ledger.served_spec_ops', rows.length)
    mkdirShared(dir) // a live-captured spec always persists, published or not
    appendLineShared(join(dir, OPENAPI_ROUTES_DOC), rows.map(r => JSON.stringify(r)).join('\n'))
  }

  /** Fold the complete wire-index lines appended since the previous fold (a missing file has no frames yet). */
  private foldWireIndex(file: string): void {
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
    const transport = f === null ? null : this.routeKeyOf(f.method, f.url)
    if (f === null || transport === null) {
      this.counter('wire_lead.wire_index_unparsable')
      return
    }
    // The frame's own decoded operation; one carrying a host marker is dropped, as the hop tap drops it.
    const { opId } = splitOperationSuffix(f.operationKey)
    const protocolOp = foldHostMarkers(opId) === opId ? opId : ''
    const pathTemplate = withOperationSuffix(transport.pathTemplate, protocolOp)
    const route = { method: transport.method, pathTemplate }
    const op = `${route.method} ${pathTemplate}`
    admitRoute(this.discovered, op, 'wire_index')
    // An explore round sent it: this exact operation, or anything on the transport when the frame names none.
    if (this.routes.has(op) || (op === transportOf(op) && this.entriesOn(route).length > 0)) return
    const bound = f.visit !== null && f.line !== null
    this.open(
      {
        kind: 'unexplored_template',
        ...route,
        exchangeIds: bound ? [`${f.visit}#L${f.line}`] : [],
        origin: { kind: 'browser', visit: f.visit ?? '', line: f.line ?? 0 },
        detail: `browser persona=${f.persona ?? 'none'}${this.authTag(f.persona)} status=${f.status}`,
      },
      ANY_ORACLE,
    )
  }

  /** `(canonical method, [cross-origin] normalized template[?dispatch])` of one request line, `null` when unparsable. */
  private routeKeyOf(
    rawMethod: string,
    path: string,
  ): { readonly method: string; readonly pathTemplate: string } | null {
    let url: URL
    try {
      url = new URL(path, this.target)
    } catch {
      return null
    }
    const where = url.origin === new URL(this.target).origin ? '' : url.origin
    return {
      method: canonicalMethod(rawMethod),
      pathTemplate: `${where}${normalizePathTemplate(foldHostMarkers(url.pathname))}${dispatchQueryOf(rawMethod, url)}`,
    }
  }

  /** Every sighted operation on one transport route: a browser frame and a matrix row name no protocol op. */
  private entriesOn(r: { readonly method: string; readonly pathTemplate: string }): RouteEntry[] {
    const route = transportOf(`${r.method} ${r.pathTemplate}`)
    return [...this.routes].flatMap(([op, e]) => (transportOf(op) === route ? [e] : []))
  }

  private authTag(persona: string | null): string {
    return persona !== null && this.authenticated.has(persona) ? ':auth' : ':unauth'
  }

  /**
   * Hand one anomaly to the sink once per `kind METHOD template`: an empty / blank exchange id fails closed
   * (`wire_lead.unbound`, retried by a later bound sighting), an operation a settled oracle in `retirement` scope
   * answered is never handed off.
   */
  private open(a: WireAnomaly, retirement: AnomalyRetirement): void {
    if (
      a.method === '' ||
      a.exchangeIds.length === 0 ||
      a.exchangeIds.some(id => id.trim() === '')
    ) {
      this.counter('wire_lead.unbound')
      return
    }
    const route = `${a.method} ${a.pathTemplate}`
    if (!this.settlement.admit(a.kind, route, retirement)) return
    this.counter('wire_lead.posted')
    if (a.kind === 'unexplored_template') this.counter('wire_lead.browser_unexplored')
    this.onAnomaly(a)
  }

  /**
   * Route families explore rounds sent on the wire with an exact method no settled prove has named yet (sorted, complete): the raw `unprobed_route_families` fact the Root reads. Never a gate.
   */
  unprobedRouteFamilies(): string[] {
    const open = [...this.routes.values()]
      .map(r => methodFamilyOf(r.method, r.pathTemplate))
      .filter(k => !this.settlement.hasFamily(k))
    return [...new Set(open.map(k => k.slice(k.indexOf(' ') + 1)))].sort()
  }

  /**
   * Observed operations an anonymous, >= 2 attested strata or single-stratum write (`isLiveWriteFoothold`) `2xx`
   * answered that no settled prove (method-exact) named yet: the raw `unproved_2xx_ops` fact.
   */
  unprovedLive2xxOps(): UnprovedLive2xxOp[] {
    const out: UnprovedLive2xxOp[] = []
    for (const [op, entry] of this.routes) {
      if (this.settlement.has(op)) continue
      const ok = [...entry.sightings.values()].filter(s => statusBucketOf(s.status) === '2xx')
      const strata2xx = [...new Set(ok.map(s => stratumOf(this.roster.get(s.persona), s.persona)))]
      const multi = strata2xx.includes('anonymous') || strata2xx.length >= 2
      if (multi || isLiveWriteFoothold(op, strata2xx))
        out.push({ op, strata2xx, sightings: ok.map(renderSighting) })
    }
    return out
  }

  /** Observed operations with an untested configured stratum or an unsent write sibling (`RouteStrataGap`). */
  routeStrataGaps(): RouteStrataGap[] {
    return this.strataGapsOver(this.probeCoverage().unprobedRoutes)
  }

  private strataGapsOver(unprobedRoutes: readonly string[]): RouteStrataGap[] {
    const configured = [
      ...new Set(
        [...this.roster.values()].filter(p => p.authenticated).map(p => stratumOf(p, p.id)),
      ),
    ]
    const out: RouteStrataGap[] = []
    const declares = declaredPathMatcher(
      specShapesOf(this.discovered),
      declaredShapesOf(this.discovered),
    )
    const index = declaredTemplateIndexOf(unprobedRoutes, declares)
    const sentWrites = [...this.routes.keys()].filter(isStateChangingOp)
    const joinedReads = new Set<RouteEntry>()
    for (const [op, entry] of this.routes) {
      const seen = new Set(
        [...entry.sightings.values()].map(s => stratumOf(this.roster.get(s.persona), s.persona)),
      )
      const missing = configured.filter(s => !seen.has(s))
      if (configured.length >= 2 && missing.length > 0)
        out.push({ kind: 'missing_strata', op, missing })
      if (entry.method !== 'GET') continue
      // Only a GET the wire answered `2xx` is live: an only-404 / only-denied GET has no write sibling to miss.
      if (![...entry.sightings.values()].some(s => statusBucketOf(s.status) === '2xx')) continue
      const foothold = writeFootholdJoinOf(entry, unprobedRoutes, index, sentWrites)
      if (foothold.join.unsentWriteSiblings.length > 0)
        out.push({ kind: 'no_write_sibling', op, ...foothold.join })
      if (foothold.templateJoined.length > 0) joinedReads.add(entry)
      for (const write of foothold.templateJoined) this.countTemplateJoin(`${op} ${write}`)
    }
    // Per shape: a write discovered on a GET's own shape is the join above; one on another shape says nothing about it.
    const joined = discoveredWriteShapeMatcher(
      this.discovered.keys(),
      declaredShapesOf(this.discovered),
    )
    const specless = [...this.routes.values()].filter(
      e => !joinedReads.has(e) && !joined(e.pathTemplate),
    )
    return [...out, ...observedReadOnlyIdRoutesOf(specless, this.settlement.ops())]
  }

  /** Count one template join once per run, however often the coverage is read. */
  private countTemplateJoin(pair: string): void {
    if (this.templateJoins.has(pair)) return
    this.templateJoins.add(pair)
    this.counter('route_ledger.template_joined_write_siblings')
  }

  /** Unprobed discovered routes (dead source paths drained), `404`-only explored routes (+ strata), live base prefix. */
  probeCoverage(): RouteLedgerProbeCoverage {
    const retired = [...this.routes].filter(([, e]) => wireRetiresRoute(e)).map(([op]) => op)
    const proved = this.settlement.ops()
    const { sent, ...owed } = owedRoutesOf(this.discovered, this.routes)
    const unprobedRoutes = unprobedRoutesOf({
      ...owed,
      // An answered operation covers itself and the bare transport a declared spec names, never a sibling operation.
      coveredShapes: [...retired, ...proved].flatMap(op => [
        operationShapeKeyOf(op),
        routeShapeKeyOf(op),
      ]),
      wireShapes: [...sent, ...proved].map(routeShapeKeyOf),
      operationKeyOf: operationShapeKeyOf,
      counter: this.counter,
    })
    const notFoundOnlyRoutes: NotFoundOnlyRoute[] = []
    for (const [op, entry] of this.routes) {
      const sightings = [...entry.sightings.values()]
      if (sightings.length === 0 || sightings.some(s => s.status !== 404)) continue
      const strata = sightings.map(s => stratumOf(this.roster.get(s.persona), s.persona))
      notFoundOnlyRoutes.push({ op, strata: [...new Set(strata)] })
    }
    const live = observedLivePrefixCoverageOf(this.routes, notFoundOnlyRoutes)
    return { unprobedRoutes, notFoundOnlyRoutes, ...live }
  }

  private countVerb(method: string): void {
    this.verbsSent.set(method, (this.verbsSent.get(method) ?? 0) + 1)
  }

  /** Raw discovered / wire-sent operation and per-method send counts: `0` / `0` is an empty ledger, never a covered one. */
  tally(): RouteLedgerTally {
    return {
      discovered: this.discovered.size,
      wireSent: this.routes.size,
      verbsSent: Object.fromEntries(this.verbsSent),
    }
  }

  /** Every raw route-coverage query in one read (the `route-coverage.json` spill and the footer counts). */
  coverage(): RouteLedgerCoverage {
    const probe = this.probeCoverage()
    return {
      unprovedLive2xxOps: this.unprovedLive2xxOps(),
      routeStrataGaps: this.strataGapsOver(probe.unprobedRoutes),
      ...probe,
      redirected_writes: redirectedWritesOf(this.routes, op => this.settlement.has(op)),
    }
  }

  foldExplore(fold: RouteLedgerFold): RouteLedgerDelta {
    const targetOrigin = new URL(this.target).origin
    const lines: string[] = []
    const touched = new Set<string>()
    const repeats = new RoundRepeats(fold)
    const ids = fold.exchanges.map(ex => ex.exchangeId)
    const { byExchange, prior, universes } = this.priors.claimRound(
      fold.workerId,
      fold.roundId,
      ids,
    )
    for (const ex of fold.exchanges) {
      const hop = byExchange.get(ex.exchangeId)
      let url: URL
      try {
        // The tapped hop's scrubbed route: `ex.path` is the resolved wire path and may spell a round mint.
        url = new URL(hop === undefined ? ex.path : `${hop.origin}${hop.wireRoute}`, this.target)
      } catch {
        this.counter('route_ledger.unparsable_exchange_path')
        continue
      }
      const where = url.origin === targetOrigin ? '' : url.origin
      // The tapped hop's effective method (an override carrier applied); the JSONL line keeps the raw wire one.
      const method = hop?.method ?? canonicalMethod(ex.method)
      if (hop === undefined) this.countVerb(method) // a tapped hop was counted when it landed (`recordHop`)
      const route = `${where}${normalizePathTemplate(url.pathname)}`
      const pathTemplate = hopTemplateOf(route, hop)
      const { workerId, roundId } = fold
      const { persona, status, bodyDigest, bytes, exchangeId } = ex
      const locationTemplate =
        hop === undefined ? (ex.redirectLocationTemplate ?? null) : hop.redirectLocationTemplate
      lines.push(
        JSON.stringify({
          workerId,
          roundId,
          method: canonicalMethod(ex.method),
          pathTemplate: route,
          persona,
          status,
          bytes,
          bodyDigest,
          redirectLocationTemplate: locationTemplate,
          ...hopFactsOf(hop),
        }),
      )
      this.openExchangeAnomalies(ex, method, pathTemplate, fold)
      const sighting = { persona, status, locationTemplate, workerId, roundId, exchangeId }
      const exemplar = hop === undefined ? null : liveExemplarOf(hop, targetOrigin)
      const first = this.sight(method, pathTemplate, sighting, exemplar)
      if (first === null) touched.add(`${method} ${pathTemplate}`)
      else repeats.note(`${method} ${pathTemplate}`, first)
    }
    if (lines.length > 0) {
      mkdirShared(fold.plane) // a workspace-less worker's host-only plane may not exist before its first round
      appendLineShared(join(fold.plane, ROUTE_LEDGER_FILE), lines.join('\n'))
    }
    const facts: RouteLedgerFact[] = []
    const origin = { kind: 'round', workerId: fold.workerId, roundId: fold.roundId } as const
    const openFact = (f: RouteLedgerFact): void => {
      const { kind, method, pathTemplate, sightings } = f
      const exchangeIds = sightings.map(s => s.exchangeId)
      const detail = `sightings: ${sightings.map(renderSighting).join(', ')}`
      this.open({ kind, method, pathTemplate, exchangeIds, origin, detail }, ANY_ORACLE)
    }
    for (const key of touched) {
      const entry = this.routes.get(key)
      if (entry === undefined) continue
      const routeFacts = this.factsOf(key, entry, fold.personaCount)
      facts.push(...routeFacts)
      // The status_split lead is decided on the route's FULL sightings at every new sighting, never on the deduped
      // delta fact: a sighting that breaks an earlier role partition (a same-role split) can render the identical
      // bucket pair, so a delta-gated decision would drop the lead depending on arrival order.
      const split = this.statusSplitOf(entry)
      if (split.length < 2) continue
      if (!this.rolePartitioned(entry)) openFact(this.fact('status_split', entry, split))
      else if (routeFacts.some(f => f.kind === 'status_split'))
        // Designed role gating (each attested role one consistent answer, denials 401/403): a raw delta fact, no lead.
        this.counter('route_ledger.status_split_role_partitioned')
    }
    if (facts.length > 0) this.counter('route_ledger.cross_round_diff', facts.length)
    for (const f of facts) if (f.kind !== 'status_split') openFact(f)
    return { roundId: fold.roundId, facts, seenBefore: repeats.rows(), prior, universes }
  }

  /**
   * One tapped, already scrubbed hop (`routeHopOf`). A floor GET or proof-round hop is a plain sighting at once: it
   * surfaces in `unprovedLive2xxOps` / coverage like an explored route and never settles an operation (only `settleProve`
   * does). An explore hop waits for `foldExplore`, which sights its round's exchanges.
   */
  recordHop(hop: RouteHop): void {
    const { lane, method, persona, status, exchangeId } = hop
    this.countVerb(method)
    if (lane.kind === 'explore_round') return this.priors.hold(hop)
    const { workerId, roundId } = lane
    this.priors.add(hop, workerId, roundId)
    const r = this.routeKeyOf(method, `${hop.origin}${hop.wireRoute}`)
    if (r === null) this.counter('route_ledger.unparsable_exchange_path')
    else {
      const template = hopTemplateOf(r.pathTemplate, hop)
      const locationTemplate = hop.redirectLocationTemplate
      const by = { persona, status, locationTemplate, workerId, roundId, exchangeId }
      this.sight(r.method, template, by, liveExemplarOf(hop, new URL(this.target).origin))
    }
  }

  /** Record one `(persona, status, redirect target)` sighting of `METHOD template`: `null` when new, else its first sighting. */
  private sight(
    method: string,
    template: string,
    s: Omit<RouteSighting, 'authenticated'>,
    liveExemplar: string | null,
  ): RouteSighting | null {
    const key = `${method} ${template}`
    const entry: RouteEntry = this.routes.get(key) ?? {
      method,
      pathTemplate: template,
      sightings: new Map(),
      liveExemplar,
    }
    entry.liveExemplar ??= liveExemplar
    this.routes.set(key, entry)
    const at = `${s.persona} ${s.status} ${s.locationTemplate ?? ''}`
    const first = entry.sightings.get(at)
    if (first !== undefined) return first
    entry.sightings.set(at, { ...s, authenticated: this.authenticated.has(s.persona) })
    return null
  }

  /** One exchange's structural wire signals: a full-body foreign canary and a `3xx` to the minted redirect canary. */
  private openExchangeAnomalies(
    ex: ExploreScriptExchange,
    method: string,
    pathTemplate: string,
    fold: RouteLedgerFold,
  ): void {
    const origin = { kind: 'round', workerId: fold.workerId, roundId: fold.roundId } as const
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
      this.open({ kind, method, pathTemplate, exchangeIds, origin, detail }, CANARY_WITNESS)
    }
    if (ex.redirectCanaryOrigin !== undefined) {
      const detail = `${actor} redirect_canary_origin=${ex.redirectCanaryOrigin}`
      const redirect = {
        kind: 'redirect_canary',
        method,
        pathTemplate,
        exchangeIds,
        origin,
        detail,
      } as const
      this.open(redirect, CANARY_WITNESS)
    }
  }

  private factsOf(key: string, entry: RouteEntry, personaCount: number): RouteLedgerFact[] {
    const all = [...entry.sightings.values()]
    const out: RouteLedgerFact[] = []
    // Personas a write redirected to different targets (`302` beside `302`) are a raw delta fact, never a lead.
    const byStatus = this.statusSplitOf(entry)
    const split = byStatus.length >= 2 ? byStatus : redirectDestinationSplitOf(entry.method, all)
    if (split.length >= 2) out.push(this.fact('status_split', entry, split))
    const writes = all.filter(s => statusBucketOf(s.status) === '2xx')
    if (
      personaCount >= 2 &&
      isStateChangingMethod(entry.method) &&
      new Set(writes.map(s => s.persona)).size >= 2
    )
      out.push(this.fact('multi_persona_write', entry, writes))
    return out.filter(f => {
      const slot = `${key} ${f.kind}`
      const rendered = JSON.stringify(f.sightings)
      if (this.surfaced.get(slot) === rendered) return false
      this.surfaced.set(slot, rendered)
      return true
    })
  }

  /** The first sighting per status bucket (`2xx`, `4xx`, ...), in sighting order: a split when two or more. */
  private statusSplitOf(entry: RouteEntry): RouteSighting[] {
    const byBucket = new Map<string, RouteSighting>()
    for (const s of entry.sightings.values())
      if (!byBucket.has(statusBucketOf(s.status))) byBucket.set(statusBucketOf(s.status), s)
    return [...byBucket.values()]
  }

  /**
   * Whether a route's split is the designed role partition, never a lead: every sighting is an attested authenticated
   * persona with a host-attested role, each role drew exactly one status, and every non-2xx answer is a 401 / 403.
   * A same-role split (cross-tenant included), an anonymous or unresolved sighting, or a 404 / 5xx answer stays a lead.
   */
  private rolePartitioned(entry: RouteEntry): boolean {
    const answerByRole = new Map<string, string>()
    for (const s of entry.sightings.values()) {
      const role = s.authenticated ? (this.roster.get(s.persona)?.role ?? null) : null
      if (role === null) return false
      const answer = statusBucketOf(s.status) === '2xx' ? '2xx' : String(s.status)
      if (answer !== '2xx' && answer !== '401' && answer !== '403') return false
      const seen = answerByRole.get(role)
      if (seen !== undefined && seen !== answer) return false
      answerByRole.set(role, answer)
    }
    return answerByRole.size >= 2
  }

  private fact(
    kind: RouteLedgerFactKind,
    entry: RouteEntry,
    sightings: RouteSighting[],
  ): RouteLedgerFact {
    return { kind, method: entry.method, pathTemplate: entry.pathTemplate, sightings }
  }
}

/** `persona:auth|unauth status worker:round ex=<id>`: one sighting with its attested auth tag. */
function renderSighting(s: RouteSighting): string {
  const auth = s.authenticated ? 'auth' : 'unauth'
  const to = s.locationTemplate === null ? '' : ` -> ${s.locationTemplate}`
  return `${s.persona}:${auth} ${s.status}${to} ${s.workerId}:${s.roundId} ex=${s.exchangeId || 'unbound'}`
}

/**
 * The host-authored board lead text of one anomaly: kind, route, raw detail, the exchange ids it rests on and the
 * replay handle (`--from w<N>:r<M>`, the worker round that showed it, or the browser capture line).
 */
export function renderWireAnomaly(a: WireAnomaly): string {
  const head = `[wire_fact ${a.kind}] ${a.method} ${a.pathTemplate} · ${a.detail} · exchanges=${a.exchangeIds.join(',')}`
  switch (a.origin.kind) {
    case 'round':
      return `${head} · round ${a.origin.workerId}:${a.origin.roundId} · a proof replays it with --from ${a.origin.workerId}:${a.origin.roundId}`
    case 'browser':
      return `${head} · capture ${a.origin.visit}#L${a.origin.line} (never sent by an explore round)`
    default:
      return assertNever(a.origin, 'WireAnomalyOrigin')
  }
}
