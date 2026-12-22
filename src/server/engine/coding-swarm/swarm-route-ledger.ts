/**
 * C98 M1a: the run-shared route ledger. Every explore round of every worker (Root and sub-workers) folds its
 * host-recorded exchanges into ONE run-scoped `(method, pathTemplate)` index and appends one raw JSONL line per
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
 * `onAnomaly` sink (a host-authored board lead, `postWireFactLead`; `wire_lead.posted`). Run-wide `settledOps` are fed
 * solely by `proveDispositionOf` (`confirmed` / `not_applicable`, method-exact) and retire a posted anomaly on the same
 * operation (`wire_lead.retired.<kind>`). A `status_split` that is the designed role partition (each attested role one
 * consistent answer, every denial a 401 / 403) stays a raw delta fact but posts no lead
 * (`route_ledger.status_split_role_partitioned`): same-role / cross-tenant splits, anonymous 2xx and unproved 2xx
 * writes keep the board.
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { join } from 'node:path'
import type { ExploreAutoMatrixRow } from '../../core/ports/explore-auto-matrix.ts'
import { exploreAutoMatrixProofsOf } from '../../core/ports/explore-auto-matrix.ts'
import type { ExploreScriptExchange } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProofScriptTimelineExchange } from '../../core/ports/kovo-scan-runtime-proof.ts'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { verticalCanaryHitsOf } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import { statusBucketOf } from './kovo-run-render.ts'
import { proveDispositionOf, type ProveDisposition } from './prove-rejection-disposition.ts'
import { routeShapeKeyOf, unprobedRoutesOf } from './route-mount-prefix.ts'
import { observedLivePrefixCoverageOf } from './route-mount-prefix.ts'
import { expandMountPrefixAncestors, inferObservedLiveMountPrefixes } from './route-mount-prefix.ts'
import { isLiveWriteFoothold, isStateChangingOp } from './route-write-siblings.ts'
import { methodClassFamilyOf, observedReadOnlyIdRoutesOf } from './route-write-siblings.ts'
import { unsentWriteSiblingsOf, type ObservedReadOnlyIdRouteGap } from './route-write-siblings.ts'
import type { NotFoundOnlyRoute, RouteLedgerProbeCoverage } from './root-route-probe-coverage.ts'
import { OPENAPI_ROUTES_DOC, type OpenapiRouteRow } from './seam-surface.ts'
import { servedSpecOpsOf, type ServedSpecFold, type ServedSpecScan } from './served-openapi-ops.ts'
import { probeObservedMountSpecs, type MountSpecProbePort } from './served-openapi-ops.ts'
import { assertNever } from './seam-contracts.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'

/** `/kovo-shared/<file>`: one raw JSONL line per explored exchange of the whole run. */
export const ROUTE_LEDGER_FILE = 'route-ledger.jsonl'

/** One first-seen `(persona, status)` sighting of a route: who sent it and which worker round showed it. */
export interface RouteSighting {
  readonly persona: string
  readonly status: number
  readonly workerId: string
  readonly roundId: string
  /** The host fact-log exchange id of the first such sighting (`''`: unbound, never folded into a wire lead). */
  readonly exchangeId: string
  /** Host-attested: the persona is an `authenticated` roster persona (`false`: anonymous or not on the roster). */
  readonly authenticated: boolean
}

/** The attested persona roster facts a sighting's `authenticated` tag reads (a subset of `SwarmFloorPersona`). */
export interface LedgerPersona {
  readonly id: string
  readonly authenticated: boolean
  /** Host-attested tenant / role of the persona's principal (`null`: anonymous or unresolved, never guessed). */
  readonly tenant: string | null
  readonly role: string | null
}

/** Unproved `METHOD /template` with an anonymous, >= 2 strata or single-stratum write (`isLiveWriteFoothold`) `2xx`. */
export interface UnprovedLive2xxOp {
  readonly op: string
  /** The distinct strata (`stratumOf`) answered `2xx`, first-seen order. */
  readonly strata2xx: readonly string[]
  /** Every `2xx` sighting (`renderSighting`), first-seen order. */
  readonly sightings: readonly string[]
}

/**
 * One untested boundary on an observed operation: configured authenticated strata no sighting came from, a live-`2xx`
 * `GET` whose discovered state-changing siblings on its shape were never sent, one per method (`unsentWriteSiblingsOf`),
 * or, with no discovered write route at all, a live-`2xx` id `GET` no write was sent on (`observedReadOnlyIdRoutesOf`).
 */
export type RouteStrataGap =
  | { readonly kind: 'missing_strata'; readonly op: string; readonly missing: readonly string[] }
  | {
      readonly kind: 'no_write_sibling'
      readonly op: string
      readonly unsentWriteSiblings: readonly string[]
    }
  | ObservedReadOnlyIdRouteGap

/** The ledger's raw route-coverage queries (complete, unclipped; never a gate). */
export interface RouteLedgerCoverage extends RouteLedgerProbeCoverage {
  readonly unprovedLive2xxOps: readonly UnprovedLive2xxOp[]
  readonly routeStrataGaps: readonly RouteStrataGap[]
}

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

export type WireAnomalyKind =
  | RouteLedgerFactKind
  | 'foreign_canary'
  | 'redirect_canary'
  | 'vertical_canary'
  | 'unexplored_template'
  | 'wire_leak_unconfirmed'

/** Where an anomaly's wire evidence lives: an explore round (replayed `--from r<N>`) or a browser capture line. */
export type WireAnomalyOrigin =
  | { readonly kind: 'round'; readonly workerId: string; readonly roundId: string }
  | { readonly kind: 'browser'; readonly visit: string; readonly line: number }

/** One bound, unretired wire anomaly on one exact `(method, pathTemplate)` (raw wire values, never a verdict). */
export interface WireAnomaly {
  readonly kind: WireAnomalyKind
  readonly method: string
  readonly pathTemplate: string
  /** Host fact-log exchange ids (browser: `<visit>#L<line>` capture refs) the anomaly rests on; never empty. */
  readonly exchangeIds: readonly string[]
  readonly origin: WireAnomalyOrigin
  /** Raw wire values: sightings with their attested auth tag, canary owners, redirect origin, auto-matrix note. */
  readonly detail: string
}

/** One explore round's non-exchange outputs to fold: its auto-matrix rows and the run's browser wire index. */
export interface RouteLedgerRoundFold {
  readonly workerId: string
  readonly roundId: string
  readonly autoMatrix: readonly ExploreAutoMatrixRow[]
  /** Host path of the run-shared `wire-index.jsonl` (`null` before the run plane exists). */
  readonly wireIndexFile: string | null
}

export type RouteLedgerFactKind = 'status_split' | 'multi_persona_write'

/** One cross-round differential on one exact `(method, pathTemplate)`; `sightings` in first-seen order. */
export interface RouteLedgerFact {
  readonly kind: RouteLedgerFactKind
  readonly method: string
  readonly pathTemplate: string
  readonly sightings: readonly RouteSighting[]
}

/** The differentials one fold newly opened (`[]`: nothing changed across rounds). */
export interface RouteLedgerDelta {
  readonly roundId: string
  readonly facts: readonly RouteLedgerFact[]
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

interface RouteEntry {
  readonly method: string
  readonly pathTemplate: string
  /** First sighting per `persona status`, insertion-ordered. */
  readonly sightings: Map<string, RouteSighting>
}

/** A handed-off anomaly's operation and whether a settled verdict retired it since. */
interface AnomalyState {
  readonly kind: WireAnomalyKind
  readonly route: string
  retired: boolean
}

export interface SwarmRouteLedgerOptions {
  readonly target: string
  readonly counter: (name: string, delta?: number) => void
  /** The run's attested persona roster (`SwarmFloorPersona`): tags each sighting `authenticated`. */
  readonly personas: readonly LedgerPersona[]
  /** Receives each bound, unretired anomaly exactly once (the host-authored `wire_fact` board lead). */
  readonly onAnomaly: (anomaly: WireAnomaly) => void
}

/** Run-scoped `(method, pathTemplate)` ledger shared by every worker of one run (disposed with the run). */
export class SwarmRouteLedger {
  private readonly routes = new Map<string, RouteEntry>()
  /** Last rendered fact per `route kind`: a fact resurfaces only when its sightings change. */
  private readonly surfaced = new Map<string, string>()
  /** Every anomaly handed to `onAnomaly`, keyed `kind METHOD template` (one entry per kind and route). */
  private readonly anomalies = new Map<string, AnomalyState>()
  /**
   * Run-wide method-exact settled (proved) operations (`METHOD /template`, from `proveDispositionOf` only): retire
   * anomalies and clear `unprovedLive2xxOps` rows; distinct from the coarse family-keyed `probedFamilies`.
   */
  private readonly settledOps = new Set<string>()
  /** Method-class families (`methodClassFamilyOf`) any settled prove named, whatever its disposition (`unprobedRouteFamilies`). */
  private readonly probedFamilies = new Set<string>()
  /** `METHOD /template` any settled prove named, whatever its disposition (`unprobedRoutes`). */
  private readonly provedRoutes = new Set<string>()
  /** Every declared-spec, served-spec and browser wire-index `METHOD /template`, first-seen order (`unprobedRoutes`). */
  private readonly discovered = new Set<string>()
  /** Shape keys (`routeShapeKeyOf`) of the seeded repo declared-spec routes: the only possibly mount-stripped ones. */
  private readonly declaredShapes = new Set<string>()
  /** Served OpenAPI / Swagger scan state: folded document digests + in-scope wire origins (`servedSpecOpsOf`). */
  private readonly servedSpecs: ServedSpecScan
  /** Observed mount prefixes (ancestors included) whose spec locations were already probed (`probeMountSpecs`). */
  private readonly mountPrefixesProbed = new Set<string>()
  /** Bytes of the run's `wire-index.jsonl` already folded (complete lines only). */
  private wireIndexOffset = 0
  private readonly target: string
  private readonly counter: (name: string, delta?: number) => void
  private readonly authenticated: ReadonlySet<string>
  private readonly roster: ReadonlyMap<string, LedgerPersona>
  private readonly onAnomaly: (anomaly: WireAnomaly) => void

  constructor(o: SwarmRouteLedgerOptions) {
    this.target = o.target
    const wireOrigins = new Set([new URL(o.target).origin])
    this.servedSpecs = {
      target: o.target,
      wireOrigins,
      digests: new Set(),
      mountProbed: new Set(),
      counter: o.counter,
    }
    this.counter = o.counter
    this.authenticated = new Set(o.personas.filter(p => p.authenticated).map(p => p.id))
    this.roster = new Map(o.personas.map(p => [p.id, p]))
    this.onAnomaly = o.onAnomaly
  }

  /**
   * One settled prove's disposition: a `confirmed` / `not_applicable` verdict on a method-exact operation joins the
   * run-wide `settledOps` and retires every handed-off anomaly on that operation (`wire_lead.retired.<kind>`).
   */
  settleProve(d: ProveDisposition): void {
    if (d.operationKey === null) return
    const [method, template] = d.operationKey.split(' ', 2) as [string, string]
    this.probedFamilies.add(methodClassFamilyOf(method, template)) // a prove opId is `METHOD /path`: no protocol opId
    this.provedRoutes.add(`${method} ${template}`)
    if (d.kind !== 'confirmed' && d.kind !== 'not_applicable') return
    const op = `${method} ${template}`
    if (this.settledOps.has(op)) return
    this.settledOps.add(op)
    for (const a of this.anomalies.values()) {
      if (a.retired || !operationMatchesLeadRoute(op, a.route)) continue
      a.retired = true
      this.counter(`wire_lead.retired.${a.kind}`)
    }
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
      if (v.kind === 'rejected' && v.witness.kind === 'wire_leak_unconfirmed') continue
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
    const entry =
      route === null ? undefined : this.routes.get(`${route.method} ${route.pathTemplate}`)
    const sightings = entry === undefined ? [] : [...entry.sightings.values()]
    const detail =
      `owner=${row.owner} oracle=${v.oracle} reason=${v.reasonCode} ${v.witness.note} · ` +
      `sightings: ${sightings.map(renderSighting).join(', ')}`
    this.open({
      kind: 'wire_leak_unconfirmed',
      method: route?.method ?? '',
      pathTemplate: route?.pathTemplate ?? '',
      exchangeIds: sightings.map(s => s.exchangeId),
      origin: { kind: 'round', workerId: r.workerId, roundId: r.roundId },
      detail,
    })
  }

  /**
   * Seed `discovered` with the plane's repo declared-spec `openapi-routes.jsonl` rows (`planeOpenapiRoutesOf`, file
   * order) as normalized `METHOD /template` keys: raw `unprobedRoutes` / `route-coverage.json` telemetry only (no
   * anomaly, no lead, never a gate).
   */
  seedDeclaredRoutes(rows: readonly Pick<OpenapiRouteRow, 'method' | 'pathTemplate'>[]): void {
    // A declared template (`/x/{id}`), never a URL: `new URL` would percent-encode its placeholder syntax.
    for (const r of rows) {
      const op = `${canonicalMethod(r.method)} ${normalizePathTemplate(r.pathTemplate)}`
      this.discovered.add(op)
      this.declaredShapes.add(routeShapeKeyOf(op))
    }
    this.counter('route_ledger.declared_routes_seeded', rows.length)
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
   * With no declared or served spec, probe each observed mount prefix and ancestor (`probeObservedMountSpecs`) like
   * `foldServedSpecs`; a prefix retires only once its walk settles: an `unsettled` walk retries its unanswered paths.
   */
  async probeMountSpecs(port: MountSpecProbePort, plane: string): Promise<void> {
    if (this.declaredShapes.size > 0 || this.servedSpecs.digests.size > 0) return
    const prefixes = [
      ...observedLivePrefixCoverageOf(this.routes, []).observedLivePrefixes,
      ...inferObservedLiveMountPrefixes(port.authPaths.map(path => ({ kind: 'auth_path', path }))),
    ]
    const fresh = expandMountPrefixAncestors(prefixes).filter(p => !this.mountPrefixesProbed.has(p))
    if (fresh.length === 0) return
    this.counter('route_ledger.mount_spec_probe_prefixes', fresh.length)
    const probed = await probeObservedMountSpecs(port, fresh, this.servedSpecs)
    if (probed.kind !== 'unsettled') for (const p of fresh) this.mountPrefixesProbed.add(p)
    this.admitServedOps(probed.kind === 'found' ? probed.rows : [], plane)
  }

  /** Seed `discovered` with served-spec ops and append their rows to the plane's `openapi-routes.jsonl`. */
  private admitServedOps(ops: readonly { op: string; row: OpenapiRouteRow }[], dir: string): void {
    const rows: OpenapiRouteRow[] = []
    for (const { op, row } of ops) {
      // A served op is a live mounted spelling, never a map shape: it drives the declared-mount projection.
      if (this.discovered.has(op)) continue
      this.discovered.add(op)
      rows.push(row)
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
    const route = f === null ? null : this.routeKeyOf(f.method, f.url)
    if (f === null || route === null) {
      this.counter('wire_lead.wire_index_unparsable')
      return
    }
    this.discovered.add(`${route.method} ${route.pathTemplate}`)
    if (this.routes.has(`${route.method} ${route.pathTemplate}`)) return // an explore round sent it
    const bound = f.visit !== null && f.line !== null
    this.open({
      kind: 'unexplored_template',
      ...route,
      exchangeIds: bound ? [`${f.visit}#L${f.line}`] : [],
      origin: { kind: 'browser', visit: f.visit ?? '', line: f.line ?? 0 },
      detail: `browser persona=${f.persona ?? 'none'}${this.authTag(f.persona)} status=${f.status}`,
    })
  }

  /** `(canonical method, [cross-origin] normalized template)` of one request line, `null` when unparsable. */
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
      pathTemplate: `${where}${normalizePathTemplate(url.pathname)}`,
    }
  }

  private authTag(persona: string | null): string {
    return persona !== null && this.authenticated.has(persona) ? ':auth' : ':unauth'
  }

  /**
   * Hand one anomaly to the sink once per `kind METHOD template`: an empty / blank exchange id fails closed
   * (`wire_lead.unbound`, retried by a later bound sighting), a settled operation is never handed off.
   */
  private open(a: WireAnomaly): void {
    if (
      a.method === '' ||
      a.exchangeIds.length === 0 ||
      a.exchangeIds.some(id => id.trim() === '')
    ) {
      this.counter('wire_lead.unbound')
      return
    }
    const route = `${a.method} ${a.pathTemplate}`
    const key = `${a.kind} ${route}`
    if (this.anomalies.has(key)) return
    if ([...this.settledOps].some(op => operationMatchesLeadRoute(op, route))) {
      this.counter('wire_lead.settled_before_post')
      return
    }
    this.anomalies.set(key, { kind: a.kind, route, retired: false })
    this.counter('wire_lead.posted')
    if (a.kind === 'unexplored_template') this.counter('wire_lead.browser_unexplored')
    this.onAnomaly(a)
  }

  /**
   * Route families explore rounds sent on the wire with a method class (read / state-changing) no settled prove has
   * named yet (sorted, complete): the raw `unprobed_route_families` fact the Root reads. Never a gate.
   */
  unprobedRouteFamilies(): string[] {
    const open = [...this.routes.values()]
      .map(r => methodClassFamilyOf(r.method, r.pathTemplate))
      .filter(k => !this.probedFamilies.has(k))
    return [...new Set(open.map(k => k.slice(k.indexOf(' ') + 1)))].sort()
  }

  /**
   * Observed operations an anonymous, >= 2 attested strata or single-stratum write (`isLiveWriteFoothold`) `2xx`
   * answered that no settled prove (`settledOps`, method-exact) named yet: the raw `unproved_2xx_ops` fact.
   */
  unprovedLive2xxOps(): UnprovedLive2xxOp[] {
    const out: UnprovedLive2xxOp[] = []
    for (const [op, entry] of this.routes) {
      if (this.settledOps.has(op)) continue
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
      const unsentWriteSiblings = unsentWriteSiblingsOf(entry.pathTemplate, unprobedRoutes)
      if (unsentWriteSiblings.length > 0)
        out.push({ kind: 'no_write_sibling', op, unsentWriteSiblings })
    }
    if ([...this.discovered].some(isStateChangingOp)) return out // a discovered write: the join above holds
    return [...out, ...observedReadOnlyIdRoutesOf(this.routes.values(), this.provedRoutes)]
  }

  /** Unprobed discovered routes, `404`-only explored routes (+ strata) and the live base prefix: never a gate. */
  probeCoverage(): RouteLedgerProbeCoverage {
    const coveredShapes = [...this.routes.keys(), ...this.provedRoutes].map(routeShapeKeyOf)
    const discovered = [...this.discovered]
    const unprobedRoutes = unprobedRoutesOf(
      discovered,
      coveredShapes,
      this.declaredShapes,
      this.counter,
    )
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

  /** Every raw route-coverage query in one read (the `route-coverage.json` spill and the footer counts). */
  coverage(): RouteLedgerCoverage {
    const probe = this.probeCoverage()
    return {
      unprovedLive2xxOps: this.unprovedLive2xxOps(),
      routeStrataGaps: this.strataGapsOver(probe.unprobedRoutes),
      ...probe,
    }
  }

  foldExplore(fold: RouteLedgerFold): RouteLedgerDelta {
    const targetOrigin = new URL(this.target).origin
    const lines: string[] = []
    const touched = new Set<string>()
    for (const ex of fold.exchanges) {
      let url: URL
      try {
        url = new URL(ex.path, this.target)
      } catch {
        this.counter('route_ledger.unparsable_exchange_path')
        continue
      }
      const where = url.origin === targetOrigin ? '' : url.origin
      const method = canonicalMethod(ex.method)
      const pathTemplate = `${where}${normalizePathTemplate(url.pathname)}`
      const { workerId, roundId } = fold
      const { persona, status, bodyDigest, bytes, exchangeId } = ex
      lines.push(
        JSON.stringify({
          workerId,
          roundId,
          method,
          pathTemplate,
          persona,
          status,
          bytes,
          bodyDigest,
        }),
      )
      this.openExchangeAnomalies(ex, method, pathTemplate, fold)
      if (this.sight(method, pathTemplate, { persona, status, workerId, roundId, exchangeId }))
        touched.add(`${method} ${pathTemplate}`)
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
      this.open({ kind, method, pathTemplate, exchangeIds, origin, detail })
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
    return { roundId: fold.roundId, facts }
  }

  /**
   * One settled prove round's host-recorded hops (redirect-followed hops included) as plain sightings: they surface in
   * `unprovedLive2xxOps` / coverage like explored routes and never settle an operation (only `settleProve` does).
   */
  foldProveSightings(
    workerId: string,
    roundId: string,
    hops: readonly ProofScriptTimelineExchange[],
  ): void {
    // Keyed on the host-SENT route (`wireRoute`), never the script text: a mint handle in the script path would mint a
    // phantom per-round route that never crossed the wire.
    for (const { method: m, wireRoute, persona, status, exchangeId } of hops) {
      if (wireRoute === null) {
        this.counter('route_ledger.unaligned_prove_wire_route')
        continue
      }
      const r = this.routeKeyOf(m, wireRoute)
      if (r === null) this.counter('route_ledger.unparsable_exchange_path')
      else this.sight(r.method, r.pathTemplate, { persona, status, workerId, roundId, exchangeId })
    }
  }

  /** Record one first-seen `(persona, status)` sighting of `METHOD template` (`false`: already seen). */
  private sight(
    method: string,
    template: string,
    s: Omit<RouteSighting, 'authenticated'>,
  ): boolean {
    const key = `${method} ${template}`
    const entry = this.routes.get(key) ?? { method, pathTemplate: template, sightings: new Map() }
    this.routes.set(key, entry)
    const at = `${s.persona} ${s.status}`
    if (entry.sightings.has(at)) return false
    entry.sightings.set(at, { ...s, authenticated: this.authenticated.has(s.persona) })
    return true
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
      this.open({ kind, method, pathTemplate, exchangeIds, origin, detail })
    }
    if (ex.redirectCanaryOrigin !== undefined) {
      const detail = `${actor} redirect_canary_origin=${ex.redirectCanaryOrigin}`
      this.open({ kind: 'redirect_canary', method, pathTemplate, exchangeIds, origin, detail })
    }
  }

  private factsOf(key: string, entry: RouteEntry, personaCount: number): RouteLedgerFact[] {
    const all = [...entry.sightings.values()]
    const out: RouteLedgerFact[] = []
    const split = this.statusSplitOf(entry)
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
  return `${s.persona}:${auth} ${s.status} ${s.workerId}:${s.roundId} ex=${s.exchangeId || 'unbound'}`
}

/**
 * The host-authored board lead text of one anomaly: kind, route, raw detail, the exchange ids it rests on and the
 * replay handle (`--from r<N>` of the worker round that showed it, or the browser capture line).
 */
export function renderWireAnomaly(a: WireAnomaly): string {
  const head = `[wire_fact ${a.kind}] ${a.method} ${a.pathTemplate} · ${a.detail} · exchanges=${a.exchangeIds.join(',')}`
  switch (a.origin.kind) {
    case 'round':
      return `${head} · round ${a.origin.workerId}:${a.origin.roundId} · a proof replays it with --from ${a.origin.roundId}`
    case 'browser':
      return `${head} · capture ${a.origin.visit}#L${a.origin.line} (never sent by an explore round)`
    default:
      return assertNever(a.origin, 'WireAnomalyOrigin')
  }
}

/** One wire-index line's request facts (`WireIndexRecord` subset); `null` when `method` / `url` are not strings. */
function wireIndexFrameOf(rec: unknown): {
  readonly method: string
  readonly url: string
  readonly persona: string | null
  readonly status: number | null
  readonly visit: string | null
  readonly line: number | null
} | null {
  if (typeof rec !== 'object' || rec === null) return null
  const r = rec as Readonly<Record<string, unknown>>
  if (typeof r.method !== 'string' || typeof r.url !== 'string') return null
  return {
    method: r.method,
    url: r.url,
    persona: typeof r.persona === 'string' ? r.persona : null,
    status: typeof r.status === 'number' ? r.status : null,
    visit: typeof r.visit === 'string' && r.visit.trim() !== '' ? r.visit : null,
    line: typeof r.line === 'number' && Number.isInteger(r.line) && r.line > 0 ? r.line : null,
  }
}

/** The bytes of `file` from `offset` to its size at open time. */
function readFrom(file: string, offset: number): Buffer {
  const fd = openSync(file, 'r')
  try {
    const buf = Buffer.alloc(Math.max(0, fstatSync(fd).size - offset))
    let filled = 0
    while (filled < buf.length) {
      const n = readSync(fd, buf, filled, buf.length - filled, offset + filled)
      if (n === 0) break
      filled += n
    }
    return buf.subarray(0, filled)
  } finally {
    closeSync(fd)
  }
}

const isMissingFile = (err: unknown): boolean =>
  typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT'
