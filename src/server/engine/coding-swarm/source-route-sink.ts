/**
 * C3 W1: the run's one source-anchor sink, behind `kovo-board route`, `kovo-board lead --at` and
 * `kovo-board fact --prelude`. A worker names code as `file:line`; the host admits it only when that line exists in the
 * run's `/repos` checkout (`loadJailedSourceLines`), so no route or lead ever rests on an unverified anchor.
 *
 *   - `registerRoutes` takes a whole batch or nothing: rows go to `/kovo-shared/source-routes.jsonl` and to the route
 *     ledger as `source_attested` (raw coverage telemetry). Never a board note, never a lead: `board_messages` stays
 *     the evidenced-lead queue.
 *   - `readAnchor` verifies one anchor and returns its repo-relative `path:line`.
 *   - `followLead` keeps a posted lead's anchor; `leadPacket` reads the lines around it for the worker spawned on it.
 *   - `areaOfRoute` names the handler file of a registered route, which scopes a wire-fact lead's delivery.
 *
 * Like the board's planes it starts unbound and refuses until the coordinator binds the run (`dispose` unbinds it).
 */
import { METHODS } from 'node:http'
import { join } from 'node:path'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import { redact } from '../../redact.ts'
import { loadJailedSourceLines, type JailedSourceLines } from '../source-tools.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { routeShapeKeyOf } from './route-mount-prefix.ts'
import { isStateChangingOp } from './route-write-siblings.ts'
import { SOURCE_ROUTES_FILE } from './shared-plane-readme.ts'
import { leadRouteOf } from './swarm-board.ts'
import type { SwarmRouteLedger } from './swarm-route-ledger.ts'
import { freezeAppPrelude, type AppPreludeFreeze } from './worker-prelude.ts'

/** Lines of context read on each side of a followed lead's anchor. */
const SOURCE_ANCHOR_CONTEXT_LINES = 12

/** One host-verified `path:line` (repo-relative, 1-based) that exists in the run's checkout. */
export interface SourceAnchorPacket {
  readonly path: string
  readonly line: number
}

/** Verbatim source around a lead's anchor (1-based, inclusive `startLine..endLine`). */
export interface LeadSourcePacket extends SourceAnchorPacket {
  readonly startLine: number
  readonly endLine: number
  readonly text: string
}

/** A lead's source lines: `unanchored` (it named no `--at`), or `refused` when its file no longer reads. */
export type LeadPacketRead =
  | { readonly kind: 'read'; readonly packet: LeadSourcePacket }
  | { readonly kind: 'unanchored' }
  | { readonly kind: 'refused'; readonly reason: string }

type AnchorRead =
  | { readonly kind: 'verified'; readonly packet: SourceAnchorPacket }
  | { readonly kind: 'refused'; readonly reason: string }

type RouteRegistration =
  | {
      readonly kind: 'registered'
      readonly added: number
      /** Rows of the batch the run already held (not re-appended). */
      readonly known: number
      readonly discovered: number
      readonly wireSent: number
      readonly unprobedWrites: number
    }
  | { readonly kind: 'refused'; readonly reasons: readonly string[] }

interface SourceRouteRow {
  readonly method: string
  readonly pathTemplate: string
  /** Repo-relative `path:line` of the handler. */
  readonly at: string
  /** The worker's own words on the route's guards (`''`: none). */
  readonly note: string
}

/** The run a sink serves; `repoRoot` is `null` on a black-box run. */
interface SourceRouteRun {
  readonly repoRoot: string | null
  readonly plane: RunSharedPlane
  readonly routeLedger: SwarmRouteLedger
}

type SinkState =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'bound'; readonly run: SourceRouteRun }

type SourceLoader = (path: string) => JailedSourceLines

const REPOS_PREFIX = '/repos/'
const UNBOUND = 'no run is bound to the source-route sink'

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** Verify `[/repos/]path:line` against the checkout; `lines` is its whole file. */
function anchoredFileOf(load: SourceLoader, raw: string) {
  const text = raw.trim()
  const colon = text.lastIndexOf(':')
  const line = Number(text.slice(colon + 1))
  if (colon <= 0 || !Number.isSafeInteger(line) || line < 1)
    return refused(`'${text}' is not file:line (one 1-based line)`)
  const named = text.slice(0, colon)
  const source = load(named.startsWith(REPOS_PREFIX) ? named.slice(REPOS_PREFIX.length) : named)
  if (!source.ok) return refused(`${text}: ${source.errorCode}: ${source.message}`)
  const { relPath, lines } = source
  // A final newline ends the last line; it does not open another one.
  const total = lines.at(-1) === '' ? lines.length - 1 : lines.length
  if (line > total) return refused(`${text}: line out of range (${relPath} has ${total} lines)`)
  return { kind: 'verified', path: relPath, line, lines: lines.slice(0, total) } as const
}

function anchorPacketOf(load: SourceLoader, raw: string): AnchorRead {
  const read = anchoredFileOf(load, raw)
  if (read.kind === 'refused') return read
  return { kind: 'verified', packet: { path: read.path, line: read.line } }
}

/**
 * A whole path segment that is one named parameter: `<name>` / `<converter:name>` or `{name}` / `{name:constraint}`
 * (a constraint may hold one level of braces, e.g. a `{4}` quantifier).
 */
// @syntactic-regex: rfc RFC 6570 §2.2 brace expression + its angle-bracket spelling — route parameter delimiters only.
const ROUTE_PARAM_SEGMENT_RE =
  /^(?:<(?:[^<>]*:)?([\w-]+)>|\{([\w-]+)(?::[^{}]*(?:\{[^{}]*\}[^{}]*)*)?\})$/

/** `path` with every whole-segment parameter spelled `:name`; literal and partly templated segments stay verbatim. */
const canonicalParamsOf = (path: string): string =>
  path
    .split('/')
    .map(segment => {
      const param = ROUTE_PARAM_SEGMENT_RE.exec(segment)
      return param === null ? segment : `:${param[1] ?? param[2]}`
    })
    .join('/')

/** One `METHOD /path file:line [guard note]` row, tab- or blank-separated (`string`: why it is refused). */
function routeRowOf(load: SourceLoader, raw: string): SourceRouteRow | string {
  const cells = raw.includes('\t') ? raw.split('\t') : raw.split(' ')
  const [method = '', path = '', at = '', ...note] = cells.map(c => c.trim()).filter(Boolean)
  const route = leadRouteOf(`${method} ${canonicalParamsOf(path)}`)
  if (route === null || at === '') return 'not METHOD /path file:line [guard]'
  const space = route.indexOf(' ')
  const verb = route.slice(0, space)
  if (!METHODS.includes(verb))
    return `'${method}' is not one HTTP method (write one row per method)`
  const read = anchorPacketOf(load, at)
  if (read.kind === 'refused') return read.reason
  return {
    method: verb,
    pathTemplate: route.slice(space + 1),
    at: `${read.packet.path}:${read.packet.line}`,
    note: redact(note.join(' ')),
  }
}

/** Run-scoped (one per `SwarmRunLedger`, shared by every session). */
export class SourceRouteSink {
  private state: SinkState = { kind: 'unbound' }
  /** Every registered row, as its worker-independent JSON. */
  private readonly rows = new Set<string>()
  /** Route shape -> the handler file its first registration named. */
  private readonly handlers = new Map<string, string>()
  /** Board lead seq -> its verified anchor. */
  private readonly leadAnchors = new Map<number, SourceAnchorPacket>()

  /** Bind the run once its shared plane exists; a second binding is a caller bug. */
  bind(run: SourceRouteRun): void {
    if (this.state.kind === 'bound') throw new Error('SourceRouteSink.bind: already bound')
    this.state = { kind: 'bound', run }
  }

  dispose(): void {
    this.state = { kind: 'unbound' }
    this.rows.clear()
    this.handlers.clear()
    this.leadAnchors.clear()
  }

  /** Verify one `file:line` against the checkout. */
  readAnchor(raw: string): AnchorRead {
    const load = this.loader()
    return typeof load === 'string' ? refused(load) : anchorPacketOf(load, raw)
  }

  /** Register a batch of rows (one per line). Any refused row refuses the batch: nothing is written. */
  registerRoutes(workerId: string, batch: string): RouteRegistration {
    const load = this.loader()
    if (this.state.kind === 'unbound' || typeof load === 'string')
      return { kind: 'refused', reasons: [typeof load === 'string' ? load : UNBOUND] }
    const { plane, routeLedger } = this.state.run
    const rows: SourceRouteRow[] = []
    const reasons: string[] = []
    for (const [i, raw] of batch.split('\n').entries()) {
      if (raw.trim() === '') continue
      const row = routeRowOf(load, raw)
      if (typeof row === 'string') reasons.push(`row ${i + 1}: ${row}`)
      else rows.push(row)
    }
    if (rows.length === 0 && reasons.length === 0) reasons.push('no rows on stdin')
    if (reasons.length > 0) return { kind: 'refused', reasons }
    const fresh = new Map(rows.map(r => [JSON.stringify(r), r]))
    for (const key of fresh.keys()) if (this.rows.has(key)) fresh.delete(key)
    if (fresh.size > 0) {
      const lines = [...fresh.values()].map(r => JSON.stringify({ workerId, ...r }))
      mkdirShared(plane.hostDir)
      appendLineShared(join(plane.hostDir, SOURCE_ROUTES_FILE), lines.join('\n'))
      routeLedger.declareSource([...fresh.values()])
    }
    for (const [key, r] of fresh) {
      this.rows.add(key)
      const shape = routeShapeKeyOf(`${r.method} ${r.pathTemplate}`)
      if (!this.handlers.has(shape)) this.handlers.set(shape, r.at.slice(0, r.at.lastIndexOf(':')))
    }
    const { discovered, wireSent } = routeLedger.tally()
    const { unprobedRoutes } = routeLedger.probeCoverage()
    return {
      kind: 'registered',
      added: fresh.size,
      known: rows.length - fresh.size,
      discovered,
      wireSent,
      unprobedWrites: unprobedRoutes.filter(isStateChangingOp).length,
    }
  }

  /** The handler file a registered route names (`null`: none), as a lead's target area. */
  areaOfRoute(route: string | null): string | null {
    return route === null ? null : (this.handlers.get(routeShapeKeyOf(route)) ?? null)
  }

  /** Keep a posted lead's verified anchor for the worker that follows it up. */
  followLead(leadSeq: number, anchor: SourceAnchorPacket): void {
    this.leadAnchors.set(leadSeq, anchor)
  }

  /** Read the source lines around a posted lead's anchor. */
  leadPacket(leadSeq: number): LeadPacketRead {
    const anchor = this.leadAnchors.get(leadSeq)
    if (anchor === undefined) return { kind: 'unanchored' }
    const load = this.loader()
    if (typeof load === 'string') return refused(load)
    const read = anchoredFileOf(load, `${anchor.path}:${anchor.line}`)
    if (read.kind === 'refused') return read
    const { path, line, lines } = read
    const startLine = Math.max(1, line - SOURCE_ANCHOR_CONTEXT_LINES)
    const endLine = Math.min(lines.length, line + SOURCE_ANCHOR_CONTEXT_LINES)
    const text = lines.slice(startLine - 1, endLine).join('\n')
    return { kind: 'read', packet: { path, line, startLine, endLine, text } }
  }

  /** Offer `note` to the write-once `/kovo-shared/app-prelude.md` (`null`: no run plane is bound). */
  freezePrelude(note: string): AppPreludeFreeze | null {
    return this.state.kind === 'bound' ? freezeAppPrelude(this.state.run.plane, note) : null
  }

  isBound(): boolean {
    return this.state.kind === 'bound'
  }

  /** A checkout reader that loads each file once per command, or why there is none. */
  private loader(): SourceLoader | string {
    if (this.state.kind === 'unbound') return UNBOUND
    const { repoRoot } = this.state.run
    if (repoRoot === null) return 'this run has no /repos checkout to verify file:line against'
    const loaded = new Map<string, JailedSourceLines>()
    return path => {
      const source = loaded.get(path) ?? loadJailedSourceLines(repoRoot, path)
      loaded.set(path, source)
      return source
    }
  }
}
