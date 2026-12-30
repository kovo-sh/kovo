/**
 * C3 W1: the run's one source-anchor sink, behind `kovo-board route`, `kovo-board lead --at` and
 * `kovo-board fact --prelude`. A worker names code as `file:line`; the host admits it only when that line exists in the
 * run's `/repos` checkout (`loadJailedSourceLines`), so no route or lead ever rests on an unverified anchor.
 *
 *   - `registerRoutes` takes every valid row of a batch and names each refused one: rows go to
 *     `/kovo-shared/source-routes.jsonl` and to the route
 *     ledger as `source_attested` with their handler files (raw coverage telemetry). Never a board note, never a lead:
 *     `board_messages` stays the evidenced-lead queue. A route whose words the anchored file spells is recorded as such
 *     (`sourceSpellsRoute`): the anchor alone proves a line, not the route a worker says is there. `--params` names the
 *     handler reads are declared on the route once the anchored files spell them (`source-param-verifier.ts`).
 *     A row may name another in-scope origin (`METHOD http://svc-b/path`, or `--origin`); any other origin is refused.
 *   - `readAnchor` verifies one anchor and returns its repo-relative `path:line`.
 *   - `followLead` keeps a posted lead's anchor; `leadPacket` reads the lines around it for the worker spawned on it.
 *   - `anchoredDirs` lists the source directories a verified anchor of the run names (`anchored_dirs`).
 *   - `frontier` is the run's open work (`kovo-board open`); `noteShellCommand` keeps the source files a command named.
 *   - `areaOfRoute` names the handler file of a registered route, which scopes a wire-fact lead's delivery.
 *
 * Like the board's planes it starts unbound and refuses until the coordinator binds the run (`dispose` unbinds it).
 */
import { readdirSync } from 'node:fs'
import { join, posix } from 'node:path'
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { isHttpMethod } from '../../core/url/exact-operation.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  parseSourceOperationKey,
  spelledDeclarableQueryOf,
  spelledParamNamesOf,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { parseRepoRelativePath, type RepoRelativePath } from '../../core/path/repo-relative-path.ts'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import type { ParamName } from '../../protocol/param-name.ts'
import { redact } from '../../redact.ts'
import { sourceSpellsRoute } from '../../verify/policy-corroboration/declared-route-words.ts'
import { loadJailedSourceLines, type JailedSourceLines } from '../source-tools.ts'
import type { FrontierItem } from './board-frontier.ts'
import { dirOf } from './live-source-dirs.ts'
import { namedSourcePathsOf } from './named-source-paths.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { SOURCE_ROUTES_FILE } from './shared-plane-readme.ts'
import { readScopedOperation, type ScopedOperationSpelling } from './scoped-operation-spelling.ts'
import type { RunSurfaceAdapter } from './seam-surface-adapter.ts'
import { verifySourceParams, type ParamSourceFile } from './source-param-verifier.ts'
import { spellingOf } from './surface-spelling.ts'
import type { SurfaceWorkCounts } from './surface-rows.ts'
import type { WorkerScope } from './worker-open-work.ts'
import { freezeAppPrelude, type AppPreludeFreeze } from './worker-prelude.ts'

/** Lines of context read on each side of a followed lead's anchor. */
const SOURCE_ANCHOR_CONTEXT_LINES = 12

/** One host-verified `path:line` (repo-relative, 1-based) that exists in the run's checkout. */
export interface SourceAnchorPacket {
  readonly path: RepoRelativePath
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
      /** Parameters the added rows declared (`--params`). */
      readonly declaredParams: number
      /** Why each other line of the batch was refused, by its row number (`[]`: every line was taken). */
      readonly refusedRows: readonly string[]
    }
  /** No line was taken. */
  | { readonly kind: 'refused'; readonly reasons: readonly string[] }

interface SourceRouteRow {
  readonly method: string
  /**
   * `/template[?dispatch][#protocol-op]`: handlers multiplexed on one URL are distinct rows. A path keeps its
   * declarable query (`declarableQueryOf`), or the bare parameter its handler branches on (`?source_id`). Absolute
   * (`http://svc-b/template`) for a route off the run's target.
   */
  readonly pathTemplate: string
  /** Repo-relative `path:line` of the handler. */
  readonly at: string
  /** The worker's own words on the route's guards (`''`: none). */
  readonly note: string
  /** The verified `--params` names (`[]`: the worker named none). */
  readonly params: readonly ParamName[]
}

/** The run a sink serves; `repoRoot` is `null` on a black-box run. */
interface SourceRouteRun {
  readonly repoRoot: string | null
  readonly plane: RunSharedPlane
  readonly routeLedger: RunSurfaceAdapter
  /** Ask for a rewrite of `/kovo-shared/route-coverage.json`: a registration changes what it lists. */
  readonly spillRouteCoverage: () => void
}

type SinkState =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'bound'; readonly run: SourceRouteRun }

type SourceLoader = (path: RepoRelativePath) => JailedSourceLines

/**
 * `METHOD /shape` of one operation, every id placeholder syntax folded to `{id}`; `exact` keeps the dispatch query and
 * protocol op multiplexed on the transport. `null`: not a `METHOD /path` text.
 */
function shapeKeyOf(op: string, naming: 'exact' | 'transport'): string | null {
  const key = parseCanonicalOperationKey(op)
  if (key === null) return null
  const { method, template, dispatch, opId } = operationPartsOf(key)
  const shape = `${method} ${normalizeRouteShape(template)}`
  return naming === 'transport' ? shape : JSON.stringify([shape, dispatch, opId])
}

/**
 * The regular files directly inside `dir`, repo-relative, whatever they contain. Symlinks and secret files are left out:
 * the anchor reader refuses them.
 */
const filesInDir =
  (repoRoot: string) =>
  (dir: string): string[] =>
    readdirSync(join(repoRoot, dir), { withFileTypes: true })
      .filter(e => e.isFile())
      .map(e => parseRepoRelativePath(posix.join(dir, e.name)))
      .flatMap(p => (p.kind === 'rejected' ? [] : [p.path]))

/** The handler file of a registered row (`at` without its line). */
const handlerFileOf = ({ at }: SourceRouteRow): string => at.slice(0, at.lastIndexOf(':'))

/** Whether the file a verified row is anchored at spells the row's words. */
function fileSpells(load: SourceLoader, row: SourceRouteRow): boolean {
  const anchor = anchorPacketOf(load, row.at)
  if (anchor.kind === 'refused') return false
  const source = load(anchor.packet.path)
  return (
    source.ok &&
    sourceSpellsRoute(spellingOf(row, '').path, { path: anchor.packet.path, lines: source.lines })
  )
}

const ROUTE_ROW_FORM =
  'not METHOD[,METHOD] /path file:line [--origin scheme://host] [--params plane:name,...] [--params-at file:line] [guard]'

const UNBOUND = 'no run is bound to the source-route sink'

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** Parse `[/repos/]path:line` (lexically jailed) and verify it against the checkout. */
function anchorPacketOf(load: SourceLoader, raw: string): AnchorRead {
  const text = raw.trim()
  const colon = text.lastIndexOf(':')
  const line = Number(text.slice(colon + 1))
  if (colon <= 0 || !Number.isSafeInteger(line) || line < 1)
    return refused(`'${text}' is not file:line (one 1-based line)`)
  const parsed = parseRepoRelativePath(text.slice(0, colon).trim())
  if (parsed.kind === 'rejected') return refused(`${text}: ${parsed.code}: ${parsed.message}`)
  const packet = { path: parsed.path, line }
  const read = anchoredFileOf(load, packet)
  return read.kind === 'refused' ? read : { kind: 'verified', packet }
}

/** Read an anchor's whole file (`lines`); refused when it no longer reads or lost the anchored line. */
function anchoredFileOf(load: SourceLoader, { path, line }: SourceAnchorPacket) {
  const text = `${path}:${line}`
  const source = load(path)
  if (!source.ok) return refused(`${text}: ${source.errorCode}: ${source.message}`)
  const { lines } = source
  // A final newline ends the last line; it does not open another one.
  const total = lines.at(-1) === '' ? lines.length - 1 : lines.length
  if (line > total) return refused(`${text}: line out of range (${path} has ${total} lines)`)
  return { kind: 'verified', lines: lines.slice(0, total) } as const
}

/** The leading comma list of `cells` (blanks around a comma allowed), and the cells after it. */
function commaListOf(cells: readonly string[]): { list: string; rest: readonly string[] } {
  let list = cells[0] ?? ''
  let i = 1
  for (; i < cells.length; i += 1) {
    const cell = cells[i]!
    if (
      cell.startsWith('/') ||
      cell.startsWith('--') ||
      !(list.endsWith(',') || cell.startsWith(','))
    )
      break
    list += cell
  }
  return { list, rest: cells.slice(i) }
}

/** What follows a row's path; `list` is the unread `--params` value (`null`: not given). */
interface RouteRowTail {
  readonly at: string
  /** The unread `--origin` value (`null`: not given). */
  readonly origin: string | null
  readonly list: string | null
  readonly paramsAt: readonly string[]
  readonly note: readonly string[]
}

/** The anchor and the flags of a row, in any order, then its guard note (`string`: why the row is refused). */
function rowTailOf(cells: readonly string[]): RouteRowTail | string {
  let at = ''
  let origin: string | null = null
  let list: string | null = null
  const paramsAt: string[] = []
  let rest = cells
  while (rest.length > 0) {
    const [cell = '', value = ''] = rest
    if (cell === '--params') {
      if (list !== null) return 'duplicate --params: give one list'
      const read = commaListOf(rest.slice(1))
      list = read.list
      rest = read.rest
    } else if (cell === '--origin') {
      if (origin !== null) return 'duplicate --origin: give one'
      origin = value
      rest = rest.slice(2)
    } else if (cell === '--params-at') {
      paramsAt.push(value)
      rest = rest.slice(2)
    } else if (at === '' && cell === '--at') {
      at = value
      rest = rest.slice(2)
    } else if (at === '') {
      at = cell
      rest = rest.slice(1)
    } else break
  }
  if (at === '') return ROUTE_ROW_FORM
  // In the note a flag would be lost without a word (`--params=x` included).
  const misplaced = rest.find(cell => cell.startsWith('--params') || cell.startsWith('--origin'))
  if (misplaced !== undefined)
    return `'${misplaced}' in the guard note: write --origin <origin>, --params <list> and --params-at <file:line> before it`
  if (list === null && paramsAt.length > 0) return '--params-at needs --params'
  return { at, origin, list, paramsAt, note: rest }
}

/** The parameters `list` names, spelled by the handler's file or one of the `--params-at` files (`string`: the refusal). */
function rowParamsOf(
  load: SourceLoader,
  { list, paramsAt }: RouteRowTail,
  handler: ParamSourceFile,
): readonly ParamName[] | string {
  if (list === null) return []
  const files = [handler]
  for (const raw of paramsAt) {
    const read = anchorPacketOf(load, raw)
    if (read.kind === 'refused') return `--params-at ${read.reason}`
    const source = anchoredFileOf(load, read.packet)
    if (source.kind === 'refused') return `--params-at ${source.reason}`
    files.push({ path: read.packet.path, lines: source.lines })
  }
  const verified = verifySourceParams(list, files)
  return verified.kind === 'refused' ? verified.reason : verified.params
}

/** The non-empty cells of a tab- or blank-separated row; a tabbed cell may hold a flag and its value. */
function rowCellsOf(raw: string): string[] {
  const cells = raw.includes('\t')
    ? raw.split('\t').flatMap(c => (c.trim().startsWith('--') ? c.split(' ') : [c]))
    : raw.split(' ')
  return cells.map(c => c.trim()).filter(Boolean)
}

/**
 * One `METHOD[,METHOD] /path [--at] file:line [--origin origin] [--params list] [--params-at file:line] [guard note]` line, as one row per
 * distinct method and declared branch parameter (`string`: why the whole line is refused, e.g. a branch its anchored file never spells).
 */
function routeRowsOf(
  load: SourceLoader,
  ledger: RunSurfaceAdapter,
  raw: string,
): readonly SourceRouteRow[] | string {
  const { list, rest } = commaListOf(rowCellsOf(raw))
  const [spelled = '', ...cells] = rest
  const tail = rowTailOf(cells)
  if (typeof tail === 'string') return tail
  const templates = new Map<string, readonly string[]>()
  const branches = new Set<string>()
  for (const token of list.split(',')) {
    const method = canonicalMethod(token)
    if (!isHttpMethod(method)) return `'${token.trim()}' in '${list}' is not an HTTP method`
    const named = ledger.readOperation({ method, pathTemplate: spelled }, tail.origin)
    if (named.kind === 'refused') return named.reason
    const { path } = named
    const route = parseSourceOperationKey(`${method} ${path}`)
    if (route === null) return ROUTE_ROW_FORM
    const rooted = splitLeadOperationKey(route).path
    const template = named.kind === 'scoped' ? ledger.templateOn(named.origin, rooted) : rooted
    const declared = spelledDeclarableQueryOf(method, path)
    const names = declared === '' ? spelledParamNamesOf(path, 'source') : []
    for (const name of names) branches.add(name)
    templates.set(
      method,
      names.length === 0 ? [`${template}${declared}`] : names.map(name => `${template}?${name}`),
    )
  }
  if (tail.list !== null && templates.size > 1)
    return `--params with '${list}': methods read different parameters, so give each its own row`
  const read = anchorPacketOf(load, tail.at)
  if (read.kind === 'refused') return read.reason
  const source = anchoredFileOf(load, read.packet)
  if (source.kind === 'refused') return source.reason
  for (const name of branches)
    if (!source.lines.some(l => l.includes(name)))
      return `${read.packet.path} never spells the query parameter '${name}': anchor the code that branches on it`
  const params = rowParamsOf(load, tail, { path: read.packet.path, lines: source.lines })
  if (typeof params === 'string') return params
  const anchored = {
    at: `${read.packet.path}:${read.packet.line}`,
    note: redact(tail.note.join(' ')),
    params,
  }
  return [...templates].flatMap(([method, paths]) =>
    paths.map(pathTemplate => ({ method, pathTemplate, ...anchored })),
  )
}

/** Run-scoped (one per `SwarmRunLedger`, shared by every session). */
export class SourceRouteSink {
  private state: SinkState = { kind: 'unbound' }
  /** Every registered row, as its worker-independent JSON. */
  private readonly rows = new Set<string>()
  /** Exact operation shape (`shapeKeyOf`) -> the handler file its first registration named. */
  private readonly handlers = new Map<string, string>()
  /** Board lead seq -> its verified anchor. */
  private readonly leadAnchors = new Map<number, SourceAnchorPacket>()
  /** Directories of every kept anchor: the registered handlers and the followed leads. */
  private readonly dirs = new Set<string>()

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
    this.dirs.clear()
  }

  /** Verify one `file:line` against the checkout. */
  readAnchor(raw: string): AnchorRead {
    const load = this.loader()
    return typeof load === 'string' ? refused(load) : anchorPacketOf(load, raw)
  }

  /** Read an operation a worker named against the run's origins; while no run is bound none is in scope. */
  readOperation(
    op: { readonly method: string; readonly path: string },
    origin: string | null,
  ): ScopedOperationSpelling {
    return this.state.kind === 'unbound'
      ? readScopedOperation(op, origin, new Set())
      : this.state.run.routeLedger.readOperation(
          { method: op.method, pathTemplate: op.path },
          origin,
        )
  }

  /** Register the valid lines of a batch (one row per method each names); an invalid line is reported, never written. */
  registerRoutes(workerId: string, batch: string): RouteRegistration {
    const load = this.loader()
    if (this.state.kind === 'unbound' || typeof load === 'string')
      return { kind: 'refused', reasons: [typeof load === 'string' ? load : UNBOUND] }
    const { repoRoot, plane, routeLedger, spillRouteCoverage } = this.state.run
    const rows: SourceRouteRow[] = []
    const reasons: string[] = []
    for (const [i, raw] of batch.split('\n').entries()) {
      if (raw.trim() === '') continue
      const read = routeRowsOf(load, routeLedger, raw)
      if (typeof read === 'string') reasons.push(`row ${i + 1}: ${read}`)
      else rows.push(...read)
    }
    if (rows.length === 0 && reasons.length === 0) reasons.push('no rows given')
    if (rows.length === 0) return { kind: 'refused', reasons }
    const fresh = new Map(rows.map(r => [JSON.stringify(r), r]))
    for (const key of fresh.keys()) if (this.rows.has(key)) fresh.delete(key)
    let declaredParams = 0
    if (fresh.size > 0) {
      const lines = [...fresh.values()].map(({ params, ...r }) =>
        JSON.stringify({ workerId, ...r, ...(params.length > 0 ? { params } : {}) }),
      )
      mkdirShared(plane.hostDir)
      appendLineShared(join(plane.hostDir, SOURCE_ROUTES_FILE), lines.join('\n'))
      const taken = routeLedger.declareSource([...fresh.values()])
      for (const r of fresh.values()) {
        if (!taken.has(r)) continue
        declaredParams += r.params.length
        routeLedger.recordSourceHandler(r, r.at)
        if (fileSpells(load, r)) routeLedger.recordSourceSpelling(r)
      }
      if (repoRoot !== null)
        for (const r of fresh.values())
          if (taken.has(r)) routeLedger.recordRouteFile(handlerFileOf(r), filesInDir(repoRoot))
    }
    for (const [key, r] of fresh) {
      this.rows.add(key)
      const file = handlerFileOf(r)
      this.dirs.add(dirOf(file))
      // `areaOfRoute` names no origin, so only the target's routes answer it (an absolute template has no shape).
      const shape = shapeKeyOf(`${r.method} ${r.pathTemplate}`, 'exact')
      if (shape !== null && !this.handlers.has(shape)) this.handlers.set(shape, file)
    }
    if (fresh.size > 0) spillRouteCoverage()
    const { discovered, wireSent } = routeLedger.tally()
    return {
      kind: 'registered',
      added: fresh.size,
      known: rows.length - fresh.size,
      discovered,
      wireSent,
      declaredParams,
      refusedRows: reasons,
    }
  }

  /** The handler file registered for a route's exact operation, else for its bare URL (`null`: none), as a lead's area. */
  areaOfRoute(route: string | null): string | null {
    if (route === null) return null
    const exact = shapeKeyOf(route, 'exact')
    const transport = shapeKeyOf(route, 'transport')
    if (exact === null || transport === null) return null
    // A route registered without a dispatch query or protocol op names the bare URL.
    const bare = JSON.stringify([transport, '', ''])
    return this.handlers.get(exact) ?? this.handlers.get(bare) ?? null
  }

  /** Keep a posted lead's verified anchor for the worker that follows it up. */
  followLead(leadSeq: number, anchor: SourceAnchorPacket): void {
    this.leadAnchors.set(leadSeq, anchor)
    this.dirs.add(dirOf(anchor.path))
    if (this.state.kind === 'bound')
      this.state.run.routeLedger.recordLeadAnchor(anchor.path, anchor.line)
  }

  /** One shell command that exited 0 (`words`: its quote-removed words): the source files it names count as read. */
  noteShellCommand(words: readonly string[]): void {
    if (this.state.kind === 'unbound' || this.state.run.repoRoot === null) return
    this.state.run.routeLedger.noteNamedSource(namedSourcePathsOf(words))
  }

  /** The run's open work, claimed rows included; refused while no run is bound. */
  frontier():
    | { readonly kind: 'read'; readonly items: readonly FrontierItem[] }
    | { readonly kind: 'refused'; readonly reason: string } {
    return this.state.kind === 'unbound'
      ? refused(UNBOUND)
      : { kind: 'read', items: this.state.run.routeLedger.frontier() }
  }

  /** What one sub-worker leaves open of its own; `null` while no run is bound. */
  openWorkOf(worker: WorkerScope): SurfaceWorkCounts | null {
    return this.state.kind === 'unbound' ? null : this.state.run.routeLedger.openWorkOf(worker)
  }

  /** Whether a posted lead kept a verified anchor (reads no source). */
  isAnchoredLead(leadSeq: number): boolean {
    return this.leadAnchors.has(leadSeq)
  }

  /** The directories verified anchors name, sorted: where the run has shown it read, not a list of what is left. */
  anchoredDirs(): readonly string[] {
    return [...this.dirs].sort()
  }

  /** Read the source lines around a posted lead's anchor. */
  leadPacket(leadSeq: number): LeadPacketRead {
    const anchor = this.leadAnchors.get(leadSeq)
    if (anchor === undefined) return { kind: 'unanchored' }
    const load = this.loader()
    if (typeof load === 'string') return refused(load)
    const read = anchoredFileOf(load, anchor)
    if (read.kind === 'refused') return read
    const { path, line } = anchor
    const { lines } = read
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
