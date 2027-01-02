/**
 * C3 W1: the run's one source-anchor sink, behind `kovo-board route` and `kovo-board lead --at`. A worker names code as
 * `file:line`; the host admits it only when that line exists in the
 * run's `/repos` checkout (`loadJailedSourceLines`), so no route or lead ever rests on an unverified anchor.
 *
 *   - `registerRoutes` takes every valid row of a batch and names each refused one: rows go to
 *     `/kovo-shared/source-routes.jsonl` and to the route
 *     ledger as `source_attested` with their handler files (raw coverage telemetry). Never a board note, never a lead:
 *     `board_messages` stays the evidenced-lead queue. A route whose words the anchored file spells is recorded as such
 *     (`sourceSpellsRoute`): the anchor alone proves a line, not the route a worker says is there.
 *     The inputs a row names (`?name`, `--param plane:name`) are declared on its one operation, never as routes of their
 *     own; a row naming one its anchored file never spells is refused. An input read in another file names that line
 *     (`--param plane:name@file:line`), and that file must spell it instead.
 *     A row may name another in-scope origin (`METHOD http://svc-b/path`, or `--origin`); any other origin is refused.
 *   - `readAnchor` verifies one anchor and returns its repo-relative `path:line`.
 *   - `followLead` keeps a posted lead's anchors; `leadPackets` reads the lines around each for the worker that claims it,
 *     `leadPacket` those around the first for the worker spawned on it.
 *   - `anchoredDirs` lists the source directories a verified anchor of the run names (`anchored_dirs`).
 *   - `frontier` is the run's open work (`kovo-board open`).
 *   - `recordedExchange` is the run's wire ledger by exchange id, which a `kovo-board fact --basis wire` cites.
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
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { parseRepoRelativePath, type RepoRelativePath } from '../../core/path/repo-relative-path.ts'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import { type ParamName, paramNamesOf } from '../../protocol/param-name.ts'
import { isParamHeader } from '../../protocol/sent-params.ts'
import { redact } from '../../redact.ts'
import { sourceSpellsRoute } from '../../verify/policy-corroboration/declared-route-words.ts'
import { loadJailedSourceLines, type JailedSourceLines } from '../source-tools.ts'
import type { FrontierItem } from './board-frontier.ts'
import type { RecordedExchange } from './fact-evidence-basis.ts'
import { dirOf } from './live-source-dirs.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { SOURCE_ROUTES_FILE } from './shared-plane-readme.ts'
import {
  fileOfAnchor,
  recordServedSource,
  unreadOf,
  type RouteFileUnread,
} from './source-read-ranges.ts'
import { readScopedOperation, type ScopedOperationSpelling } from './scoped-operation-spelling.ts'
import type { RunSurfaceAdapter } from './seam-surface-adapter.ts'
import { spellingOf } from './surface-spelling.ts'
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

/** The source lines around one anchor, or `refused` when its file no longer reads. */
type AnchoredLinesRead =
  | { readonly kind: 'read'; readonly packet: LeadSourcePacket }
  | { readonly kind: 'refused'; readonly reason: string }

/** A lead's source lines: `unanchored` when it named no `--at`. */
export type LeadPacketRead = AnchoredLinesRead | { readonly kind: 'unanchored' }

/** One input and the verified line it is attested at: its own `@file:line`, else the anchor of its route. */
type AnchoredInput = { readonly input: ParamName; readonly anchor: SourceAnchorPacket }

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
      /** Why each other line of the batch was refused, by its row number (`[]`: every line was taken). */
      readonly refusedRows: readonly string[]
    }
  /** No line was taken. */
  | { readonly kind: 'refused'; readonly reasons: readonly string[] }

interface SourceRouteRow {
  readonly method: string
  /**
   * `/template[?dispatch][#protocol-op]`: handlers multiplexed on one URL are distinct rows. A path keeps its
   * declarable query (`declarableQueryOf`). Absolute (`http://svc-b/template`) for a route off the run's target.
   */
  readonly pathTemplate: string
  /** Repo-relative `path:line` of the handler. */
  readonly at: string
  /** The inputs the worker read the handler take, each spelled in the file it is anchored in (`[]`: it named none). */
  readonly inputs: readonly ParamName[]
  /** The worker's own words on the route's guards (`''`: none). */
  readonly note: string
}

/** The run a sink serves. */
interface SourceRouteRun {
  readonly repoRoot: string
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
const handlerFileOf = ({ at }: SourceRouteRow): string => fileOfAnchor(at)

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
  'not METHOD[,METHOD] /path file:line [--origin scheme://host] [--param query|body|header:name[@file:line]] [guard]'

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

/** What follows a row's path. */
interface RouteRowTail {
  readonly at: string
  /** The unread `--origin` value (`null`: not given). */
  readonly origin: string | null
  /** Each unread `--param` value. */
  readonly params: readonly string[]
  readonly note: readonly string[]
}

/** The anchor and the flags of a row, in any order, then its guard note (`string`: why the row is refused). */
function rowTailOf(cells: readonly string[]): RouteRowTail | string {
  let at = ''
  let origin: string | null = null
  const params: string[] = []
  let rest = cells
  while (rest.length > 0) {
    const [cell = '', value = ''] = rest
    if (cell === '--origin') {
      if (origin !== null) return 'duplicate --origin: give one'
      origin = value
      rest = rest.slice(2)
    } else if (cell === '--param') {
      params.push(value)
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
  // In the note a flag would be lost without a word.
  const misplaced = rest.find(cell => cell.startsWith('--') && cell !== '--')
  if (misplaced !== undefined)
    return `'${misplaced}' in the guard note: a row takes only --at and --origin <origin> and --param <plane:name[@file:line]>, before it`
  return { at, origin, params, note: rest }
}

/** The non-empty cells of a tab- or blank-separated row; a tabbed cell may hold a flag and its value. */
function rowCellsOf(raw: string): string[] {
  const cells = raw.includes('\t')
    ? raw.split('\t').flatMap(c => (c.trim().startsWith('--') ? c.split(' ') : [c]))
    : raw.split(' ')
  return cells.map(c => c.trim()).filter(Boolean)
}

/** The names a path's query gives without a value (`/items/new?source_id&kind`): the handler's query inputs. */
const bareQueryNamesOf = (path: string): string[] => {
  const { path: transport } = splitOperationSuffix(path)
  const at = transport.indexOf('?')
  if (at < 0) return []
  const bare = transport.slice(at + 1).split('&')
  return bare.flatMap(p => (p.includes('=') ? [] : [...new URLSearchParams(p).keys()]))
}

/**
 * Where the `@file:line` of a `--param` value starts (`-1`: it has none). An `@` that opens the name or a bracket step is
 * part of the name (`body:@type`, `body:item[@type]`).
 */
function inputAnchorAt(named: string): number {
  let at = named.indexOf('@', 1)
  while (at > 0 && named.charAt(at - 1) === '[') at = named.indexOf('@', at + 1)
  // Without a colon it is no anchor but an address, which the name check refuses.
  return at > 0 && named.includes(':', at) ? at : -1
}

/** One `--param` value as the input it names, at its own anchor or else `routeAnchor` (`string`: why it is refused). */
function namedInputOf(
  load: SourceLoader,
  routeAnchor: SourceAnchorPacket,
  value: string,
): AnchoredInput | string {
  const colon = value.indexOf(':')
  const plane = value.slice(0, Math.max(colon, 0))
  const named = value.slice(colon + 1)
  const at = inputAnchorAt(named)
  const name = at < 0 ? named : named.slice(0, at)
  if ((plane !== 'query' && plane !== 'body' && plane !== 'header') || name === '')
    return `--param '${redact(value)}' is not query:name, body:name or header:name (each may end in @file:line)`
  const input: ParamName = { plane, name: plane === 'header' ? name.toLowerCase() : name }
  if (at < 0) return { input, anchor: routeAnchor }
  const own = anchorPacketOf(load, named.slice(at + 1))
  return own.kind === 'refused'
    ? `--param '${redact(value)}': ${own.reason}`
    : { input, anchor: own.packet }
}

// @syntactic-regex: lexer UAX #31 identifier characters — the edges of one spelled word
const WORD_CHAR = /[\p{L}\p{N}_]/u
// @syntactic-regex: lexer RFC 9110 section 5.1 field names — a header name also runs on through a hyphen
const HEADER_CHAR = /[\p{L}\p{N}_-]/u

/** Whether `line` holds `word` with no `char` beside it (`id` is not in `width`). */
function holdsWord(line: string, word: string, char: RegExp): boolean {
  for (let at = line.indexOf(word); at >= 0; at = line.indexOf(word, at + 1))
    if (!char.test(line.charAt(at - 1)) && !char.test(line.charAt(at + word.length))) return true
  return false
}

/**
 * Whether a file spells an input: each step of a nested name (`meta.source`, `filter[owner_id]`) somewhere in it. A header
 * name has no case, and a CGI-style gateway hands `X-Team` over as `HTTP_X_TEAM` (RFC 3875 section 4.1.18).
 */
function spellsInput(lines: readonly string[], { plane, name }: ParamName): boolean {
  if (plane === 'header') {
    const spellings = [name, `http_${name.replaceAll('-', '_')}`]
    return lines.some(l => spellings.some(s => holdsWord(l.toLowerCase(), s, HEADER_CHAR)))
  }
  const steps = name.replaceAll('[', '.').replaceAll(']', '.').split('.').filter(Boolean)
  return steps.length > 0 && steps.every(step => lines.some(l => holdsWord(l, step, WORD_CHAR)))
}

/** Why the file `input` is anchored in does not attest it (`null`: it does). */
function inputRefusalOf(load: SourceLoader, { input, anchor }: AnchoredInput): string | null {
  const { plane, name } = input
  const named = `${plane} parameter '${redact(name)}'`
  // A request's names are folded the same way, so a name that is data could never be told apart as sent.
  if (paramNamesOf(plane, [name])[0]?.name !== name)
    return `the ${named} reads as an id or a secret, not as a name the app chose (its own anchor is @file:line)`
  if (plane === 'header' && !isParamHeader(name))
    return `the ${named} carries a credential or only shapes the request: it is no input`
  const source = anchoredFileOf(load, anchor)
  if (source.kind === 'refused') return source.reason
  if (!spellsInput(source.lines, input))
    return `${anchor.path} never spells the ${named}: anchor the code that reads it (--param ${plane}:name@file:line)`
  return null
}

/**
 * One `METHOD[,METHOD] /path [--at] file:line [--origin origin] [--param plane:name[@file:line]]... [guard note]` line, as one
 * row per distinct method, each with the inputs the line names (`string`: why the whole line is refused, e.g. an input its
 * anchored file never spells).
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
  const templates = new Map<string, string>()
  const bareNames = new Set<string>()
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
    for (const name of bareQueryNamesOf(path)) bareNames.add(name)
    templates.set(method, `${template}${spelledDeclarableQueryOf(method, path)}`)
  }
  const read = anchorPacketOf(load, tail.at)
  if (read.kind === 'refused') return read.reason
  const inputs = new Map<string, AnchoredInput>()
  const addInput = (named: AnchoredInput) =>
    inputs.set(`${named.input.plane}:${named.input.name}`, named)
  for (const name of bareNames) addInput({ input: { plane: 'query', name }, anchor: read.packet })
  for (const value of tail.params) {
    const named = namedInputOf(load, read.packet, value)
    if (typeof named === 'string') return named
    addInput(named)
  }
  for (const named of inputs.values()) {
    const reason = inputRefusalOf(load, named)
    if (reason !== null) return reason
  }
  const anchored = {
    at: `${read.packet.path}:${read.packet.line}`,
    inputs: [...inputs.values()].map(({ input }) => input),
    note: redact(tail.note.join(' ')),
  }
  return [...templates].map(([method, pathTemplate]) => ({ method, pathTemplate, ...anchored }))
}

/** Run-scoped (one per `SwarmRunLedger`, shared by every session). */
export class SourceRouteSink {
  private state: SinkState = { kind: 'unbound' }
  /** Every registered row, as its worker-independent JSON. */
  private readonly rows = new Set<string>()
  /** Exact operation shape (`shapeKeyOf`) -> the handler file its first registration named. */
  private readonly handlers = new Map<string, string>()
  /** Worker id -> the handler files of every route it named, whoever registered the route first. */
  private readonly filesByWorker = new Map<string, Set<string>>()
  /** Board lead seq -> its verified anchors, in the order they were given (never `[]`). */
  private readonly leadAnchors = new Map<number, readonly SourceAnchorPacket[]>()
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
    this.filesByWorker.clear()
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
    const files = this.filesByWorker.get(workerId) ?? new Set()
    for (const r of rows) files.add(handlerFileOf(r))
    this.filesByWorker.set(workerId, files)
    const fresh = new Map(rows.map(r => [JSON.stringify(r), r]))
    for (const key of fresh.keys()) if (this.rows.has(key)) fresh.delete(key)
    if (fresh.size > 0) {
      const lines = [...fresh.values()].map(r => JSON.stringify({ workerId, ...r }))
      mkdirShared(plane.hostDir)
      appendLineShared(join(plane.hostDir, SOURCE_ROUTES_FILE), lines.join('\n'))
      const taken = routeLedger.declareSource([...fresh.values()])
      for (const r of fresh.values()) {
        if (!taken.has(r)) continue
        routeLedger.recordSourceHandler(r, r.at, r.note)
        routeLedger.recordSourceInputs(r, r.inputs)
        if (fileSpells(load, r)) routeLedger.recordSourceSpelling(r)
      }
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
      refusedRows: reasons,
    }
  }

  /** Note which checkout lines a `bash` result (`text`) of a command of `words` served its session. */
  noteServedText(words: readonly string[], text: string): void {
    const load = this.loader()
    if (this.state.kind === 'unbound' || typeof load === 'string') return
    recordServedSource(this.state.run.routeLedger.sourceReads, words, text, load)
  }

  /** Each file `workerId` registered a route in, by path, with the lines no session was served (`[]`: none, or no run). */
  unreadRouteFiles(workerId: string): readonly RouteFileUnread[] {
    const load = this.loader()
    if (this.state.kind === 'unbound' || typeof load === 'string') return []
    const { sourceReads } = this.state.run.routeLedger
    return [...(this.filesByWorker.get(workerId) ?? [])].sort().map(path => {
      const parsed = parseRepoRelativePath(path)
      return parsed.kind === 'rejected'
        ? { kind: 'refused', path, reason: parsed.code }
        : unreadOf(sourceReads, path, load(parsed.path))
    })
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

  /** Keep a posted lead's verified anchors for the worker that follows it up. */
  followLead(leadSeq: number, anchors: readonly SourceAnchorPacket[]): void {
    if (anchors.length === 0) return
    this.leadAnchors.set(leadSeq, anchors)
    for (const { path } of anchors) this.dirs.add(dirOf(path))
  }

  /** The verified anchors a posted lead kept (reads no source). */
  anchorsOf(leadSeq: number): readonly SourceAnchorPacket[] {
    return this.leadAnchors.get(leadSeq) ?? []
  }

  /** The run's open work, claimed rows included; refused while no run is bound. */
  frontier():
    | { readonly kind: 'read'; readonly items: readonly FrontierItem[] }
    | { readonly kind: 'refused'; readonly reason: string } {
    return this.state.kind === 'unbound'
      ? refused(UNBOUND)
      : { kind: 'read', items: this.state.run.routeLedger.frontier() }
  }

  /** The exchange the run recorded under `exchangeId` (`null`: none, or no run is bound). */
  recordedExchange(exchangeId: string): RecordedExchange | null {
    return this.state.kind === 'unbound'
      ? null
      : this.state.run.routeLedger.recordedExchange(exchangeId)
  }

  /** Whether a posted lead kept a verified anchor (reads no source). */
  isAnchoredLead(leadSeq: number): boolean {
    return this.leadAnchors.has(leadSeq)
  }

  /** The directories verified anchors name, sorted: where the run has shown it read, not a list of what is left. */
  anchoredDirs(): readonly string[] {
    return [...this.dirs].sort()
  }

  /** The source lines around a posted lead's first anchor. */
  leadPacket(leadSeq: number): LeadPacketRead {
    return this.leadPackets(leadSeq)[0] ?? { kind: 'unanchored' }
  }

  /** The source lines around each anchor of a posted lead (`[]`: it named none). */
  leadPackets(leadSeq: number): readonly AnchoredLinesRead[] {
    const load = this.loader()
    return this.anchorsOf(leadSeq).map(anchor =>
      typeof load === 'string' ? refused(load) : this.linesAround(load, anchor),
    )
  }

  private linesAround(load: SourceLoader, anchor: SourceAnchorPacket): AnchoredLinesRead {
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
    const loaded = new Map<string, JailedSourceLines>()
    return path => {
      const source = loaded.get(path) ?? loadJailedSourceLines(repoRoot, path)
      loaded.set(path, source)
      return source
    }
  }
}
