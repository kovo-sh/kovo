/**
 * The code-graph half of the run's raw surface facts: which source files the Tree-sitter graph indexed, or only
 * lists (no grammar, oversize), that no verified `file:line` anchor on the run's `RunSurfaceLedger` names
 * yet, and the directories none of whose files is anchored. A set difference over the graph's own file lists: no name
 * is judged, nothing is ranked or clipped, and nothing gates. `dirRows` counts the same files per directory, beside the
 * ones a session's command named (`noteNamed`): raw counts, never a claim that a directory was audited. A directory
 * below the walk's depth budget is a row of its own with no indexed file, counted by what was named or anchored under it.
 *
 * An anchor speaks for the function it is in or hands over, never for its whole file: the other handlers of an anchored
 * file (`GraphHandler`) stay in `unread`, whether or not a command named the file, until an anchor names them too.
 *
 * The published graph is immutable and anchors only accumulate, so both lists only shrink. A graph still building when
 * the run binds it is asked for again on the next read, until it is ready or known never to come.
 */
import type { GraphHandler, GraphSource } from '../../discovery/code-graph/index.ts'
import { assertNever } from './seam-contracts.ts'
import type { SourceDirRow } from './board-frontier.ts'
import { dirOf } from './live-source-dirs.ts'
import type { UnreadHandlerRow, UnreadSiblingDir } from './surface-rows.ts'

/** What the published graph holds that the frontier starts from. */
interface CodeGraphIndex {
  /** Every source path it indexed or only lists. */
  readonly sources: readonly GraphSource[]
  readonly handlers: readonly GraphHandler[]
}

/** The verified anchors of a run: the lines they name, by repo-relative file. */
type AnchoredLines = ReadonlyMap<string, ReadonlySet<number>>

/**
 * One read of the plane's code graph:
 *   - `pending`      the build still runs: ask again;
 *   - `unavailable`  this run never gets a graph: it has no repository, or the build failed;
 *   - `unreadable`   the plane holds a build mark or a published graph the host cannot read;
 *   - `ready`        the published graph's index.
 */
export type GraphAvailability =
  | { readonly kind: 'pending' }
  | { readonly kind: 'unavailable'; readonly reason: 'no_repository' | 'build_failed' }
  | { readonly kind: 'unreadable'; readonly reason: 'status_unreadable' | 'index_unreadable' }
  | { readonly kind: 'ready'; readonly index: CodeGraphIndex }

/** Bumped bare once per availability the run saw, and once under its `.<kind>[.<reason>]`. */
const AVAILABILITY_RECORDED = 'coding_swarm.code_graph.availability_recorded'

function availabilityLabelOf(a: GraphAvailability): string {
  switch (a.kind) {
    case 'pending':
    case 'ready':
      return a.kind
    case 'unavailable':
    case 'unreadable':
      return `${a.kind}.${a.reason}`
    default:
      return assertNever(a, 'GraphAvailability')
  }
}

/** The graph's source files and their directories, and the ones no anchor names, each sorted (directories spelled as `dirOf`). */
export interface UnvisitedCodeGraph {
  readonly indexedDirs: number
  readonly indexedFiles: number
  readonly dirs: readonly string[]
  readonly files: readonly string[]
}

/** The graph's source no anchor and no successful command named yet. */
export interface UnreadSource {
  /** The route directories still holding unread files, in path order. */
  readonly siblingDirs: readonly Omit<UnreadSiblingDir, 'served2xxRoutes'>[]
  /** Directories none of whose files was named. */
  readonly dirCount: number
  /** The other directories still holding a file nothing named, or one of `handlers`, in path order. */
  readonly partlyReadDirs: readonly string[]
  /** The handlers no anchor names in the files some anchor does, in path order. */
  readonly handlers: readonly UnreadHandlerRow[]
}

type FrontierState =
  | { readonly kind: 'unbound' }
  | {
      readonly kind: 'unread'
      readonly read: () => GraphAvailability
      readonly pendingRecorded: boolean
    }
  | Extract<GraphAvailability, { kind: 'unavailable' | 'unreadable' }>
  | {
      readonly kind: 'indexed'
      readonly files: readonly string[]
      /** The directories of `files`, and `unwalkedDirs`. */
      readonly dirs: ReadonlySet<string>
      /** Directories the walk did not enter: no file of theirs is in `files`. */
      readonly unwalkedDirs: ReadonlySet<string>
      readonly handlers: ReadonlyMap<string, readonly GraphHandler[]>
    }
type IndexedState = Extract<FrontierState, { kind: 'indexed' }>

const countByDir = (files: Iterable<string>): Map<string, number> => {
  const counts = new Map<string, number>()
  for (const file of files) counts.set(dirOf(file), (counts.get(dirOf(file)) ?? 0) + 1)
  return counts
}

/** How many of `paths` sit in each directory: the graph's files directly inside it, or any path under an unwalked one. */
function countPathsByDir(
  { files, unwalkedDirs }: IndexedState,
  paths: ReadonlySet<string>,
): Map<string, number> {
  const counts = countByDir(files.filter(f => paths.has(f)))
  for (const dir of unwalkedDirs) counts.set(dir, [...paths].filter(p => p.startsWith(dir)).length)
  return counts
}

/** Whether an anchor sits in the function or on a line that hands it over. */
function isAnchored(h: GraphHandler, anchors: AnchoredLines): boolean {
  const own = [...(anchors.get(h.path) ?? [])]
  return (
    own.some(line => line >= h.startLine && line <= h.endLine) ||
    h.handedOverAt.some(({ path, line }) => anchors.get(path)?.has(line) === true)
  )
}

/** The handlers of the anchored files that no anchor names. */
const unreadHandlersOf = (
  { files, handlers }: IndexedState,
  anchors: AnchoredLines,
): UnreadHandlerRow[] =>
  files
    .filter(file => anchors.has(file))
    .flatMap(file => handlers.get(file) ?? [])
    .filter(h => !isAnchored(h, anchors))
    .map(({ path, line, name }) => ({ path, line, name }))

function indexedStateOf({ sources, handlers }: CodeGraphIndex): IndexedState {
  const files: string[] = []
  const unwalkedDirs = new Set<string>()
  for (const { path, coverage } of sources) {
    switch (coverage.kind) {
      case 'indexed':
        files.push(path)
        break
      case 'listed_only':
        if (coverage.reason === 'max_depth') unwalkedDirs.add(`${path}/`)
        else files.push(path)
        break
      default:
        assertNever(coverage, 'SourceFileCoverage')
    }
  }
  files.sort()
  const dirs = new Set([...files.map(dirOf), ...unwalkedDirs].sort())
  const byFile = Map.groupBy(handlers, h => h.path)
  return { kind: 'indexed', files, dirs, unwalkedDirs, handlers: byFile }
}

export class CodeGraphFrontier {
  private state: FrontierState = { kind: 'unbound' }
  private readonly counter: (name: string) => void
  /** Every path a successful command named; only the ones the graph indexed are ever counted. */
  private readonly named = new Set<string>()

  constructor(counter: (name: string) => void) {
    this.counter = counter
  }

  bind(read: () => GraphAvailability): void {
    this.state = { kind: 'unread', read, pendingRecorded: false }
  }

  /** Keep the repo-relative paths a successful shell command named (any that is no indexed file counts nowhere). */
  noteNamed(paths: readonly string[]): void {
    for (const path of paths) this.named.add(path)
  }

  /** Every indexed directory with its raw file counts, sorted; `null` while the run has no ready graph. */
  dirRows(anchored: ReadonlySet<string>): SourceDirRow[] | null {
    const state = this.settled()
    if (state.kind !== 'indexed') return null
    const indexed = countByDir(state.files)
    const read = countPathsByDir(state, this.named)
    const cited = countPathsByDir(state, anchored)
    return [...state.dirs].map(dir => ({
      dir,
      readFiles: read.get(dir) ?? 0,
      indexedFiles: indexed.get(dir) ?? 0,
      anchoredFiles: cited.get(dir) ?? 0,
    }))
  }

  /**
   * What neither `anchors` nor a session's command named, `null` while the run has no ready graph. `beside` lists the
   * files next to a route's handler: only the ones the graph holds as program source count.
   */
  unread(anchors: AnchoredLines, beside: readonly string[]): UnreadSource | null {
    const state = this.settled()
    const anchored = new Set(anchors.keys())
    const dirs = state.kind === 'indexed' ? this.dirRows(anchored) : null
    if (state.kind !== 'indexed' || dirs === null) return null
    const siblings = new Set(beside)
    const unread = new Map<string, string[]>()
    const handlers = unreadHandlersOf(state, anchors)
    const openDirs = new Set(handlers.map(h => dirOf(h.path)))
    for (const file of state.files) {
      if (anchored.has(file) || this.named.has(file)) continue
      openDirs.add(dirOf(file))
      if (!siblings.has(file)) continue
      const inDir = unread.get(dirOf(file))
      if (inDir === undefined) unread.set(dirOf(file), [file])
      else inDir.push(file)
    }
    const isUntouched = (d: SourceDirRow): boolean => d.readFiles === 0 && d.anchoredFiles === 0
    return {
      siblingDirs: dirs.flatMap(({ dir }) => {
        const files = unread.get(dir) ?? []
        const [sample] = files
        return sample === undefined ? [] : [{ dir, unreadCount: files.length, sample }]
      }),
      dirCount: dirs.filter(isUntouched).length,
      partlyReadDirs: dirs.filter(d => !isUntouched(d) && openDirs.has(d.dir)).map(d => d.dir),
      handlers,
    }
  }

  /** What `anchored` (repo-relative files) leaves unvisited; `null` while the run has no ready graph. */
  unvisited(anchored: ReadonlySet<string>): UnvisitedCodeGraph | null {
    const state = this.settled()
    switch (state.kind) {
      case 'unbound':
      case 'unread':
      case 'unavailable':
      case 'unreadable':
        return null
      case 'indexed': {
        const anchoredDirs = new Set([...anchored].map(dirOf))
        for (const dir of state.unwalkedDirs)
          if ([...anchored].some(f => f.startsWith(dir))) anchoredDirs.add(dir)
        return {
          indexedDirs: state.dirs.size,
          indexedFiles: state.files.length,
          dirs: [...state.dirs].filter(d => !anchoredDirs.has(d)),
          files: state.files.filter(f => !anchored.has(f)),
        }
      }
      default:
        return assertNever(state, 'FrontierState')
    }
  }

  private settled(): FrontierState {
    const { state } = this
    if (state.kind !== 'unread') return state
    const read = state.read()
    if (read.kind !== 'pending' || !state.pendingRecorded) {
      this.counter(AVAILABILITY_RECORDED)
      this.counter(`${AVAILABILITY_RECORDED}.${availabilityLabelOf(read)}`)
    }
    this.state = this.next(state.read, read)
    return this.state
  }

  private next(reader: () => GraphAvailability, read: GraphAvailability): FrontierState {
    switch (read.kind) {
      case 'pending':
        return { kind: 'unread', read: reader, pendingRecorded: true }
      case 'unavailable':
      case 'unreadable':
        return read
      case 'ready':
        return indexedStateOf(read.index)
      default:
        return assertNever(read, 'GraphAvailability')
    }
  }
}
