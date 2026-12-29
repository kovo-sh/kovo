/**
 * The code-graph half of the run's raw surface facts: which source files the Tree-sitter graph indexed, or has no
 * grammar for (`coverage_gaps` `no_grammar`), that no verified `file:line` anchor on the run's `RunSurfaceLedger` names
 * yet, and the directories none of whose files is anchored. A set difference over the graph's own file lists: no name
 * is judged, nothing is ranked or clipped, and nothing gates. `dirRows` counts the same files per directory, beside the
 * ones a session's command named (`noteNamed`): raw counts, never a claim that a directory was audited.
 *
 * The published graph is immutable and anchors only accumulate, so both lists only shrink. A graph still building when
 * the run binds it is asked for again on the next read, until it is ready or known never to come.
 */
import { assertNever } from './seam-contracts.ts'
import type { SourceDirRow } from './board-frontier.ts'
import { dirOf } from './live-source-dirs.ts'
import type { UnreadSiblingDir } from './surface-rows.ts'

/** What the published graph holds that the frontier starts from: every source file it indexed or has no grammar for. */
interface CodeGraphIndex {
  readonly files: readonly string[]
}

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
      readonly dirs: ReadonlySet<string>
    }

const countByDir = (files: Iterable<string>): Map<string, number> => {
  const counts = new Map<string, number>()
  for (const file of files) counts.set(dirOf(file), (counts.get(dirOf(file)) ?? 0) + 1)
  return counts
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
    const read = countByDir(state.files.filter(f => this.named.has(f)))
    const cited = countByDir(state.files.filter(f => anchored.has(f)))
    return [...state.dirs].map(dir => ({
      dir,
      readFiles: read.get(dir) ?? 0,
      indexedFiles: indexed.get(dir) ?? 0,
      anchoredFiles: cited.get(dir) ?? 0,
    }))
  }

  /**
   * What neither `anchored` nor a session's command named, `null` while the run has no ready graph. `beside` lists the
   * files next to a route's handler: only the ones the graph holds as program source count.
   */
  unread(anchored: ReadonlySet<string>, beside: readonly string[]): UnreadSource | null {
    const state = this.settled()
    const dirs = state.kind === 'indexed' ? this.dirRows(anchored) : null
    if (state.kind !== 'indexed' || dirs === null) return null
    const siblings = new Set(beside)
    const unread = new Map<string, string[]>()
    for (const file of state.files) {
      if (!siblings.has(file) || anchored.has(file) || this.named.has(file)) continue
      const inDir = unread.get(dirOf(file))
      if (inDir === undefined) unread.set(dirOf(file), [file])
      else inDir.push(file)
    }
    return {
      siblingDirs: dirs.flatMap(({ dir }) => {
        const files = unread.get(dir) ?? []
        const [sample] = files
        return sample === undefined ? [] : [{ dir, unreadCount: files.length, sample }]
      }),
      dirCount: dirs.filter(d => d.readFiles === 0 && d.anchoredFiles === 0).length,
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
      case 'ready': {
        const files = [...read.index.files].sort()
        return { kind: 'indexed', files, dirs: new Set(files.map(dirOf).sort()) }
      }
      default:
        return assertNever(read, 'GraphAvailability')
    }
  }
}
