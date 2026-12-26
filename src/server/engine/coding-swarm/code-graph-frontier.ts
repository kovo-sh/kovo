/**
 * The code-graph half of the run's raw surface facts: which source files the Tree-sitter graph indexed, or has no
 * grammar for (`coverage_gaps` `no_grammar`), that no verified `file:line` anchor on the run's `RunSurfaceLedger` names
 * yet, and the directories none of whose files is anchored. A set difference over the graph's own file lists: no name
 * is judged, nothing is ranked or clipped, and nothing gates.
 *
 * The published graph is immutable and anchors only accumulate, so both lists only shrink. A graph still building when
 * the run binds it is asked for again on the next read, until it is ready or known never to come.
 */
import { assertNever } from './seam-contracts.ts'
import { dirOf } from './live-source-dirs.ts'

/** One read of the plane's graph; `none` = this run has no graph and never will (black-box, or its build failed). */
export type CodeGraphIndexRead =
  | { readonly kind: 'pending' }
  | { readonly kind: 'none' }
  | { readonly kind: 'ready'; readonly files: readonly string[] }

/** The graph's source files and their directories, and the ones no anchor names, each sorted (directories spelled as `dirOf`). */
export interface UnvisitedCodeGraph {
  readonly indexedDirs: number
  readonly indexedFiles: number
  readonly dirs: readonly string[]
  readonly files: readonly string[]
}

type FrontierState =
  | { readonly kind: 'unread'; readonly read: () => CodeGraphIndexRead }
  | { readonly kind: 'none' }
  | {
      readonly kind: 'indexed'
      readonly files: readonly string[]
      readonly dirs: ReadonlySet<string>
    }

export class CodeGraphFrontier {
  private state: FrontierState = { kind: 'none' }

  bind(read: () => CodeGraphIndexRead): void {
    this.state = { kind: 'unread', read }
  }

  /** What `anchored` (repo-relative files) leaves unvisited; `null` while the run has no ready graph. */
  unvisited(anchored: ReadonlySet<string>): UnvisitedCodeGraph | null {
    const state = this.settled()
    if (state.kind !== 'indexed') return null
    const anchoredDirs = new Set([...anchored].map(dirOf))
    return {
      indexedDirs: state.dirs.size,
      indexedFiles: state.files.length,
      dirs: [...state.dirs].filter(d => !anchoredDirs.has(d)),
      files: state.files.filter(f => !anchored.has(f)),
    }
  }

  private settled(): FrontierState {
    if (this.state.kind !== 'unread') return this.state
    const read = this.state.read()
    switch (read.kind) {
      case 'pending':
        break
      case 'none':
        this.state = { kind: 'none' }
        break
      case 'ready': {
        const files = [...read.files].sort()
        this.state = { kind: 'indexed', files, dirs: new Set(files.map(dirOf).sort()) }
        break
      }
      default:
        assertNever(read, 'CodeGraphIndexRead')
    }
    return this.state
  }
}
