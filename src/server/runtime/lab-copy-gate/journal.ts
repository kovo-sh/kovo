/**
 * What the gate made and what it paused, on its own disk (`layer: runtime`), written before each step happens. A gate
 * that was killed finds here what it left: containers of a lab to let go on, and things of its own to remove. It holds
 * names only, never a setting or a password. Nothing outside this file is ever removed.
 */
import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import type { CopyId, FrozenId, LabName } from '../../../domain/lab-copies.ts'

export interface Made {
  readonly kind: 'container' | 'network' | 'volume' | 'image'
  readonly name: string
  readonly lab: LabName
  readonly owner: FrozenId | CopyId
}

interface JournalFile {
  /** Containers the gate is about to pause, has paused, or has not yet seen running again. */
  readonly paused: readonly string[]
  readonly made: readonly Made[]
}

export class Journal {
  readonly #file: string
  #now: JournalFile

  constructor(stateDir: string) {
    this.#file = join(stateDir, 'journal.json')
    // A file that cannot be read stops the gate: guessing would leave a lab paused without a word.
    this.#now = existsSync(this.#file)
      ? (JSON.parse(readFileSync(this.#file, 'utf8')) as JournalFile)
      : { paused: [], made: [] }
  }

  get paused(): readonly string[] {
    return this.#now.paused
  }

  get made(): readonly Made[] {
    return this.#now.made
  }

  pausing(containers: readonly string[]): void {
    this.#write({ ...this.#now, paused: [...new Set([...this.paused, ...containers])] })
  }

  resumed(container: string): void {
    this.#write({ ...this.#now, paused: this.paused.filter(id => id !== container) })
  }

  making(made: Made): void {
    this.#write({ ...this.#now, made: [...this.made, made] })
  }

  removed(gone: Made): void {
    this.#write({ ...this.#now, made: this.made.filter(made => made.name !== gone.name) })
  }

  #write(next: JournalFile): void {
    const fresh = `${this.#file}.new`
    const fd = openSync(fresh, 'w', 0o600)
    try {
      writeFileSync(fd, JSON.stringify(next))
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(fresh, this.#file)
    this.#now = next
  }
}
