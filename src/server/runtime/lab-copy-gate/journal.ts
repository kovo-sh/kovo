/**
 * What the gate made, what it paused and which lab it works on, on its own disk (`layer: runtime`), written before each step happens. A gate
 * that was killed finds here what it left: containers of a lab to let go on, and things of its own to remove. It holds
 * names only, never a setting or a password.
 *
 * A file that is not wholly in this form is not used at all: a wrong name in it would be removed by force. The gate then
 * finds what it left by other means (`LabCopyGate.recover`), as it does when the file is gone.
 */
import { closeSync, fsyncSync, openSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { isCopyId, isFrozenId, isLabName } from '../../../domain/lab-copies.ts'
import type { CopyId, FrozenId, LabName } from '../../../domain/lab-copies.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import { asRecord } from './refusal.ts'

type Kind = 'container' | 'network' | 'volume' | 'image'
const KINDS: ReadonlySet<unknown> = new Set<Kind>(['container', 'network', 'volume', 'image'])
const isKind = (value: unknown): value is Kind => KINDS.has(value)

/** One thing in the engine that a gate made. */
export interface Thing {
  readonly kind: Kind
  readonly name: string
}

export interface Made extends Thing {
  readonly lab: LabName
  readonly owner: FrozenId | CopyId
}

/** The request a gate is at work on. */
export interface Work {
  readonly lab: LabName
  /** How that gate ended over it, as far as anyone saw (`watch.ts`). */
  readonly end: 'not_known' | 'out_of_memory'
}

interface JournalFile {
  /** Null between two requests. */
  readonly work: Work | null
  /** Containers the gate is about to pause, has paused, or has not yet seen running again. */
  readonly paused: readonly string[]
  readonly made: readonly Made[]
}

const NAME_START = 'kovo-copy-'
/** The name of every thing a gate makes for `owner`. */
export const nameOf = (owner: FrozenId | CopyId, suffix: string): string =>
  `${NAME_START}${owner}-${suffix}`
/** Whether a gate could have given `name` to a thing it made for `owner`. */
const isNameOf = (name: string, owner: string): boolean =>
  (isFrozenId(owner) || isCopyId(owner)) &&
  name.startsWith(nameOf(owner, '')) &&
  name.length > nameOf(owner, '').length

/** Whether a gate could have given `name` to a thing it made, for whatever owner. */
export const isGateName = (name: string): boolean =>
  isNameOf(name, name.slice(NAME_START.length).split('-')[0] ?? '')

/** A container a gate pauses: one of a lab by its full id, or the app of a copy by the name the gate gave it. */
const isPausable = (value: unknown): value is string =>
  typeof value === 'string' && (isGateName(value) || isFullContainerId(value))

function madeOf(raw: unknown): Made[] {
  const { kind, name, lab, owner } = asRecord(raw)
  if (!isKind(kind) || typeof name !== 'string' || !isLabName(lab)) return []
  if (!(isFrozenId(owner) || isCopyId(owner)) || !isNameOf(name, owner)) return []
  return [{ kind, name, lab, owner }]
}

/** Undefined when `raw` is not in the form of a {@link Work}. A journal from before there was such an entry has none. */
function workOf(raw: unknown): Work | null | undefined {
  if (raw === undefined || raw === null) return null
  const { lab, end } = asRecord(raw)
  return isLabName(lab) && (end === 'not_known' || end === 'out_of_memory')
    ? { lab, end }
    : undefined
}

/** The journal in `file`, null when there is none or it is not in its form. */
function journalIn(file: string): JournalFile | null {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return null
  }
  const { paused, made, work: rawWork } = asRecord(raw)
  const work = workOf(rawWork)
  if (work === undefined || !Array.isArray(paused) || !Array.isArray(made)) return null
  const ids = paused.filter(isPausable)
  const things = made.flatMap(madeOf)
  return ids.length === paused.length && things.length === made.length
    ? { work, paused: ids, made: things }
    : null
}

export class Journal {
  readonly #file: string
  #now: JournalFile
  /** False: there was no file, or a damaged one, so an earlier gate may have left more than this names. */
  readonly whole: boolean

  constructor(stateDir: string) {
    this.#file = join(stateDir, 'journal.json')
    const found = journalIn(this.#file)
    this.whole = found !== null
    this.#now = found ?? { work: null, paused: [], made: [] }
  }

  get paused(): readonly string[] {
    return this.#now.paused
  }

  get made(): readonly Made[] {
    return this.#now.made
  }

  /** What the gate is at work on, or an earlier one was when it was killed. */
  get work(): Work | null {
    return this.#now.work
  }

  working(lab: LabName): void {
    this.#write({ ...this.#now, work: { lab, end: 'not_known' } })
  }

  /** The gate that was at work has ended, for want of memory. */
  ranOutOfMemory(): void {
    if (this.work !== null)
      this.#write({ ...this.#now, work: { ...this.work, end: 'out_of_memory' } })
  }

  idle(): void {
    if (this.work !== null) this.#write({ ...this.#now, work: null })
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

  removed(gone: Thing): void {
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
