/**
 * Which frozen labs a server process holds at the lab copy gate (`layer: runtime`), on disk, so that the next server that
 * starts has the gate remove what a dead one left. A gate cannot tell: it only sees single requests.
 *
 * While it holds anything, each process has two files of its own under the lab state dir: what it holds (`<id>.json`), and
 * beside it one that it keeps locked (`<id>.lock`, with SQLite's own lock, as the data dir has one). The kernel drops the lock
 * with the process, however that ends and whichever container it was in. So a lock somebody else can take is a dead process's,
 * and one that is held is in use, by another server or by a run that goes on. The lock is there before the other file is, and
 * goes after it.
 */
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { z } from 'zod'
import { isFrozenId } from '../../../domain/lab-copies.ts'
import type { FrozenId } from '../../../domain/lab-copies.ts'
import { isErr, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { askLabCopyGate, labCopyGateError } from './lab-copy-gate-client.ts'
import type { LabCopyGateFault } from './lab-copy-gate-client.ts'

const ledgerDir = (stateDir: string): string => join(stateDir, 'lab-copies')
const ENDING = '.json'
/** SQLite's result code for a file another connection holds. */
const SQLITE_BUSY = 5

const heldSchema = z.array(
  z.strictObject({ gate: z.string(), frozen: z.custom<FrozenId>(isFrozenId) }),
)
type Held = z.infer<typeof heldSchema>

/** The ledger of one process, by its files without their endings. `lock` is held until it is closed. */
interface OwnLedger {
  readonly path: string
  readonly lock: DatabaseSync
}

/** The ledger at `path`, locked by this process now; null while another process holds it. */
function locked(path: string): OwnLedger | null {
  const lock = new DatabaseSync(`${path}.lock`)
  try {
    lock.exec('BEGIN EXCLUSIVE')
    return { path, lock }
  } catch (err) {
    lock.close()
    if ((err as { errcode?: unknown }).errcode === SQLITE_BUSY) return null
    throw err
  }
}

/** Replaces the file whole: whoever reads it finds all of it, also after a crash. */
function write({ path }: OwnLedger, held: Held): void {
  const fresh = `${path}.new`
  const fd = openSync(fresh, 'w', 0o600)
  try {
    writeFileSync(fd, JSON.stringify(held))
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
  renameSync(fresh, `${path}${ENDING}`)
}

function discard({ path, lock }: OwnLedger): void {
  for (const ending of [ENDING, '.new']) rmSync(`${path}${ending}`, { force: true })
  lock.close()
  rmSync(`${path}.lock`, { force: true })
}

/** What this process holds. */
export class LabCopyLedger {
  readonly #dir: string
  #own: OwnLedger | null = null
  #held: Held = []

  constructor(stateDir: string) {
    this.#dir = ledgerDir(stateDir)
  }

  #opened(): OwnLedger {
    mkdirSync(this.#dir, { recursive: true, mode: 0o700 })
    const own = locked(join(this.#dir, randomUUID()))
    if (own === null) throw new Error('another process has the ledger this one just made')
    return own
  }

  /** The gate at `gate` holds `frozen` for this process. */
  holds(gate: string, frozen: FrozenId): void {
    try {
      this.#own ??= this.#opened()
      write(this.#own, [...this.#held, { gate, frozen }])
      this.#held = [...this.#held, { gate, frozen }]
    } catch (err) {
      throw new Error('Kovo could not write down that it has copies of the lab.', { cause: err })
    }
  }

  /** The gate has removed `frozen` and every copy made from it. */
  gone(frozen: FrozenId): void {
    if (this.#own === null) return
    this.#held = this.#held.filter(one => one.frozen !== frozen)
    if (this.#held.length > 0) return write(this.#own, this.#held)
    discard(this.#own)
    this.#own = null
  }
}

/** Why the gate still has `frozen`, null when it has not. */
async function removedAt(
  gate: string,
  frozen: FrozenId,
): Promise<Result<string | null, LabCopyGateFault>> {
  const request = { kind: 'remove', what: { kind: 'frozen', frozen } } as const
  const answer = await askLabCopyGate(gate, request, new AbortController().signal, () => {})
  if (isErr(answer)) return answer
  const { value } = answer
  return ok(value.kind === 'removed' || value.kind === 'unknown_frozen' ? null : value.reason)
}

/** Without an answer of the gate nobody knows what is left there: the ledger stays as it is. */
async function clearLedger(path: string): Promise<Result<void, LabCopyGateFault>> {
  const own = locked(path)
  if (own === null) return ok(undefined)
  try {
    const left: Held = []
    for (const one of heldSchema.parse(JSON.parse(readFileSync(`${path}${ENDING}`, 'utf8')))) {
      const why = await removedAt(one.gate, one.frozen)
      if (isErr(why)) return why
      if (why.value === null) continue
      left.push(one)
      console.warn(`[lab] copies of a server that is gone are still there: ${why.value}`)
    }
    if (left.length === 0) discard(own)
    else write(own, left)
    return ok(undefined)
  } catch (err) {
    // Its process, or another server that started, was done with it just before.
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    discard(own)
    return ok(undefined)
  } finally {
    if (own.lock.isOpen) own.lock.close()
  }
}

/**
 * Has their gate remove the copies of every server process that is gone. What fails stays written down, and the next start
 * tries again. Never rejects: a server starts without it too.
 */
export async function removeLeftLabCopies(stateDir: string): Promise<void> {
  const dir = ledgerDir(stateDir)
  try {
    const names = readdirSync(dir).filter(name => name.endsWith(ENDING))
    for (const name of names) {
      const isLeft = (cause: unknown): void =>
        console.warn(
          `[lab] the copies in ${name} are left to the next start of Kovo. Cause:`,
          cause,
        )
      try {
        const cleared = await clearLedger(join(dir, name.slice(0, -ENDING.length)))
        if (isErr(cleared)) isLeft(labCopyGateError(cleared.error))
      } catch (err) {
        isLeft(err)
      }
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT')
      console.warn('[lab] no ledger of copies:', err)
  }
}
