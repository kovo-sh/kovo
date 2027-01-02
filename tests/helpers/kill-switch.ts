/**
 * Ends the work under test at one step, as a killed process does: nothing it does from then on reaches the disk or Docker, and
 * no clean-up of its own runs. A step is one change outside the memory of the process. A test runs its work again and again with
 * {@link KillSwitch.run} at 0, 1, 2 … until the work ends by itself, and looks after each stop at what a new start repairs.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import type { TestContext } from 'node:test'

const FS_CHANGES = [
  ...['mkdtempSync', 'writeFileSync', 'renameSync', 'unlinkSync', 'rmSync', 'rmdirSync'],
] as const
type FsChange = (typeof FS_CHANGES)[number]
const REMOVES: ReadonlySet<FsChange> = new Set(['unlinkSync', 'rmSync', 'rmdirSync'])

interface Process {
  readonly root: string
  readonly at: number
  readonly done: string[]
  readonly die: () => void
  isDead: boolean
}
export interface Ended {
  readonly wasKilled: boolean
  /** The last step that was done. */
  readonly after: string
}

export class KillSwitch {
  readonly #processes = new AsyncLocalStorage<Process>()

  constructor(t: Pick<TestContext, 'after' | 'mock'>) {
    const mocks = FS_CHANGES.map(name => {
      const real = fs[name] as (...args: unknown[]) => unknown
      return t.mock.method(fs, name, ((...args: unknown[]) => {
        const path = String(args[0])
        const root = this.#processes.getStore()?.root
        // To remove what is not there changes nothing.
        const changes = !REMOVES.has(name) || fs.existsSync(path)
        if (root !== undefined && path.startsWith(root) && changes)
          this.step(`${name} ${path.slice(root.length + 1)}`)
        return real(...args)
      }) as never)
    })
    syncBuiltinESMExports()
    t.after(() => {
      for (const mock of mocks) mock.mock.restore()
      syncBuiltinESMExports()
    })
  }

  /**
   * Runs `work` as a process of its own, until it ends or dies before its step number `at`. Changes below `root` are steps. What is
   * still under way in it later stays dead, while the process that the test starts next is free.
   */
  async run(root: string, at: number, work: () => unknown): Promise<Ended> {
    const died = Promise.withResolvers<void>()
    const own: Process = { root, at, done: [], isDead: false, die: died.resolve }
    const end = this.#processes.run(own, async () => {
      try {
        await work()
      } catch (error) {
        if (!own.isDead) throw error
      }
    })
    await Promise.race([end, died.promise])
    return { wasKilled: own.isDead, after: own.done.at(-1) ?? '(nothing yet)' }
  }

  /** Whether the caller is a process that is dead. */
  get isDead(): boolean {
    return this.#processes.getStore()?.isDead ?? false
  }

  /** One step of the calling process. Throws in one that is dead. */
  step(name: string): void {
    const own = this.#processes.getStore()
    if (own === undefined) return
    if (own.done.length >= own.at && !own.isDead) {
      own.isDead = true
      own.die()
    }
    if (own.isDead) throw new Error(`killed before: ${name}`)
    own.done.push(name)
  }
}
