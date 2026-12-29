/**
 * The other end of `installed-lab-driver.ts`: one word per line in, one JSON line per answer out, whichever container the
 * driver runs in.
 */
import assert from 'node:assert/strict'
import { createInterface } from 'node:readline'
import type { TestContext } from 'node:test'
import { spawnDisposable } from './disposable.ts'

export interface Proved {
  readonly confirmed: boolean
  readonly reason: string | null
  readonly detail: string
  readonly copies: readonly string[]
  readonly refusals: readonly string[]
}
export interface Ready {
  readonly scope: string
  readonly kind: string
  readonly refusals: readonly string[]
  readonly standingReason?: string
  readonly s0Epoch?: string
}

export interface Server {
  /** What a server does first: it has the gate remove what a dead one left, and does not wait for that. */
  start(): Promise<unknown>
  ready(): Promise<Ready>
  prove(): Promise<Proved>
  /** Spends ten in a copy through a page's proxy: what the page shows, and the lab itself. */
  page(): Promise<{ readonly page: string; readonly lab: string }>
  /** Settles with the next copy the run gets. Rejects once the server is done with what it was asked and made none. */
  nextCopy(): Promise<string>
  /** The run ends; answers what the server asked of an engine. */
  end(): Promise<readonly string[]>
}

type Line = { readonly answer: unknown } | { readonly forked: string }
interface Wait {
  /** Whether `line` ends the wait. */
  readonly hears: (line: Line) => boolean
  readonly reject: (why: Error) => void
}
const ENDED = 'the server ended by itself'

/** Runs the driver with `docker <args>`. */
export function startDriver(t: TestContext, args: readonly string[]): Server {
  const { child } = spawnDisposable(t, 'docker', [...args], { stdio: ['pipe', 'pipe', 'inherit'] })
  const { stdin, stdout } = child
  assert.ok(stdin !== null && stdout !== null)
  const waiting = new Set<Wait>()
  let ended = false
  const settle = (is: (wait: Wait) => boolean): void => {
    for (const wait of waiting) if (is(wait)) waiting.delete(wait)
  }
  createInterface({ input: stdout })
    .on('line', line => {
      if (line.startsWith('{"answer"') || line.startsWith('{"forked"')) {
        const said = JSON.parse(line) as Line
        settle(wait => wait.hears(said))
      } else t.diagnostic(line)
    })
    .on('close', () => {
      ended = true
      settle(wait => {
        wait.reject(new Error(ENDED))
        return true
      })
    })
  // A word to a server that is gone: the end of its output says so to whoever waits.
  stdin.on('error', () => undefined)
  /** `of` settles the wait with a value, fails it with an error, or leaves it waiting. */
  const next = <T>(of: (line: Line) => { readonly value: T } | Error | null): Promise<T> =>
    new Promise((resolve, reject) => {
      if (ended) return reject(new Error(ENDED))
      const hears = (line: Line): boolean => {
        const found = of(line)
        if (found instanceof Error) reject(found)
        else if (found !== null) resolve(found.value)
        return found !== null
      }
      waiting.add({ hears, reject })
    })
  const ask = async <T>(word: string): Promise<T> => {
    const answer = next(line => ('answer' in line ? { value: line.answer as T } : null))
    stdin.write(`${word}\n`)
    return answer
  }
  return {
    start: () => ask('start'),
    ready: () => ask('ready'),
    prove: () => ask('prove'),
    page: () => ask('page'),
    // The server says every copy before the answer it made it for, so after an answer none is on its way.
    nextCopy: () =>
      next(line =>
        'forked' in line
          ? { value: line.forked }
          : new Error(`the server is done and made no copy: ${JSON.stringify(line.answer)}`),
      ),
    end: async () => (await ask<{ engine: readonly string[] }>('end')).engine,
  }
}
