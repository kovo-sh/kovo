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
  /** Settles with the next copy the run gets. */
  nextCopy(): Promise<string>
  /** The run ends; answers what the server asked of an engine. */
  end(): Promise<readonly string[]>
}

/** Runs the driver with `docker <args>`. */
export function startDriver(t: TestContext, args: readonly string[]): Server {
  const { child } = spawnDisposable(t, 'docker', [...args], { stdio: ['pipe', 'pipe', 'inherit'] })
  const { stdin, stdout } = child
  assert.ok(stdin !== null && stdout !== null)
  type Line = { readonly answer?: unknown; readonly forked?: string }
  const waiting = new Set<(line: Line | null) => boolean>()
  const hear = (line: Line | null): void => {
    for (const wants of waiting) if (wants(line)) waiting.delete(wants)
  }
  createInterface({ input: stdout })
    .on('line', line => {
      if (line.startsWith('{"answer"') || line.startsWith('{"forked"')) hear(JSON.parse(line))
      else t.diagnostic(line)
    })
    .on('close', () => hear(null))
  const next = <T>(of: (line: Line) => T | undefined): Promise<T> =>
    new Promise((resolve, reject) => {
      waiting.add(line => {
        if (line === null) {
          reject(new Error('the server ended by itself'))
          return true
        }
        const found = of(line)
        if (found !== undefined) resolve(found)
        return found !== undefined
      })
    })
  const ask = async <T>(word: string): Promise<T> => {
    const answer = next(line => ('answer' in line ? (line.answer as T) : undefined))
    stdin.write(`${word}\n`)
    return answer
  }
  return {
    start: () => ask('start'),
    ready: () => ask('ready'),
    prove: () => ask('prove'),
    page: () => ask('page'),
    nextCopy: () => next(line => line.forked),
    end: async () => (await ask<{ engine: readonly string[] }>('end')).engine,
  }
}
