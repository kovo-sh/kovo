/**
 * Several `offloadWithCapacityWait` calls side by side on one fake clock. Each call blocks its thread, as it blocks its
 * process in production, so each runs in a worker thread (this file again); the test thread is the clock and the pool.
 * Only one worker runs at a time, and the time jumps to the next thing that happens: no real waiting, one fixed order.
 * Real: the wait, the line on disk, the release journal and the offload up to its scheduler process.
 */
import { on } from 'node:events'
import { appendFileSync } from 'node:fs'
import {
  isMainThread,
  type MessagePort,
  parentPort,
  receiveMessageOnPort,
  Worker,
  workerData,
} from 'node:worker_threads'
import { offloadWithCapacityWait } from '../../scripts/lib/post-job-capacity-wait.mts'
import { wallClock } from '../../scripts/lib/post-job-placement.mts'
import { runOnPoolNodeAtRef } from '../../scripts/lib/post-job-remote-offload.mts'

export const PICK_MS = 600
export const RUN_MS = 300_000
const RELEASE = `${JSON.stringify({ v: 1, ts: 1, type: 'release', node: 'w1' })}\n`

export interface Racer {
  readonly name: string
  /** When it asks for the first time. */
  readonly from: number
  readonly env: Record<string, string>
  readonly cwd: string
  readonly timeoutMs: number
  /** The node its pick leaves out. */
  readonly avoidNode: string | null
}
/** What the pool answers a pick: `place`, `throw` (the transport breaks), or the reason of a wait. */
export type PoolAnswer = (who: string, now: number) => string
export interface RaceEvent {
  readonly who: string
  readonly what: 'pick' | 'run' | 'end'
  readonly at: number
}
type Ask =
  | { readonly kind: 'ready' }
  | { readonly kind: 'sleep'; readonly ms: number }
  | { readonly kind: 'pick' }
  | { readonly kind: 'run' }
  | { readonly kind: 'end'; readonly outcome: string }
interface Reply {
  readonly now: number
  readonly text: string
}

/** Runs the race; `seen` is called at each pick, run and end. Returns these events and how each racer ended. */
export async function race(o: {
  readonly racers: readonly Racer[]
  readonly answer: PoolAnswer
  readonly journal: string
  /** When another job's lease is released. */
  readonly releases: readonly number[]
  readonly seen?: (e: RaceEvent) => void
}): Promise<{ readonly events: readonly RaceEvent[]; readonly ended: Record<string, string> }> {
  const events: RaceEvent[] = []
  const ended: Record<string, string> = {}
  const due: { at: number; text: string; to: Runner }[] = []
  const releases = [...o.releases]
  const runners = o.racers.map(r => new Runner(r))
  try {
    for (const r of runners) {
      await r.next()
      due.push({ at: r.racer.from, text: '', to: r })
    }
    while (due.length > 0) {
      due.sort((a, b) => a.at - b.at)
      const { at: now, text, to } = due.shift()!
      while (releases.length > 0 && releases[0]! <= now) {
        releases.shift()
        appendFileSync(o.journal, RELEASE)
      }
      const who = to.racer.name
      const note = (what: RaceEvent['what']) => {
        const e = { who, what, at: now }
        events.push(e)
        o.seen?.(e)
      }
      to.reply({ now, text })
      const ask = await to.next()
      switch (ask.kind) {
        case 'ready':
          throw new Error(`${who} started twice`)
        case 'sleep':
          due.push({ at: now + ask.ms, text: '', to })
          break
        case 'pick':
          note('pick')
          due.push({ at: now + PICK_MS, text: o.answer(who, now), to })
          break
        case 'run':
          note('run')
          due.push({ at: now + RUN_MS, text: '', to })
          break
        case 'end':
          note('end')
          ended[who] = ask.outcome
      }
    }
  } finally {
    await Promise.all(runners.map(r => r.worker.terminate()))
  }
  return { events, ended }
}

class Runner {
  readonly racer: Racer
  readonly worker: Worker
  readonly #woken = new Int32Array(new SharedArrayBuffer(4))
  /** One iterator from the start: a message that comes before anyone asks for it is kept. */
  readonly #asks: AsyncIterator<[Ask]>
  constructor(racer: Racer) {
    this.racer = racer
    const data = { racer, woken: this.#woken }
    this.worker = new Worker(new URL(import.meta.url), { workerData: data })
    this.#asks = on(this.worker, 'message', { close: ['exit'] }) as AsyncIterator<[Ask]>
  }
  async next(): Promise<Ask> {
    const { value, done } = await this.#asks.next()
    if (done) throw new Error(`${this.racer.name}: its thread ended early`)
    return value[0]
  }
  reply(r: Reply): void {
    this.worker.postMessage(r)
    Atomics.store(this.#woken, 0, 1)
    Atomics.notify(this.#woken, 0)
  }
}

function runRacer(port: MessagePort, racer: Racer, woken: Int32Array): void {
  let now = 0
  const ask = (a: Ask): string => {
    port.postMessage(a)
    Atomics.wait(woken, 0, 0)
    Atomics.store(woken, 0, 0)
    const { message } = receiveMessageOnPort(port) as { message: Reply }
    now = message.now
    return message.text
  }
  const sleep = (ms: number) => void ask({ kind: 'sleep', ms })
  const ok = (v: object) => ({ status: 0, stdout: JSON.stringify(v), stderr: '' })
  const { name: label, cwd, env, timeoutMs, avoidNode } = racer
  const spec = { label, cwd, env, timeoutMs, jobKind: 'merge-train-check', say: () => {} }
  ask({ kind: 'ready' })
  let outcome: string
  try {
    const clock = {
      now: () => now,
      sleep,
      mark: wallClock.mark,
      wake: (_since: unknown, ms: number) => (sleep(ms), 'journal_off' as const),
    }
    const out = offloadWithCapacityWait({ ...spec, clock }, wait =>
      runOnPoolNodeAtRef({
        ...{ ...spec, wait, baseRef: 'HEAD', argv: ['true'], writes: [], requiredCap: null },
        ...(avoidNode === null ? {} : { avoidNode }),
        timeoutMs: RUN_MS,
        scheduler: args => {
          if (args[0] === 'remote-exec') return (ask({ kind: 'run' }), ok({ ok: true }))
          if (args[0] !== 'pick') return ok({})
          const text = ask({ kind: 'pick' })
          if (text === 'throw') throw new Error('transport broke')
          return text === 'place'
            ? ok({ action: 'place', node: 'w1', host: 'w1', leaseId: `L-${label}` })
            : ok({ action: 'wait', reason: text })
        },
      }),
    )
    outcome = out.where === 'unplaced' ? `${out.cause}: ${out.reason}` : out.where
  } catch (err) {
    outcome = `threw: ${(err as Error).message}`
  }
  port.postMessage({ kind: 'end', outcome } satisfies Ask)
  port.close()
}

if (!isMainThread && workerData?.racer) runRacer(parentPort!, workerData.racer, workerData.woken)
