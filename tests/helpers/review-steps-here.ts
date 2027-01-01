/**
 * The child steps of a kernel review (scripts/lib/kovo-dispatch-kernel-{steps,overlap}.mts) without a process each: the guard
 * and the fuzzers run in the test process. The review chain blocks the process it runs in, so all of them share one of their
 * own (review-chain-host.ts), which loads the chain's thousand modules once.
 *
 * None of them can be stopped: a case that cancels one needs the real processes.
 */
import assert from 'node:assert/strict'
import type { ChildProcess, SpawnOptions } from 'node:child_process'
import { EventEmitter } from 'node:events'
import type { Socket } from 'node:net'
import { createInterface, type Interface } from 'node:readline'
import { PassThrough } from 'node:stream'
import { after } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main as overlapChild } from '../../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import { main as stepChild } from '../../scripts/lib/kovo-dispatch-kernel-steps.mts'
import type { HostLine, ReviewStart } from './review-chain-host.ts'
import type { StartsHere } from './scripts-in-test-process.ts'
import { type RunningChild, startForTest } from './spawn-async.ts'

const script = (rel: string) => fileURLToPath(new URL(`../../scripts/lib/${rel}`, import.meta.url))
const OVERLAP = script('kovo-dispatch-kernel-overlap.mts')
const STEPS = script('kovo-dispatch-kernel-steps.mts')

interface Host extends RunningChild {
  readonly lines: Interface
}
let host: Host | null = null
/** The host is of the whole file, whichever case starts it. */
const atEnd: (() => unknown)[] = []
after(async () => {
  for (const end of atEnd) await end()
})
function startHost(): Host {
  const file = fileURLToPath(new URL('./review-chain-host.ts', import.meta.url))
  const owner = { after: (end: () => unknown) => void atEnd.push(end) }
  const at = { cwd: process.cwd(), env: process.env, stdin: 'pipe', fd3: 'pipe' } as const
  const running = startForTest(owner, process.execPath, [file], at)
  return { ...running, lines: createInterface({ input: running.child.stdio[3] as Socket }) }
}

/** One review in the host, as the child that `startKernelReview` talks to. */
function startReview(argv: readonly string[], options: SpawnOptions): ChildProcess {
  const { child: running, output, lines } = (host ??= startHost())
  const [stderr, events] = [new PassThrough(), new PassThrough()]
  const write = (line: string) => void running.stdin!.write(line)
  const stdin = Object.assign(new EventEmitter(), { write, destroy: () => undefined })
  const child = Object.assign(new EventEmitter(), {
    ...{ stdin, stdout: null, stderr, stdio: [stdin, null, stderr, events], pid: undefined },
  })
  const end = (code: number | null, signal: NodeJS.Signals | null) => {
    lines.off('line', take)
    running.off('exit', gone)
    child.emit('exit', code, signal)
  }
  // A chain that throws ends the host, as it ends its own process, and has said why on its stderr.
  const gone = (code: number | null, signal: NodeJS.Signals | null) => {
    stderr.write(output())
    end(code, signal)
  }
  const take = (line: string) => {
    const told = JSON.parse(line) as HostLine | { readonly kind: 'session' | 'settle' | 'repair' }
    if (told.kind === 'says') stderr.write(told.text)
    else if (told.kind === 'end') end(0, null)
    else events.write(`${line}\n`)
  }
  lines.on('line', take)
  running.once('exit', gone)
  assert.ok(options.env && options.cwd)
  const start: ReviewStart = { argv, env: options.env, cwd: String(options.cwd) }
  write(`${JSON.stringify(start)}\n`)
  return child as unknown as ChildProcess
}

/** The steps without a process of their own: the guard and the fuzzers, or the review too. */
export type Here = 'checks' | 'all'
export const reviewStepsHere =
  (here: Here | undefined): StartsHere =>
  (file, [flag]) => {
    const { stdout } = process
    if (file === OVERLAP) return { main: argv => overlapChild(argv, { stdout }) }
    if (file !== STEPS) return null
    if (flag === '--review-child') return here === 'all' ? { start: startReview } : null
    return { main: argv => stepChild(argv, { stdout }).then(() => 0) }
  }
