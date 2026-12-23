/**
 * Runtime handle-leak detector preload for `node --test` children (handle-teardown Pillar A).
 *
 * Wired by `buildHermeticNodeTestArgs` (`scripts/runtime-profile.ts`) as `--import <this file>`; it also hosts the gate
 * unit tracer (`scripts/lib/test-import-trace.mts`), which is why `off` still loads it under `KOVO_GATE_UNIT_CACHE`.
 * Mode comes from `KOVO_LEAK_DETECT=enforce|report|off` (default `report`):
 *   - `report`: print still-referenced leaked handles to stderr after the root suite; never fail.
 *   - `enforce`: fail the run with a `LeakError` naming `kind @ <file>:<line>` + creation stack for
 *     every leak not listed in `scripts/handle-leak-baseline.json`, then tear the leaked handles
 *     down so the process exits in well under a second instead of hanging until the file timeout.
 *   - `off`: no patches installed.
 *
 * Tracked creation sites: `net.Server#listen`, `ChildProcess#spawn`, `setInterval`, `setTimeout`
 * (delay >= 1000 ms), plus outbound TCP sockets / IPC pipes via `net.Socket#connect` (enforce mode only).
 * The preload never enables `async_hooks` hooks: promise hooks would let a watchdog-terminated proof-realm
 * drain abort the test process ("async hook stack has become corrupted"; `prove-realm-microtasks.ts`).
 * Main thread only: a `Worker` inherits this `--import` and `--test-force-exit`, and an `after` hook there would start a
 * second `node:test` root whose force-exit handler spins until the worker's heap is exhausted.
 * A SIGTERM handler dumps live tracked handles so an outer timeout names the exact leaker, then arms a 2s SIGKILL so a
 * test's own SIGTERM listener can never keep a timed-out `node --test` process spinning.
 */
import { ChildProcess } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import net from 'node:net'
import { dirname, join, relative, resolve } from 'node:path'
import { after } from 'node:test'
import timers from 'node:timers'
import { fileURLToPath } from 'node:url'
import { isMainThread } from 'node:worker_threads'

type LeakMode = 'enforce' | 'report' | 'off'
type LeakKind = 'server' | 'child' | 'interval' | 'timeout' | 'socket' | 'pipe'

interface TrackedHandle {
  kind: LeakKind
  stack: string
  site: string
  isLive: () => boolean
  teardown: () => void
}

// One hook site (GATE-CACHE-S1): inside a traced gate unit the unit tracer installs first, so the spawn / listen /
// connect patches below wrap the tracer's instead of shadowing them, under every leak mode (not loaded otherwise).
if (process.env.KOVO_GATE_UNIT_TRACE_DIR) await import('./test-import-trace.mts')

const SELF_PATH = fileURLToPath(import.meta.url)
const REPO_ROOT = resolve(dirname(SELF_PATH), '..', '..')
const BASELINE_PATH = join(REPO_ROOT, 'scripts/handle-leak-baseline.json')
/** Timers shorter than this are treated as in-flight work, not leaks. */
const LONG_TIMER_MS = 1000
const SETTLE_POLL_MS = 25
const SETTLE_MAX_MS = 300
/** After a SIGTERM, a test-installed SIGTERM listener has this long before the preload SIGKILLs the process. */
const SIGTERM_EXIT_GRACE_MS = 2000
/** Unpatched `setTimeout` (captured before `installPatches`), so the SIGKILL fallback is never a tracked leak. */
const rawSetTimeout = globalThis.setTimeout

class LeakError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'LeakError'
  }
}

function parseMode(raw: string | undefined): LeakMode {
  if (raw === undefined || raw === '' || raw === 'report') return 'report'
  if (raw === 'enforce' || raw === 'off') return raw
  throw new Error(`KOVO_LEAK_DETECT must be enforce|report|off, got ${JSON.stringify(raw)}`)
}

function loadBaseline(): Set<string> {
  if (!existsSync(BASELINE_PATH)) return new Set()
  const parsed = JSON.parse(readFileSync(BASELINE_PATH, 'utf8')) as { entries?: unknown }
  if (!Array.isArray(parsed.entries) || !parsed.entries.every(e => typeof e === 'string')) {
    throw new Error(
      `${BASELINE_PATH}: "entries" must be an array of "<kind> @ <repo-relative file>" strings`,
    )
  }
  return new Set(parsed.entries as string[])
}

/** First stack frame outside node internals and this preload, as `<file>:<line>`. */
function creationSite(stack: string): string {
  for (const line of stack.split('\n').slice(1)) {
    const m = /\(?((?:file:\/\/)?\/[^()\s]+?):(\d+):\d+\)?\s*$/.exec(line.trim())
    if (!m) continue
    const file = m[1]!.startsWith('file://') ? fileURLToPath(m[1]!) : m[1]!
    if (file === SELF_PATH) continue
    return `${file}:${m[2]}`
  }
  return ''
}

function repoRelative(site: string): string {
  const rel = relative(REPO_ROOT, site)
  return rel.startsWith('..') ? site : rel
}

const mode = parseMode(process.env.KOVO_LEAK_DETECT)
const live = new Map<object, TrackedHandle>()

function track(key: object, kind: LeakKind, isLive: () => boolean, teardown: () => void): void {
  const stack = new Error().stack ?? ''
  const site = creationSite(stack)
  // Handles created purely by node internals (test runner timers, stdio) have no user frame.
  if (site === '') return
  live.set(key, { kind, stack, site, isLive, teardown })
}

type AnyFn = (...a: unknown[]) => unknown
/** `net.Socket`'s untyped native handle slot (`TCP` / `Pipe` wrap; `null` once closed). */
type SocketInternals = net.Socket & { _handle?: { hasRef?: () => boolean } | null }
type TimerFn = (...a: unknown[]) => NodeJS.Timeout

function installPatches(): void {
  const origListen = net.Server.prototype.listen
  net.Server.prototype.listen = function patchedListen(this: net.Server, ...args: unknown[]) {
    // `listening` flips asynchronously (address lookup), so a server is live from `listen()` until
    // its 'close' event unless unref'd (`_unref` is the flag net.Server#unref sets).
    track(
      this,
      'server',
      () => (this as net.Server & { _unref?: boolean })._unref !== true,
      () => this.close(),
    )
    this.once('close', () => live.delete(this))
    return (origListen as (...a: unknown[]) => net.Server).apply(this, args)
  } as typeof origListen

  // `spawn` is an untyped internal prototype method every child_process entry point funnels through.
  const origSpawn: AnyFn = Reflect.get(ChildProcess.prototype, 'spawn')
  const patchedSpawn = function (this: ChildProcess, ...args: unknown[]) {
    track(
      this,
      'child',
      () => this.exitCode === null && this.signalCode === null,
      () => this.kill('SIGKILL'),
    )
    this.once('exit', () => live.delete(this))
    return origSpawn.apply(this, args)
  }
  Reflect.set(ChildProcess.prototype, 'spawn', patchedSpawn)

  // Untyped `Reflect` slots: the DOM/Node overload unions on these globals are not assignable both ways.
  const globalSlots: object = globalThis
  const origSetInterval: TimerFn = Reflect.get(globalSlots, 'setInterval')
  const origClearInterval = globalThis.clearInterval
  const origSetTimeout: TimerFn = Reflect.get(globalSlots, 'setTimeout')
  const origClearTimeout = globalThis.clearTimeout
  const timerLive = (t: NodeJS.Timeout) => () => t.hasRef()

  const patchedSetInterval = function (this: unknown, ...args: unknown[]) {
    const t = origSetInterval.apply(this, args)
    track(t, 'interval', timerLive(t), () => origClearInterval(t))
    return t
  }
  const patchedSetTimeout = function (
    this: unknown,
    fn: unknown,
    ms?: unknown,
    ...rest: unknown[]
  ) {
    if (typeof fn !== 'function' || !(Number(ms) >= LONG_TIMER_MS)) {
      return origSetTimeout.call(this, fn, ms, ...rest)
    }
    let t: NodeJS.Timeout | undefined
    const wrapped = (...cbArgs: unknown[]) => {
      if (t) live.delete(t)
      return (fn as AnyFn)(...cbArgs)
    }
    t = origSetTimeout.call(this, wrapped, ms, ...rest)
    const timer = t
    track(timer, 'timeout', timerLive(timer), () => origClearTimeout(timer))
    return timer
  }
  const untrack = (orig: (t?: NodeJS.Timeout | string | number) => void) =>
    function (t?: NodeJS.Timeout | string | number) {
      if (t !== null && typeof t === 'object') live.delete(t)
      orig(t)
    }
  const patchedClearInterval = untrack(origClearInterval)
  const patchedClearTimeout = untrack(origClearTimeout)
  // `util.promisify(setTimeout)` must keep resolving to the promise-returning variant.
  Object.defineProperties(patchedSetTimeout, Object.getOwnPropertyDescriptors(origSetTimeout))

  const patched: Record<string, unknown> = {
    setInterval: patchedSetInterval,
    setTimeout: patchedSetTimeout,
    clearInterval: patchedClearInterval,
    clearTimeout: patchedClearTimeout,
  }
  for (const [name, fn] of Object.entries(patched)) {
    Reflect.set(globalThis, name, fn)
    Reflect.set(timers, name, fn)
  }
  syncBuiltinESMExports()

  if (mode !== 'enforce') return
  // Every outbound socket (`net.connect`, http/tls clients) funnels through `Socket#connect`, which creates
  // its TCP / Pipe handle synchronously; a socket is live until 'close' unless its handle is unref'd.
  const origConnect = net.Socket.prototype.connect as (...a: unknown[]) => net.Socket
  net.Socket.prototype.connect = function patchedConnect(this: net.Socket, ...args: unknown[]) {
    const socket = origConnect.apply(this, args)
    if (live.has(this)) return socket
    const handleOf = () => (this as SocketInternals)._handle
    const kind: LeakKind = handleOf()?.constructor.name === 'Pipe' ? 'pipe' : 'socket'
    track(
      this,
      kind,
      () => !this.destroyed && handleOf()?.hasRef?.() !== false,
      () => this.destroy(),
    )
    this.once('close', () => live.delete(this))
    return socket
  } as typeof net.Socket.prototype.connect
}

function activeResourceDelta(baseline: readonly string[]): string[] {
  const remaining = [...baseline]
  const delta: string[] = []
  for (const name of process.getActiveResourcesInfo()) {
    const idx = remaining.indexOf(name)
    if (idx >= 0) remaining.splice(idx, 1)
    else delta.push(name)
  }
  return delta
}

function describe(handles: readonly TrackedHandle[]): string {
  return handles
    .map(h => {
      const frames = h.stack.split('\n').slice(1).join('\n')
      return `  ${h.kind} @ ${repoRelative(h.site)}\n${frames}`
    })
    .join('\n')
}

/** Enforce polls up to SETTLE_MAX_MS for in-flight closes; advisory report mode checks once. */
async function settleLeaks(): Promise<TrackedHandle[]> {
  const deadline = Date.now() + (mode === 'enforce' ? SETTLE_MAX_MS : 0)
  for (;;) {
    const leaked = [...live.values()].filter(h => h.isLive())
    if (leaked.length === 0 || Date.now() >= deadline) return leaked
    await new Promise<void>(res =>
      (globalThis.setTimeout as typeof setTimeout)(res, SETTLE_POLL_MS),
    )
  }
}

if (mode !== 'off' && isMainThread) {
  // Materialize stdio pipes before tracking so they are part of the load-time snapshot.
  void process.stdout
  void process.stderr
  const loadSnapshot = process.getActiveResourcesInfo()
  const baseline = loadBaseline()
  installPatches()

  const onSigterm = () => {
    const tracked = [...live.values()].filter(h => h.isLive())
    process.stderr.write(
      `[leak-detector] SIGTERM with ${tracked.length} live tracked handle(s):\n${describe(tracked)}\n`,
    )
    // A SIGTERM'd test process ALWAYS terminates: a test-installed SIGTERM listener gets SIGTERM_EXIT_GRACE_MS for its
    // own cleanup, then SIGKILL (unref'd, so a process that exits sooner is never held open by it).
    rawSetTimeout(() => process.kill(process.pid, 'SIGKILL'), SIGTERM_EXIT_GRACE_MS).unref()
    // Preserve default signal semantics (killed-by-SIGTERM) unless the test installed its own handler.
    if (process.listenerCount('SIGTERM') > 1) return
    process.off('SIGTERM', onSigterm)
    process.kill(process.pid, 'SIGTERM')
  }
  process.on('SIGTERM', onSigterm)

  after(async () => {
    const leaked = await settleLeaks()
    const fresh = leaked.filter(
      h => !baseline.has(`${h.kind} @ ${repoRelative(h.site.replace(/:\d+$/, ''))}`),
    )
    if (fresh.length === 0) return
    const untracked = activeResourceDelta(loadSnapshot)
    const message =
      `${fresh.length} leaked handle(s) still referenced after the root suite ` +
      `(active resources vs load: ${untracked.join(', ') || 'none'}):\n${describe(fresh)}`
    if (mode === 'report') {
      process.stderr.write(`[leak-detector] report: ${message}\n`)
      return
    }
    // A failing root hook is not counted in the TAP summary under --test-isolation=none.
    process.exitCode = 1
    for (const h of fresh) {
      live.delete(h)
      h.teardown()
    }
    throw new LeakError(message)
  })
}
