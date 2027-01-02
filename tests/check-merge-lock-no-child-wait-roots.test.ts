/**
 * QA shift-left 9bbe1d4c0: the merge-lock child-wait ratchet finds locked sections through injected acquires
 * (`{ acquireQueueLock }` -> `io.acquireQueueLock`, `acquireLock: () => …` -> `deps.acquireLock()`, a `waitForFlock`
 * forwarder returning the held lock), detects untyped `.mjs` child waits (JSDoc `ChildProcess` or a
 * `node:child_process` spawn result handed in), and fails closed when it finds no locked section at all.
 * Real process: the real `check-merge-lock-no-child-wait.mts --cwd <fixture> --json` (vulnerable + clean twin).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts/check-merge-lock-no-child-wait.mts')

const LOCK = 'export function acquireMergeLock(dir) { return { dir } }\n'
const QUEUE =
  'export function acquireQueueLock(path, wait) { return { path, wait, release() {} } }\n'

function fixture(t: TestContext, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'merge-lock-roots-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const all = {
    'scripts/lib/kovo-dispatch-merge-lock.mjs': LOCK,
    'scripts/lib/merge-train-queue-store.mts': QUEUE,
    ...files,
  }
  for (const [rel, body] of Object.entries(all)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  return dir
}

const check = (cwd: string) => {
  const r = spawnSync(process.execPath, [CHECK, '--cwd', cwd, '--json'], { encoding: 'utf8' })
  return { status: r.status, out: JSON.parse(r.stdout.trim() || '{}'), stderr: r.stderr }
}

const TS_WAIT = [
  "import type { ChildProcess } from 'node:child_process'",
  'export async function awaitStart(child: ChildProcess): Promise<void> {',
  "  await new Promise(r => child.once('spawn', r))",
  '}',
  '',
].join('\n')

/** The fast-lane shape: deps built from `{ acquireQueueLock }`, a forwarder arrow, and a flock-wait forwarder. */
const injected = (underLock: string): Record<string, string> => ({
  'scripts/lib/child-wait.mts': TS_WAIT,
  'scripts/lib/stall.mts': [
    "import { awaitStart } from './child-wait.mts'",
    'export interface Deps { readonly acquireLock: () => { release(): void } | null }',
    'export function defaultDeps(io: { acquireQueueLock: (p: string, w: number) => { release(): void } | null }): Deps {',
    "  return { acquireLock: () => io.acquireQueueLock('q.lock', 0) }",
    '}',
    'async function waitForFlock(deps: Deps) {',
    '  for (;;) {',
    '    const lock = deps.acquireLock()',
    '    if (lock) return lock',
    '  }',
    '}',
    'export async function runFastLane(deps: Deps, child: any) {',
    '  const lock = await waitForFlock(deps)',
    '  try {',
    underLock,
    '  } finally {',
    '    lock.release()',
    '  }',
    '}',
    'void awaitStart',
    '',
  ].join('\n'),
  'scripts/daemon.mjs': [
    "import { acquireQueueLock } from './lib/merge-train-queue-store.mts'",
    "import { defaultDeps, runFastLane } from './lib/stall.mts'",
    'export function main(child) {',
    '  return runFastLane(defaultDeps({ acquireQueueLock }), child)',
    '}',
    '',
  ].join('\n'),
})

test('an injected acquire behind a flock-wait forwarder that awaits a child fails the ratchet', t => {
  const r = check(fixture(t, injected('    await awaitStart(child)')))
  assert.equal(r.status, 1, JSON.stringify(r))
  assert.ok(
    r.out.sections.some((s: string) => s.endsWith('runFastLane')),
    JSON.stringify(r.out),
  )
  assert.ok(
    r.out.violations.some(
      (v: { path: string[] }) =>
        v.path[0]?.endsWith('runFastLane') && v.path.at(-1)?.endsWith('awaitStart'),
    ),
    JSON.stringify(r.out),
  )
})

test('clean twin: the same injected acquire without a child wait passes', t => {
  const r = check(fixture(t, injected('    void child')))
  assert.equal(r.status, 0, JSON.stringify(r))
  assert.ok(r.out.sections.some((s: string) => s.endsWith('runFastLane')))
  assert.deepEqual(r.out.violations, [])
})

/** An untyped `.mjs` wait on a spawned child, called with or without the queue lock held. */
const mjsWait = (locked: boolean, wait: string): Record<string, string> => ({
  'scripts/lib/wait.mjs': wait,
  'scripts/sweep.mjs': [
    "import { spawn } from 'node:child_process'",
    "import { acquireQueueLock } from './lib/merge-train-queue-store.mts'",
    "import { waitStarted } from './lib/wait.mjs'",
    'export async function sweep() {',
    "  const child = spawn('true', [], { detached: true })",
    locked
      ? "  const lock = acquireQueueLock('q.lock', 0)\n  await waitStarted(child)\n  lock.release()"
      : "  await waitStarted(child)\n  const lock = acquireQueueLock('q.lock', 0)\n  lock.release()",
    '}',
    '',
  ].join('\n'),
})
const UNTYPED_WAIT =
  "export function waitStarted(child) {\n  return new Promise(r => child.once('spawn', r))\n}\n"
const JSDOC_WAIT = [
  "/** @param {import('node:child_process').ChildProcess} proc */",
  "export async function waitStarted(proc) {\n  await new Promise(r => proc.once('spawn', r))\n}",
  '',
].join('\n')

for (const [kind, wait] of [
  ['an untyped .mjs wait handed a spawn result', UNTYPED_WAIT],
  ['a JSDoc ChildProcess .mjs wait', JSDOC_WAIT],
] as const) {
  test(`${kind} awaited under the lock fails the ratchet`, t => {
    const r = check(fixture(t, mjsWait(true, wait)))
    assert.equal(r.status, 1, JSON.stringify(r))
    assert.ok(
      r.out.violations.some((v: { path: string[] }) => v.path.at(-1)?.endsWith('waitStarted')),
      JSON.stringify(r.out),
    )
  })
}

test('clean twin: the same .mjs child wait awaited outside every locked section passes', t => {
  // Reachability over-approximates a whole function body, so the twin acquires in a helper the wait never runs under.
  const r = check(
    fixture(t, {
      'scripts/lib/wait.mjs': UNTYPED_WAIT,
      'scripts/sweep.mjs': [
        "import { spawn } from 'node:child_process'",
        "import { acquireQueueLock } from './lib/merge-train-queue-store.mts'",
        "import { waitStarted } from './lib/wait.mjs'",
        "export function ledger() {\n  const lock = acquireQueueLock('q.lock', 0)\n  lock.release()\n}",
        "export async function sweep() {\n  await waitStarted(spawn('true', []))\n  ledger()\n}",
        '',
      ].join('\n'),
    }),
  )
  assert.equal(r.status, 0, JSON.stringify(r))
  assert.deepEqual(r.out.sections, ['scripts/sweep.mjs:4 ledger'])
})

test('zero locked sections fails closed with MERGE_LOCK_NO_ROOTS', t => {
  const dir = fixture(t, { 'scripts/other.mjs': 'export const x = 1\n' })
  const json = check(dir)
  assert.equal(json.status, 1, JSON.stringify(json))
  assert.equal(json.out.roots, 0)
  assert.equal(json.out.ok, false)
  const text = spawnSync(process.execPath, [CHECK, '--cwd', dir], { encoding: 'utf8' })
  assert.equal(text.status, 1)
  assert.match(text.stderr, /MERGE_LOCK_NO_ROOTS/)
})

/** The consumer-flock shape: an acquire-result ADT (`{ kind: 'acquired', lock }`) carries the held lock. */
const adtAcquire = (underLock: string): Record<string, string> => ({
  'scripts/lib/child-wait.mts': TS_WAIT,
  'scripts/lib/consumer-flock.mts': [
    "import { acquireQueueLock } from './merge-train-queue-store.mts'",
    'export function acquireConsumer(path: string) {',
    '  const lock = acquireQueueLock(path, 0)',
    "  if (!lock) return { kind: 'busy' as const }",
    "  return { kind: 'acquired' as const, lock }",
    '}',
    '',
  ].join('\n'),
  'scripts/pass.mts': [
    "import { awaitStart } from './lib/child-wait.mts'",
    "import { acquireConsumer } from './lib/consumer-flock.mts'",
    'export async function runPass(child: any) {',
    "  const acquired = acquireConsumer('q.lock')",
    "  if (acquired.kind !== 'acquired') return",
    '  try {',
    underLock,
    '  } finally {',
    '    acquired.lock.release()',
    '  }',
    '}',
    'void awaitStart',
    '',
  ].join('\n'),
})

test('a caller of an acquire-result ADT that awaits a child under the lock fails the ratchet', t => {
  const r = check(fixture(t, adtAcquire('    await awaitStart(child)')))
  assert.equal(r.status, 1, JSON.stringify(r))
  assert.ok(
    r.out.violations.some((v: { path: string[] }) => v.path[0]?.endsWith('runPass')),
    JSON.stringify(r.out),
  )
})

test('clean twin: the same acquire-result ADT caller without a child wait passes', t => {
  const r = check(fixture(t, adtAcquire('    void child')))
  assert.equal(r.status, 0, JSON.stringify(r))
  assert.ok(r.out.sections.some((s: string) => s.endsWith('runPass')))
})
