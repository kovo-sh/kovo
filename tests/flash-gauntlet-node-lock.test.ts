/**
 * The node lock of `scripts/flash-gauntlet.mts --mode live` (real processes, 127.0.0.1 only, `$0`; a stub `--kovo-cli`
 * stands in for the LLM scan). The merge scheduler reads `<node-locks>/*.lock/pid` to keep jobs off a scanning node.
 *
 * 1. Every scan child already sees the lock with the gauntlet's own PID; a finished or failed run leaves none.
 * 2. SIGINT / SIGTERM: the lock is held while the scans drain, the report still flushes, then it is gone. A process with no
 *    other handler, or one signalled again while it drains, releases the lock and still dies of the signal.
 * 3. `--mode smoke` never touches the lock root, and a release leaves no process listener behind.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { acquireFlashGauntletNodeLock } from '../scripts/flash-gauntlet.mts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'flash-gauntlet.mts')
const CASE = 'csv-export-cross-tenant'
const SCRATCH = mkdtempSync(join(tmpdir(), 'gauntlet-node-lock-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))

/**
 * Records the lock's PID file as this scan child sees it. Without `SIGNAL` it then concludes silent; with one it sends
 * that signal to the gauntlet, and on the gauntlet's SIGTERM records whether the lock is still held. `STUBBORN` signals the
 * gauntlet a second time instead of exiting, and leaves once the gauntlet is dead.
 */
const STUB_CLI = `import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const out = process.argv[process.argv.indexOf('--output-dir') + 1]
const parent = process.ppid
const pidFile = join(process.env.KOVO_NODE_LOCKS_DIR, 'flash-gauntlet-' + parent + '.lock', 'pid')
writeFileSync(join(out, 'seen.txt'), readFileSync(pidFile, 'utf8'))
if (SIGNAL === null)
  writeFileSync(join(out, 'summary.json'), JSON.stringify({ confirmedCount: 0, findingsTotal: 0, spentUsd: 0,
    stopReason: 'finished', sarifPath: null }))
else {
  process.on('SIGTERM', () => {
    writeFileSync(join(out, 'held.txt'), String(existsSync(pidFile)))
    if (!STUBBORN) process.exit(1)
    process.kill(parent, SIGNAL)
    setInterval(() => { if (process.ppid !== parent) process.exit(1) }, 20)
  })
  setInterval(() => {}, 1000)
  process.kill(parent, SIGNAL)
}
`

/** An operator data dir with one enabled profile (the runner copies its rows, never its key). */
async function operatorDataDir(): Promise<string> {
  const dir = mkdtempSync(join(SCRATCH, 'operator-'))
  const store = openPrimedStore(dir)
  try {
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint: 'https://api.example/v1', protocol: 'responses', key: 'sk-test-0001' },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  return dir
}

/** Run `node <args>` against its own lock root: how it ended, and the lock root it used. */
async function runLocked(t: TestContext, args: readonly string[]) {
  const lockRoot = join(mkdtempSync(join(SCRATCH, 'locks-')), 'node-locks')
  const { child } = spawnDisposable(t, process.execPath, args, {
    env: { ...process.env, KOVO_NODE_LOCKS_DIR: lockRoot },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
  child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk))
  const [code, signal] = (await once(child, 'close')) as [number | null, NodeJS.Signals | null]
  return { pid: child.pid, code, signal, stdout, stderr, lockRoot }
}

/** A live gauntlet over `CASE`, one scan at a time, so a signalling stub is the only scan running. */
async function runLive(t: TestContext, signal: NodeJS.Signals | null, stubborn = false) {
  const dir = mkdtempSync(join(SCRATCH, 'live-'))
  const cli = join(dir, 'kovo-cli.mjs')
  const knobs = `const SIGNAL = ${JSON.stringify(signal)}\nconst STUBBORN = ${stubborn}\n`
  writeFileSync(cli, `${knobs}${STUB_CLI}`)
  const outDir = join(dir, 'run')
  const r = await runLocked(t, [
    ...[SCRIPT, '--mode', 'live', '--json', '--cases', CASE, '--concurrency', '1'],
    ...['--kovo-cli', cli, '--data-dir', await operatorDataDir(), '--out-dir', outDir],
  ])
  const scanFile = (variant: string, name: string): string =>
    readFileSync(join(outDir, 'cells', `${CASE}-${variant}`, 'out', name), 'utf8')
  return { ...r, outDir, scanFile }
}

describe('flash gauntlet node lock', { concurrency: true }, () => {
  test('live: every scan runs under the lock, and a finished run leaves none', async t => {
    const r = await runLive(t, null)
    assert.equal(r.code, 1, `a silent stub confirms nothing (recall_zero); stderr:\n${r.stderr}`)
    for (const variant of ['vulnerable', 'clean_twin'])
      assert.equal(r.scanFile(variant, 'seen.txt'), `${r.pid}\n`, variant)
    assert.deepEqual(readdirSync(r.lockRoot), [])
  })

  test('live: a run that throws releases the lock', async t => {
    const absent = join(SCRATCH, 'no-operator')
    const r = await runLocked(t, [
      ...[SCRIPT, '--mode', 'live', '--cases', CASE, '--data-dir', absent],
      ...['--out-dir', join(mkdtempSync(join(SCRATCH, 'throw-')), 'run')],
    ])
    assert.equal(r.code, 1)
    assert.match(r.stderr, /fatal: .*has no kovo\.sqlite/)
    assert.deepEqual(readdirSync(r.lockRoot), [], 'the lock root exists, so the lock was taken')
  })

  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    test(`live: ${signal} holds the lock while the scan drains, reports, then releases`, async t => {
      const r = await runLive(t, signal)
      assert.deepEqual([r.code, r.signal], [1, null], r.stderr)
      assert.equal(r.scanFile('vulnerable', 'held.txt'), 'true')
      const report = JSON.parse(r.stdout) as GauntletReport
      assert.equal(report.inconclusive, 2)
      assert.ok(existsSync(join(r.outDir, 'report.md')))
      assert.deepEqual(readdirSync(r.lockRoot), [])
    })

    test(`live: a second ${signal} during the drain releases the lock and kills the run`, async t => {
      const r = await runLive(t, signal, true)
      assert.deepEqual([r.code, r.signal], [null, signal], r.stderr)
      assert.equal(r.scanFile('vulnerable', 'held.txt'), 'true')
      assert.deepEqual(readdirSync(r.lockRoot), [])
    })
  }

  /** A process that only holds the lock, prints its PID file, then ends by `ending`. */
  const holder = (ending: string): string[] => [
    '--input-type=module',
    '--eval',
    `import { readFileSync } from 'node:fs'
const { acquireFlashGauntletNodeLock } = await import(${JSON.stringify(pathToFileURL(SCRIPT).href)})
const { pidFile } = acquireFlashGauntletNodeLock()
process.stdout.write(readFileSync(pidFile, 'utf8'))
setInterval(() => {}, 1000)
${ending}`,
  ]

  for (const signal of ['SIGINT', 'SIGTERM'] as const)
    test(`a holder with no other handler releases on ${signal} and dies of it`, async t => {
      const r = await runLocked(t, holder(`process.kill(process.pid, '${signal}')`))
      assert.equal(r.stdout, `${r.pid}\n`, r.stderr)
      assert.deepEqual([r.code, r.signal], [null, signal])
      assert.deepEqual(readdirSync(r.lockRoot), [])
    })

  test('a holder that calls process.exit releases', async t => {
    const r = await runLocked(t, holder('process.exit(7)'))
    assert.equal(r.stdout, `${r.pid}\n`, r.stderr)
    assert.equal(r.code, 7)
    assert.deepEqual(readdirSync(r.lockRoot), [])
  })

  test('--mode smoke never creates the lock root', async t => {
    const r = await runLocked(t, [SCRIPT, '--mode', 'smoke', '--cases', CASE, '--json'])
    assert.equal(r.code, 0, r.stderr)
    assert.ok(!existsSync(r.lockRoot))
  })
})

test('acquire takes over a leftover directory of this PID; release is idempotent and leaks no listener', () => {
  const lockRoot = join(SCRATCH, 'in-process')
  const before = process.env.KOVO_NODE_LOCKS_DIR
  const listeners = () => ['exit', 'SIGINT', 'SIGTERM'].map(e => process.listenerCount(e))
  const idle = listeners()
  process.env.KOVO_NODE_LOCKS_DIR = lockRoot
  try {
    const lockDir = join(lockRoot, `flash-gauntlet-${process.pid}.lock`)
    mkdirSync(lockDir, { recursive: true })
    const lock = acquireFlashGauntletNodeLock()
    assert.deepEqual([lock.lockDir, lock.pidFile], [lockDir, join(lockDir, 'pid')])
    assert.deepEqual(readdirSync(lockDir), ['pid'])
    assert.equal(readFileSync(lock.pidFile, 'utf8'), `${process.pid}\n`)
    lock.release()
    lock.release()
    assert.deepEqual(readdirSync(lockRoot), [])
    assert.deepEqual(listeners(), idle)
  } finally {
    if (before === undefined) delete process.env.KOVO_NODE_LOCKS_DIR
    else process.env.KOVO_NODE_LOCKS_DIR = before
  }
})
