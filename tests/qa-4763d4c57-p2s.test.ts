/**
 * QA bug hunt 4763d4c57 (merge-ops P2s):
 *   1. `coord-postland-hook.mts --once` holds an exclusive pid claim across its ledger + cursor read-modify-write:
 *      overlapping hooks process every landing exactly once and the cursor ends at the newest landing; a hook that
 *      finds a live holder exits 0 without touching anything, and a dead holder's claim is reclaimed.
 *   2. subsystem-bot-lock reclaim only deletes what it judged stale: when the directory it moved aside belongs to a
 *      live holder and the key was re-created meanwhile (move-back blocked), that directory is left untouched.
 * Real hook processes over a loopback state dir; the reclaim race is staged through the real fs seam.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import fs, {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { appendMainLandingEvent } from '../scripts/lib/main-landing-bus.mts'
import { acquireSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = join(import.meta.dirname, '..')
const HOOK = join(ROOT, 'scripts', 'coord-postland-hook.mts')
const STREAM = 'qa-p2-stream'

function sandbox(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-qa-4763d4c57-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const state = join(home, 'state')
  mkdirSync(state, { recursive: true })
  const cache = join(home, 'cache')
  const events = join(state, 'main-landings.jsonl')
  const args = ['--events', events, '--cache-dir', cache, '--backlog-file', join(state, 'bl.jsonl')]
  const env = { ...process.env, HOME: home, KOVO_STATE_DIR: state }
  return { home, cache, events, args, env, pidFile: join(cache, 'postland-once.pid') }
}
type Sandbox = ReturnType<typeof sandbox>

const hookSync = (sb: Sandbox, extra: readonly string[]) => {
  const r = spawnSync(process.execPath, [HOOK, ...extra, ...sb.args], {
    cwd: ROOT,
    encoding: 'utf8',
    env: sb.env,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

const shaOf = (i: number) => (i + 1).toString(16).padStart(40, '0')

function landMany(sb: Sandbox, count: number): string[] {
  const shas = Array.from({ length: count }, (_, i) => shaOf(i))
  for (const sha of shas) {
    appendMainLandingEvent(
      {
        schemaVersion: 1,
        sha,
        branch: `agents/${STREAM}`,
        stream: STREAM,
        priority: 'normal',
        changedFiles: ['scripts/coord-postland-hook.mts'],
        touchesKernel: false,
        mergedAt: new Date().toISOString(),
      },
      sb.events,
    )
  }
  return shas
}

function registered(t: TestContext): Sandbox {
  const sb = sandbox(t)
  const r = hookSync(sb, [
    '--register',
    JSON.stringify({
      stream: STREAM,
      notifyRoom: { to: 'foundry', kind: 'fyi', summary: 'qa landed' },
    }),
  ])
  assert.equal(r.code, 0, r.stderr)
  return sb
}

const ledgerShas = (sb: Sandbox): string[] =>
  readFileSync(join(sb.cache, 'postland-events.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(line => JSON.parse(line) as { kind: string; sha: string })
    .filter(r => r.kind === 'landed')
    .map(r => r.sha)

const cursorSha = (sb: Sandbox): string =>
  (JSON.parse(readFileSync(join(sb.cache, 'postland-cursor.json'), 'utf8')) as { sha: string }).sha

/** A pid that has exited (reaped), so liveness probing reports it dead. */
function deadPid(): number {
  const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(child.stdout)
}

test('two overlapping --once hooks process every landing exactly once; the cursor ends at the newest', async t => {
  const sb = registered(t)
  const shas = landMany(sb, 300)
  const runs = Array.from({ length: 2 }, () => {
    const { child } = spawnDisposable(t, process.execPath, [HOOK, '--once', ...sb.args], {
      cwd: ROOT,
      env: sb.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    assert.ok(child.stdout && child.stderr)
    child.stdout.setEncoding('utf8').on('data', chunk => (out += chunk))
    child.stderr.setEncoding('utf8').on('data', chunk => (out += chunk))
    return once(child, 'close').then(([code]) => ({ code: code as number | null, out }))
  })
  const results = await Promise.all(runs)
  for (const r of results) assert.equal(r.code, 0, r.out)
  assert.deepEqual(ledgerShas(sb), shas)
  assert.equal(cursorSha(sb), shas.at(-1))
  assert.equal(existsSync(sb.pidFile), false, 'the claim is released')
  const again = hookSync(sb, ['--once'])
  assert.equal(again.code, 0, again.stderr)
  assert.match(again.stdout, /POSTLAND_ONCE scanned=0 landed=0/)
})

test('a live claim holder makes --once exit 0 untouched; a dead holder is reclaimed', t => {
  const sb = registered(t)
  const shas = landMany(sb, 3)
  writeFileSync(sb.pidFile, `${process.pid}\n`)
  const busy = hookSync(sb, ['--once'])
  assert.equal(busy.code, 0, busy.stderr)
  assert.match(busy.stdout, new RegExp(`POSTLAND_ONCE_BUSY holder=${process.pid}`))
  assert.equal(existsSync(join(sb.cache, 'postland-events.jsonl')), false)
  assert.equal(existsSync(join(sb.cache, 'postland-cursor.json')), false)

  writeFileSync(sb.pidFile, `${deadPid()}\n`)
  const ran = hookSync(sb, ['--once'])
  assert.equal(ran.code, 0, ran.stderr)
  assert.deepEqual(ledgerShas(sb), shas)
  assert.equal(cursorSha(sb), shas.at(-1))
  assert.equal(existsSync(sb.pidFile), false)
})

test('reclaim with a blocked move-back leaves the live holder directory in place', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-qa-4763d4c57-lock-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const lockDir = join(root, 'locks')
  const files = ['scripts/qa-reclaim/target.mts']
  const take = (owner: string, pid: number) =>
    acquireSubsystemLock({
      owner,
      botKind: 'qa',
      files,
      ticketId: owner,
      pid,
      ttlMs: null,
      lockDir,
    })
  const stale = take('stale-holder', deadPid())
  assert.ok(stale.ok)

  const live = `${JSON.stringify({ key: 'x', owner: 'live-moved', botKind: 'qa', pid: process.pid, acquiredAt: '' })}\n`
  const realRename = fs.renameSync
  let staged = false
  t.after(() => {
    fs.renameSync = realRename
    syncBuiltinESMExports()
  })
  // Between the reclaimer's stale read and its move-aside a live holder took the key; between the move-aside and
  // the move-back yet another holder re-created it.
  fs.renameSync = (src, dest) => {
    if (!staged && String(dest).includes('.tomb-')) {
      staged = true
      writeFileSync(join(String(src), 'holder.json'), live)
      realRename(src, dest)
      mkdirSync(String(src))
      const recreated = {
        key: 'x',
        owner: 'live-recreated',
        botKind: 'qa',
        pid: process.pid,
        acquiredAt: '',
      }
      writeFileSync(join(String(src), 'holder.json'), `${JSON.stringify(recreated)}\n`)
      const ticket = { ticketId: 'live-recreated', files, acquiredAt: '', expiresAt: null }
      writeFileSync(join(String(src), 't-recreated.json'), `${JSON.stringify(ticket)}\n`)
      return
    }
    realRename(src, dest)
  }
  syncBuiltinESMExports()

  const contender = take('contender', process.pid)
  assert.ok(staged, 'the reclaim race was staged')
  assert.equal(contender.ok, false)
  assert.ok(!contender.ok && contender.holder.owner === 'live-recreated')
  const tombs = readdirSync(lockDir).filter(name => name.startsWith('.tomb-'))
  assert.equal(tombs.length, 1, 'the moved-aside live holder directory survives')
  assert.equal(readFileSync(join(lockDir, tombs[0] ?? '', 'holder.json'), 'utf8'), live)
})
