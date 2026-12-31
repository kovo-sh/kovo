/**
 * A dispatch that never starts must strand nothing: when opening its stdout log or spawning it throws after the wave
 * was claimed, the live daemon frees the subsystem locks (no TTL, held by its own live PID) and reopens the claim.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { readBacklog, type BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { acquireSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const STAMP = '2026-12-15T00:00:00.000Z'
const timeout = 25_000 // Hang guard, never a speed budget.
const row: BacklogItem = {
  id: 'item-a',
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: ['notes/item-a.md'],
  status: 'open',
  createdAt: STAMP,
  updatedAt: STAMP,
}

/** Fault injection at the process edge: only the dispatcher's own spawn throws synchronously. */
const SPAWN_FAULT = `
import cp from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
const real = cp.spawn
cp.spawn = (program, args, ...rest) => {
  if (Array.isArray(args) && args.some(a => String(a).endsWith('/kovo-dispatch.mjs')))
    throw Object.assign(new Error('spawn E2BIG'), { code: 'E2BIG' })
  return real(program, args, ...rest)
}
syncBuiltinESMExports()
`

const faults = [
  {
    name: 'openSync of the dispatch stdout log',
    error: /EISDIR/,
    // A directory squatting on the log path makes the real openSync throw.
    arm: (dir: string) => {
      mkdirSync(join(dir, 'coord-backlog-drainer', row.id, 'dispatch.stdout.log'), {
        recursive: true,
      })
      return {}
    },
  },
  {
    name: 'synchronous spawn of the dispatcher',
    error: /spawn E2BIG/,
    arm: (dir: string) => {
      const preload = join(dir, 'spawn-fault.mjs')
      writeFileSync(preload, SPAWN_FAULT)
      return { NODE_OPTIONS: `--import=${pathToFileURL(preload).href}` }
    },
  },
]

describe('real drainer daemon', { concurrency: 2 }, () => {
  for (const { name, error, arm } of faults)
    test(`${name} throws: locks freed, claim reopened`, { timeout }, async t => {
      const scope = new RunScope()
      t.after(() => scope.dispose())
      const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-launch-fail-'))
      scope.defer(() => rmSync(dir, { recursive: true, force: true }))
      const bin = join(dir, 'bin')
      mkdirSync(bin)
      const GB_KB = 1024 * 1024
      const probe = `0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1`
      writeFileSync(join(bin, 'ssh'), `#!/bin/sh\necho "${probe}"\n`, { mode: 0o700 })
      const lockDir = join(dir, 'subsystem-locks')
      const backlog = join(dir, 'coord-backlog.jsonl')
      writeFileSync(backlog, `${JSON.stringify(row)}\n`)
      const { child } = spawnDisposable(
        scope,
        process.execPath,
        [
          join(ROOT, 'scripts/coord-backlog-drainer.mts'),
          '--daemon',
          '--interval',
          '600',
          '--json',
        ],
        {
          env: {
            ...suiteStateEnv(dir),
            ...compileCacheEnv(),
            PATH: `${bin}:${process.env.PATH}`,
            HOME: dir,
            TMPDIR: dir,
            KOVO_TMPDIR: dir,
            KOVO_SUBSYSTEM_LOCK_DIR: lockDir,
            KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
            KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
            KOVO_WARM_FARM_AUTO_PAUSE: '0',
            KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
            ...arm(dir),
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        },
      )
      let out = ''
      let err = ''
      child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (out += chunk))
      child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (err += chunk))
      while (!out.includes('"status":"error"')) {
        assert.ok(!t.signal.aborted && child.exitCode === null, `no failed launch\n${out}\n${err}`)
        await sleep(20)
      }
      assert.match(out, error)
      assert.doesNotMatch(out, /"status":"dispatched"/)

      // The daemon is still alive, so only an explicit release can free its locks.
      assert.equal(child.exitCode, null)
      const other = acquireSubsystemLock({
        owner: 'pmr-p0',
        botKind: 'pmr-p0',
        files: row.files,
        ticketId: 'pmr-fix',
        pid: process.pid,
        ttlMs: null,
        lockDir,
      })
      assert.ok(other.ok, `subsystem lock leaked: ${JSON.stringify(other)}`)
      const [after] = readBacklog(backlog)
      assert.equal(after?.status, 'open', 'claim stranded')
    })
})
