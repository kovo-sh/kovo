/**
 * One torn `retain.json` (ENOSPC after O_TRUNC, crash before flush) must never wedge every node-relayed dispatch:
 * the real gateway sweep logs and expires that one request dir, keeps sweeping the others, and the relay proceeds.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const GATEWAY = join(import.meta.dirname, '..', 'scripts', 'kovo-dispatch-host-gateway.mts')
const DEAD_PID = 2 ** 30 // above Linux pid_max: never a live process

test('an empty retain.json expires only its own dir; the sweep and the following relay continue', () => {
  const home = mkdtempSync(join(homedir(), '.cache', 'kovo-gw-retain-'))
  try {
    const root = join(home, '.cache', 'kovo', 'node-dispatch')
    const corrupt = `${process.pid}-corrupt` // live owner pid: only the corrupt retain.json can expire it
    const gone = `${DEAD_PID}-gone`
    const live = `${process.pid}-live`
    for (const d of [corrupt, gone, live])
      mkdirSync(join(root, d), { recursive: true, mode: 0o700 })
    writeFileSync(join(root, corrupt, 'retain.json'), '')

    const req = { version: 1, origin: { node: 'n1', room: 'r1' }, argv: ['--help'], files: [] }
    const r = spawnSync(process.execPath, [GATEWAY], {
      input: JSON.stringify(req),
      env: { ...process.env, HOME: home },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, new RegExp(`swept request dir ${corrupt} \\(unreadable retain\\.json: `))
    assert.match(r.stderr, new RegExp(`swept request dir ${gone} \\(gateway gone\\)`))
    assert.match(r.stderr, /\[kovo-dispatch-gateway\] relay req=/)
    assert.equal(existsSync(join(root, corrupt)), false)
    assert.equal(existsSync(join(root, gone)), false)
    assert.deepEqual(readdirSync(root), [live])
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})
