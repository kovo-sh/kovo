/**
 * Real-process guard: a landing appended while `coord-postland-hook.mts --once` holds its claim (its own hook exited
 * POSTLAND_ONCE_BUSY) is processed by the holder before it exits, instead of waiting for the next unrelated landing.
 * The mid-run append is fault injection at the fs edge: a preload appends the second landing to the bus log the
 * moment the holder first advances its cursor (i.e. after it read the tail).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'coord-postland-hook.mts')

const landing = (stream: string, sha: string) =>
  JSON.stringify({
    schemaVersion: 1,
    sha,
    branch: `agents/${stream}`,
    stream,
    priority: 'normal',
    changedFiles: ['scripts/x.mts'],
    touchesKernel: false,
    mergedAt: '2026-12-20T00:00:00.000Z',
  })

const PRELOAD = `
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
const rename = fs.renameSync
let injected = false
fs.renameSync = (from, to) => {
  rename(from, to)
  if (!injected && String(to).endsWith('postland-cursor.json')) {
    injected = true
    fs.appendFileSync(process.env.MIDRUN_EVENTS, process.env.MIDRUN_LINE + '\\n')
  }
}
syncBuiltinESMExports()
`

function hook(dir: string, args: readonly string[], env: NodeJS.ProcessEnv = {}, preload = false) {
  const r = spawnSync(
    process.execPath,
    [
      ...(preload ? ['--import', join(dir, 'preload.mjs')] : []),
      SCRIPT,
      ...args,
      '--events',
      join(dir, 'main-landings.jsonl'),
      '--cache-dir',
      join(dir, 'cache'),
      '--backlog-file',
      join(dir, 'backlog.jsonl'),
      '--json',
    ],
    { encoding: 'utf8', env: { ...process.env, ...env } },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as {
    scanned: number
    landed: { stream: string }[]
    groupsCompleted: { group: string }[]
  }
}

test('--once processes a landing that arrives while it holds the claim', t => {
  const dir = mkdtempSync(join(tmpdir(), 'postland-midrun-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'preload.mjs'), PRELOAD)
  for (const stream of ['s-a', 's-b']) {
    hook(dir, ['--register', JSON.stringify({ stream, handoffGroup: 'g1', handoffGroupTotal: 2 })])
  }
  writeFileSync(join(dir, 'main-landings.jsonl'), `${landing('s-a', 'a'.repeat(40))}\n`)
  const env = {
    MIDRUN_EVENTS: join(dir, 'main-landings.jsonl'),
    MIDRUN_LINE: landing('s-b', 'b'.repeat(40)),
  }
  const s = hook(dir, ['--once'], env, true)
  assert.equal(s.scanned, 2)
  assert.deepEqual(
    s.landed.map(r => r.stream),
    ['s-a', 's-b'],
  )
  assert.deepEqual(
    s.groupsCompleted.map(g => g.group),
    ['g1'],
  )
  const cursor = JSON.parse(readFileSync(join(dir, 'cache', 'postland-cursor.json'), 'utf8')) as {
    sha: string
  }
  assert.equal(cursor.sha, 'b'.repeat(40))
  // Negative control: a rerun with nothing new scans nothing and fires nothing.
  const again = hook(dir, ['--once'])
  assert.equal(again.scanned, 0)
  assert.equal(again.landed.length, 0)
})
