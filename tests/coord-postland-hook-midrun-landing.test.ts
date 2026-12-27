/**
 * Real-process guard: a landing appended while `coord-postland-hook.mts --once` holds its claim (its own hook exited
 * POSTLAND_ONCE_BUSY) is processed by the holder before it exits, instead of waiting for the next unrelated landing.
 * The mid-run append is fault injection at the fs edge: a preload appends the second landing to the bus log the
 * moment the holder first advances its cursor (i.e. after it read the tail).
 *
 * And the bus starts its subscribers whatever a landing's size: the kernel refuses one env string over 128 KiB, so an
 * event that carried 4,000 changed paths once started none of them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'coord-postland-hook.mts')

const BUS = new URL('../scripts/lib/main-landing-bus.mts', import.meta.url).href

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

test('a 5,000-file landing starts its subscribers, matched on its paths', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-landing-bus-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const seen = join(dir, 'env.json')
  const write =
    'const { KOVO_LANDING_SHA: sha, KOVO_LANDING_EVENT_JSON: event } = process.env\n' +
    `require('node:fs').writeFileSync(${JSON.stringify(seen)}, JSON.stringify({ sha, event }))`
  const event = JSON.parse(landing('delete-legacy', 'a'.repeat(40))) as Record<string, unknown>
  const command = [process.execPath, '-e', write]
  // The subscriber is detached: the producer's process waits for its file before it exits.
  const script = `
    import { existsSync } from 'node:fs'
    import { setTimeout as delay } from 'node:timers/promises'
    const { dispatchMainLandingSubscribers } = await import(${JSON.stringify(BUS)})
    const event = ${JSON.stringify(event)}
    event.changedFiles = Array.from({ length: 5000 }, (_, i) => 'tests/parity/corpus/case-' + i + '-fp.json')
    const command = ${JSON.stringify(command)}
    const report = dispatchMainLandingSubscribers(event, {
      subscribers: [
        { id: 'on-path', enabled: true, match: { pathPrefixes: ['tests/parity/'] }, command },
        { id: 'elsewhere', enabled: true, match: { pathPrefixes: ['worker/'] }, command },
      ],
      statePath: ${JSON.stringify(join(dir, 'state.json'))},
    })
    console.log(JSON.stringify(report.outcomes.map(o => [o.id, o.kind])))
    for (let i = 0; i < 200 && !existsSync(${JSON.stringify(seen)}); i += 1) await delay(25)
    await delay(50)`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const outcomes = [
    ['on-path', 'spawned'],
    ['elsewhere', 'no_match'],
  ]
  assert.deepEqual(JSON.parse(r.stdout), outcomes, r.stderr)
  const got = JSON.parse(readFileSync(seen, 'utf8')) as { sha: string; event: string }
  assert.equal(got.sha, event.sha)
  const { changedFiles: _logged, ...rest } = event
  assert.deepEqual(JSON.parse(got.event), rest)
})
