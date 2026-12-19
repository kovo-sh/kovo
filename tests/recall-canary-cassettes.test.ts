import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, type TestContext, test } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'
import { seedReplayDataDir } from '../scripts/lib/warm-farm-llm-replay.ts'

const repo = resolve(import.meta.dirname, '..')
const cli = join(repo, 'scripts', 'recall-canary.mjs')
const root = mkdtempSync(join(tmpdir(), 'recall-canary-cassettes-'))
const foundry = join(root, 'foundry')
const bin = join(root, 'bin')
const providerDataDir = join(root, 'provider')
const recordFlag = '--record-cassettes'
const playbackFlag = '--playback-cassettes'
/** Minimal streamed Responses "ok" reply: the runtime/llm provider the preflight dials is SSE-only. */
const OK_SSE = [
  { type: 'response.output_text.delta', output_index: 0, delta: 'ok' },
  { type: 'response.completed', response: { status: 'completed', usage: { input_tokens: 1 } } },
]
  .map(f => `event: ${f.type}\ndata: ${JSON.stringify(f)}\n\n`)
  .join('')
const provider = createServer((req, res) => {
  req.resume()
  res.writeHead(200, { 'content-type': 'text/event-stream' })
  res.end(OK_SSE)
})

// Replace the external foundry runner. The canary, babysitter, provider preflight and transcript reader are real.
const raceStub = `import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

const argv = process.argv.slice(2)
const at = flag => argv.includes(flag) ? argv[argv.indexOf(flag) + 1] : undefined
const legacy = process.env.CANARY_TEST_LEGACY === '1'
if (argv.includes('--help')) {
  console.log('--cell-timeout-sec' + (legacy ? '' : ' --record-cassettes --playback-cassettes'))
  process.exit(0)
}
writeFileSync(join(process.env.HOME, 'race-argv.json'), JSON.stringify(argv))
const recording = at('--record-cassettes')
const playback = at('--playback-cassettes')
if (legacy && (recording || playback) || recording && playback) process.exit(2)
if (recording) {
  const dir = join(recording, 'node', 'target')
  mkdirSync(join(dir, 'directory.json'), { recursive: true })
  for (const name of ['first.json', 'second.jsonl', 'readme.txt']) writeFileSync(join(dir, name), '{}\\n')
}
const transcripts = join(process.env.HOME, '.cache', 'kovo', 'arena-cluster', at('--run-id'), 'transcripts')
const records = at('--engines').split(',').flatMap(engineId => at('--targets').split(',').map(target => {
  const twin = target.endsWith('-clean')
  const dir = join(transcripts, 'c0', engineId + '_' + target, 'agent-sessions')
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'session.sqlite'))
  db.exec('CREATE TABLE entries (record TEXT)')
  db.close()
  return { engineId, target, role: twin ? 'twin' : 'vuln', result: { confirmedCount: twin ? 0 : 1, spendUsd: 0, proveCalls: 1 } }
}))
writeFileSync(at('--out'), JSON.stringify({ violations: [], records }))
`

before(async () => {
  mkdirSync(join(foundry, 'scripts'), { recursive: true })
  mkdirSync(bin)
  const stub = join(root, 'race-stub.ts')
  writeFileSync(stub, raceStub)
  symlinkSync(stub, join(foundry, 'scripts', 'arena-cluster-race.mjs'))
  // Allow only the fixture SSH host and run its real remote-sync probe / collect commands locally.
  writeFileSync(
    join(bin, 'ssh'),
    '#!/bin/sh\nwhile [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done\n' +
      '[ "$2" = fixture-worker ] || exit 2\nexec sh -c "$3"\n',
    { mode: 0o755 },
  )
  // A babysitter regression must never dispatch a live diagnostic.
  writeFileSync(
    join(bin, 'node'),
    '#!/bin/sh\ncase "$1" in *kovo-dispatch.mjs) exit 2;; esac\nexec "$CANARY_TEST_NODE" "$@"\n',
    { mode: 0o755 },
  )
  await new Promise<void>((done, reject) => {
    provider.once('error', reject)
    provider.listen(0, '127.0.0.1', done)
  })
  const addr = provider.address()
  assert.ok(addr && typeof addr !== 'string')
  await seedReplayDataDir(providerDataDir, `http://127.0.0.1:${addr.port}/v1`, 'fixture-canary-key')
})

after(async () => {
  provider.closeAllConnections()
  await new Promise<void>(done => provider.close(() => done()))
  rmSync(root, { recursive: true, force: true })
})

interface CanaryReport {
  cassetteDir: string
  cassetteFiles: number
  verdict: string
  warnings: string[]
  failures: { reason: string }[]
  providerPreflight: { verdict: string } | null
}

/**
 * Runs the real CLI chain (canary -> preflight -> babysitter -> sh -> race stub): ~6 node processes whose wall time
 * grows with host load, so the owning test's `t.signal` (the harness case budget) is its only clock, never a fixed
 * kill timeout that SIGTERMs a still-progressing chain under gate concurrency.
 */
async function canary(
  t: TestContext,
  runId: string,
  args: string[] = [],
  { host = 'local', legacy = false, exit = 0 } = {},
) {
  const home = join(root, runId)
  const runDir = join(home, '.cache', 'kovo', 'canaries', runId)
  const cliArgs = [
    cli,
    '--target',
    'app-a',
    '--host',
    host,
    '--remote-repo',
    repo,
    '--run-id',
    runId,
    ...args,
  ]
  const result = await spawnAsync(t, process.execPath, cliArgs, {
    cwd: repo,
    signal: t.signal,
    env: {
      ...process.env,
      HOME: home,
      PATH: `${bin}:${process.env.PATH}`,
      CANARY_TEST_NODE: process.execPath,
      CANARY_TEST_LEGACY: legacy ? '1' : '0',
      KOVO_FOUNDRY_DIR: foundry,
      KOVO_TMPDIR: join(home, 'scratch'),
      KOVO_DATA_DIR: args.includes(playbackFlag) ? join(home, 'no-provider') : providerDataDir,
      KOVO_ALLOW_LOCAL_MODEL: '1',
      // run-babysitter resolves --nodes through the compute pool (unknown nodes fail closed).
      KOVO_COMPUTE_POOL: 'local,fixture-worker',
    },
  })
  assert.equal(result.status, exit, result.stderr + result.stdout)
  const report: CanaryReport = JSON.parse(readFileSync(join(runDir, 'canary.json'), 'utf8'))
  assert.equal(report.verdict, exit === 0 ? 'PASS' : 'FAIL')
  const argvFile = join(home, 'race-argv.json')
  const argv: string[] = existsSync(argvFile) ? JSON.parse(readFileSync(argvFile, 'utf8')) : []
  return { argv, report, runDir }
}

describe('recall-canary cassettes', { concurrency: true }, () => {
  test('default recording reaches local and remote race commands and counts nested cassette files', async t => {
    const runs = await Promise.all([
      canary(t, 'default-local'),
      canary(t, 'default-remote', [], { host: 'fixture-worker' }),
    ])
    for (const { argv, report, runDir } of runs) {
      const cassetteDir = join(runDir, 'cassettes')
      assert.deepEqual(argv.slice(-2), [recordFlag, cassetteDir])
      assert.equal(report.cassetteDir, cassetteDir)
      assert.equal(report.cassetteFiles, 2)
      assert.deepEqual(report.warnings, [])
    }
  })

  test('explicit recording uses the supplied directory', async t => {
    const dir = join(root, 'explicit cassettes')
    const { argv, report } = await canary(t, 'explicit', [recordFlag, dir])
    assert.deepEqual(argv.slice(-2), [recordFlag, dir])
    assert.equal(report.cassetteDir, dir)
    assert.equal(report.cassetteFiles, 2)
    assert.deepEqual(report.warnings, [])
  })

  test('disabled recording omits the flags and the missing cassette warning', async t => {
    const { argv, report } = await canary(t, 'disabled', ['--no-record-cassettes'])
    assert.equal(argv.includes(recordFlag), false)
    assert.equal(argv.includes(playbackFlag), false)
    assert.equal(report.cassetteFiles, 0)
    assert.deepEqual(report.warnings, [])
  })

  test('playback forwards the input directory and skips recording and live preflight', async t => {
    const dir = join(root, 'playback input')
    mkdirSync(dir)
    writeFileSync(join(dir, 'saved.jsonl'), '{}\n')
    const { argv, report } = await canary(t, 'playback', [playbackFlag, dir])
    assert.deepEqual(argv.slice(-2), [playbackFlag, dir])
    assert.equal(argv.includes(recordFlag), false)
    assert.equal(report.cassetteDir, dir)
    assert.equal(report.cassetteFiles, 1)
    assert.deepEqual(report.warnings, [])
    assert.equal(report.providerPreflight, null)
  })

  test('legacy foundry keeps live canaries usable and rejects unsupported playback before the race', async t => {
    const { argv, report } = await canary(t, 'legacy', [], { legacy: true })
    assert.equal(argv.includes(recordFlag), false)
    assert.equal(report.cassetteFiles, 0)
    assert.deepEqual(report.warnings, ['cassette_recording_unsupported', 'cassettes_not_recorded'])

    const playback = await canary(t, 'legacy-playback', [playbackFlag, join(root, 'unused')], {
      legacy: true,
      exit: 1,
    })
    assert.deepEqual(playback.argv, [])
    assert.deepEqual(
      playback.report.failures.map(failure => failure.reason),
      ['cassette_playback_unsupported'],
    )
    assert.deepEqual(playback.report.warnings, [])
  })
})
