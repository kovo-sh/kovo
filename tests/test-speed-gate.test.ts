/**
 * test-speed-gate.mts: `$0` diff-gate for the daily merge-gate & test-speed audit.
 * Real-process only: every case spawns the actual script against its own temp git repo (with a local bare `origin`),
 * temp ledger, temp merge logs and temp red lock; nothing touches ~/.config.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'test-speed-gate.mts',
)
const TIMINGS = 'scripts/fast-test-timings.json'

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'test-speed-gate-'))
  tmpRoots.push(dir)
  const repo = join(dir, 'repo')
  const origin = join(dir, 'origin.git')
  const state = join(dir, 'state')
  const logs = join(state, 'merge-logs')
  mkdirSync(repo)
  mkdirSync(logs, { recursive: true })
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
  Object.assign(env, {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'Gate Test',
    GIT_AUTHOR_EMAIL: 'gate@test.invalid',
    GIT_COMMITTER_NAME: 'Gate Test',
    GIT_COMMITTER_EMAIL: 'gate@test.invalid',
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '--bare', '-b', 'main', origin)
  git('init', '-q', '-b', 'main')
  git('remote', 'add', 'origin', origin)
  let n = 0
  /** Write files (string = contents, object = timings map), commit, push to origin/main. */
  const land = (files: Record<string, string | Record<string, number>>) => {
    n += 1
    for (const [file, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      const text = typeof body === 'string' ? body : JSON.stringify({ version: 1, files: body })
      writeFileSync(join(repo, file), `${text}\n`)
    }
    git('add', '-A')
    git('commit', '-q', '-m', `change ${n}`)
    git('push', '-q', 'origin', 'main')
    return git('rev-parse', 'HEAD')
  }
  const gateLog = (name: string, phases: string, ageMs = 0) => {
    const p = join(logs, `merge-batch-${name}.log`)
    writeFileSync(p, `merge noise\nGATE_TIMING phases=${phases} selected=3/9 shards=1000\nPASS\n`)
    const t = (Date.now() - ageMs) / 1000
    utimesSync(p, t, t)
  }
  const ledger = join(state, 'test-speed-audit-ledger.json')
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [SCRIPT, '--json', '--repo', repo, ...args], {
      encoding: 'utf8',
      env,
    })
    return { status: r.status, stderr: r.stderr, json: r.stdout ? JSON.parse(r.stdout) : null }
  }
  const gate = (...args: string[]) => {
    const r = run(...args)
    assert.equal(r.status, 0, r.stderr)
    return r.json
  }
  const base = { 'tests/a.test.ts': 1000, 'tests/b.test.ts': 4000 }
  const seed = () => land({ [TIMINGS]: base, 'tests/a.test.ts': 'it("a", () => {})' })
  return { dir, state, git, land, gateLog, ledger, run, gate, base, seed }
}

describe('test-speed diff gate (real process)', { concurrency: true }, () => {
  it('yields on main-red.lock before reading the ledger', () => {
    const s = sandbox()
    s.seed()
    writeFileSync(join(s.state, 'main-red.lock'), 'verify red\n')
    writeFileSync(s.ledger, '{corrupt')
    assert.deepEqual(s.gate(), { action: 'YIELD_RED_MAIN' })
  })

  it('reports NO_LEDGER (exit 2), and exits 2 on a corrupt ledger without overwriting it', () => {
    const s = sandbox()
    s.seed()
    const none = s.run()
    assert.equal(none.status, 2)
    assert.equal(none.json.action, 'NO_LEDGER')
    writeFileSync(s.ledger, '{corrupt')
    const bad = s.run()
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /corrupt ledger/)
    assert.equal(readFileSync(s.ledger, 'utf8'), '{corrupt')
    for (const shape of ['null', '{"lastAuditedSha":"abc","timings":{}}']) {
      writeFileSync(s.ledger, shape)
      assert.equal(s.run().status, 2, shape)
    }
    assert.equal(s.run('--init', 'nope').status, 1)
  })

  it('--init then an unchanged head is GREEN; --mark-audited advances the sha', () => {
    const s = sandbox()
    const first = s.seed()
    s.gateLog('old', 'fast-behavioral-suites:100.0')
    const init = s.gate('--init', 'HEAD')
    assert.deepEqual(init, { action: 'INIT', lastAuditedSha: first, files: 2, gateLogs: 1 })
    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.deepEqual(ledger.timings, s.base)
    assert.deepEqual(ledger.gate, { logs: 1, medians: { 'fast-behavioral-suites': 100 } })

    const green = s.gate()
    assert.equal(green.action, 'GREEN')
    assert.equal(green.headSha, first)
    assert.equal(green.lastAuditedSha, first)
    assert.equal(green.changedGateScopeFiles, 0)
    assert.deepEqual(green.gateLogs, { audited: 1, last24h: 1 })

    // A non-test change with fast timings stays GREEN but is diffed against the advanced sha.
    const second = s.land({
      'src/x.ts': 'export const x = 1',
      'tests/a.test.ts': 'it("a2", () => {})',
    })
    const stillGreen = s.gate()
    assert.equal(stillGreen.action, 'GREEN')
    assert.equal(stillGreen.changedGateScopeFiles, 1)
    const marked = s.gate('--mark-audited', 'HEAD')
    assert.equal(marked.action, 'MARKED_AUDITED')
    assert.equal(marked.lastAuditedSha, second)
    assert.equal(s.gate().lastAuditedSha, second)
  })

  it('an added slow test file and a grown existing test give RUN_AUDIT', () => {
    const s = sandbox()
    s.seed()
    s.gate('--init', 'HEAD')
    s.land({ [TIMINGS]: { ...s.base, 'tests/b.test.ts': 6500, 'tests/slow.test.ts': 7000 } })
    const out = s.gate()
    assert.equal(out.action, 'RUN_AUDIT')
    assert.deepEqual(out.newSlowTests, [{ file: 'tests/slow.test.ts', ms: 7000 }])
    assert.deepEqual(out.grownTests, [{ file: 'tests/b.test.ts', was: 4000, ms: 6500 }])
    assert.deepEqual(out.addedSleepFiles, [])
    // Below the 2 s growth floor stays GREEN.
    s.gate('--mark-audited', 'HEAD')
    s.land({ [TIMINGS]: { ...s.base, 'tests/b.test.ts': 8000, 'tests/slow.test.ts': 7000 } })
    assert.equal(s.gate().action, 'GREEN')
  })

  it('added real-clock sleeps and node-script spawns in changed test files give RUN_AUDIT', () => {
    const s = sandbox()
    s.seed()
    s.gate('--init', 'HEAD')
    const sleepLine = `await ${'delay'}(500)`
    const spawnLine = `${'spawnSync'}(process.execPath, ['scripts/x.mts'])`
    s.land({
      'tests/a.test.ts': `it("a", async () => {\n  ${sleepLine}\n})`,
      'tests/c.test.ts': spawnLine,
      'src/not-a-test.ts': sleepLine,
    })
    const out = s.gate()
    assert.equal(out.action, 'RUN_AUDIT')
    assert.deepEqual(out.addedSleepFiles, ['tests/a.test.ts'])
    assert.deepEqual(out.addedSpawnFiles, ['tests/c.test.ts'])
    assert.deepEqual(out.newSlowTests, [])
  })

  it('a grown merge-gate phase median gives RUN_AUDIT; logs older than 24 h are ignored', () => {
    const s = sandbox()
    s.seed()
    s.gateLog('old', 'fast-behavioral-suites:100.0,lint:20.0')
    s.gate('--init', 'HEAD')
    s.gateLog('old', 'fast-behavioral-suites:100.0,lint:20.0', 2 * 24 * 3600 * 1000)
    s.gateLog('new', 'fast-behavioral-suites:130.0,lint:23.0')
    const out = s.gate()
    assert.equal(out.action, 'RUN_AUDIT')
    assert.deepEqual(out.gatePhaseRegressions, [
      { phase: 'fast-behavioral-suites', was: 100, now: 130 },
    ])
    assert.deepEqual(out.gateLogs, { audited: 1, last24h: 1 })
  })
})
