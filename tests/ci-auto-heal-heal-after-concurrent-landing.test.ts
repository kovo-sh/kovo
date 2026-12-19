/**
 * ci-auto-heal acts only on heal inputs read under the single-healer lock.
 *
 * Failure class: `run`, the run's `attempts` and the `consecutive` counter were snapshotted before `acquirePidLock`
 * and never reloaded, so a tick that won the lock right after a concurrent healer released it re-dispatched a heal
 * for a run that healer had already landed (and re-stamped the main-red.lock it had cleared), ignored attempts it had
 * spent, and healed a run whose CI verdict had moved on. The tick now commits, reloads and re-lists after the lock.
 * The concurrent healer is simulated at the pre-lock re-list (`gh run list` call #2), through the shared state writer.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const mod = (await import(pathToFileURL(SCRIPT).href)) as Rec
const healState = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'ci-heal-state.mts')).href
)) as Rec

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))

const HEAD = 'c'.repeat(40)
const JOBS = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z   ' +
  'FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1\n' +
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z       ' +
  'AssertionError: expected 1 to equal 2'
const failed = {
  databaseId: 900,
  headSha: HEAD,
  status: 'completed',
  conclusion: 'failure',
  attempt: 1,
}
const RUNS = [
  { ...failed, createdAt: '2026-12-04T10:00:00Z', url: 'https://example.invalid/runs/900' },
]
/** The same run re-run (attempt 2) and still in flight: the attempt-1 failure is no longer the verdict. */
const RERUN = [{ ...RUNS[0], status: 'in_progress', conclusion: '', attempt: 2 }]

const landed = (s: Rec) => {
  s.consecutive += 1
  s.runs['900'] = {
    headSha: HEAD,
    firstSeenAt: '2026-12-04T00:00:00Z',
    rerunCount: 0,
    attempts: [{ n: 1, at: '2026-12-04T00:00:01Z', stream: 'ci-heal-900', outcome: 'merged' }],
  }
}
const exhausted = (s: Rec) => {
  s.consecutive = 2
  s.runs['900'] = {
    headSha: HEAD,
    firstSeenAt: '2026-12-04T00:00:00Z',
    rerunCount: 0,
    attempts: [1, 2].map(n => ({
      n,
      at: `2026-12-04T00:00:0${n}Z`,
      stream: 'ci-heal-900',
      outcome: 'merge_rejected',
    })),
  }
}

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-concurrent-landing-'))
  roots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [], entries: [] }),
  )
  const state = join(dir, 'state')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  return {
    dir,
    root,
    state,
    env,
    lockFile: join(state, 'main-red.lock'),
    stateFile: join(state, 'ci-heal-state.json'),
  }
}

/** One in-process --heal tick; `concurrent` mutates the state file at the pre-lock re-list; later lists show `post`. */
function healTick(concurrent: ((s: Rec) => void) | null, post: Rec[] = RUNS) {
  const sb = sandbox()
  const paths = { stateDir: sb.state, stateFile: sb.stateFile }
  let lists = 0
  const dispatches: string[][] = []
  const exec = (cmd: string, args: string[]) => {
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (cmd === 'gh' && args[1] === 'list') {
      lists += 1
      if (lists === 2 && concurrent) healState.updateHealState(paths, concurrent)
      return ok(JSON.stringify(lists <= 2 ? RUNS : post))
    }
    if (cmd === 'gh' && args[1] === 'view')
      return ok(args.includes('--json') ? JSON.stringify(JOBS) : LOG)
    if (cmd === 'git' && args.includes('rev-parse')) return ok(`${HEAD}\n`)
    if (cmd === 'node') dispatches.push(args)
    return ok()
  }
  const out: string[] = []
  const code = mod.main(['--heal', '--json', '--root', sb.root], {
    exec,
    env: sb.env,
    stderr: () => {},
    now: () => '2026-12-04T00:00:00Z',
    stdout: (s: string) => out.push(s),
  })
  const json = JSON.parse(out.join('').trim().split('\n').pop()!)
  return { code, json, dispatches, lists, sb }
}

describe('ci-auto-heal reloads heal inputs after taking the single-healer lock', () => {
  it('a heal a concurrent healer landed is never re-dispatched, and the re-stamped run lock is retired', () => {
    const r = healTick(landed)
    assert.equal(r.json.status, 'NOOP_HEAL_LANDED', JSON.stringify(r.json))
    assert.equal(r.code, 0)
    assert.deepEqual(r.dispatches, [], 'no duplicate heal worker for a landed run')
    assert.equal(r.json.lockCleared, true)
    assert.equal(
      existsSync(r.sb.lockFile),
      false,
      'the landed heal cleared main-red.lock; this tick must not leave it',
    )
    const disk = JSON.parse(readFileSync(r.sb.stateFile, 'utf8'))
    assert.deepEqual(
      disk.runs['900'].attempts.map((a: Rec) => a.outcome),
      ['merged'],
    )
  })

  it('attempts a concurrent healer spent are honoured: no third attempt, only the one owned fix job', () => {
    const r = healTick(exhausted)
    const streams = r.dispatches.map(a => a[a.indexOf('--stream') + 1])
    assert.deepEqual(streams, ['ci-heal-900-owned'])
    assert.equal(r.json.status, 'HEALED', JSON.stringify(r.json))
    assert.equal(r.json.attempt, 'owned')
    const disk = JSON.parse(readFileSync(r.sb.stateFile, 'utf8'))
    assert.equal(disk.consecutive, 2, 'the owned fix is not an attempt')
    assert.equal(disk.runs['900'].attempts.length, 2)
    assert.equal(disk.runs['900'].ownedFix.status, 'merged')
  })

  it('a run whose verdict moved on (re-run in flight) is not healed off the stale listing', () => {
    const r = healTick(null, RERUN)
    assert.equal(r.json.status, 'NOOP_STALE_HEAL_INPUT', JSON.stringify(r.json))
    assert.deepEqual(r.json.current, { runId: '900', headSha: HEAD, state: 'IN_PROGRESS' })
    assert.deepEqual(r.dispatches, [])
  })

  it('an unlistable fresh state fails closed (no dispatch on unknown inputs)', () => {
    const sb = sandbox()
    let lists = 0
    let dispatched = 0
    const exec = (cmd: string, args: string[]) => {
      const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
      if (cmd === 'gh' && args[1] === 'list') {
        lists += 1
        return lists <= 2 ? ok(JSON.stringify(RUNS)) : { code: 1, stdout: '', stderr: 'gh down' }
      }
      if (cmd === 'gh' && args[1] === 'view')
        return ok(args.includes('--json') ? JSON.stringify(JOBS) : LOG)
      if (cmd === 'node') dispatched += 1
      return ok()
    }
    const out: string[] = []
    mod.main(['--heal', '--json', '--root', sb.root], {
      exec,
      env: sb.env,
      stderr: () => {},
      stdout: (s: string) => out.push(s),
    })
    const json = JSON.parse(out.join('').trim().split('\n').pop()!)
    assert.equal(json.status, 'ERROR')
    assert.equal(json.reason, 'gh_run_list_failed')
    assert.equal(dispatched, 0)
    assert.equal(existsSync(join(sb.state, 'ci-heal.pid')), false, 'single-healer lock released')
  })

  it('unchanged fresh inputs still heal (one dispatch on the reloaded attempt counter)', () => {
    const r = healTick(null)
    assert.equal(r.json.status, 'HEALED', JSON.stringify(r.json))
    assert.equal(r.json.attempt, 1)
    assert.equal(r.dispatches.length, 1)
    assert.equal(r.lists, 3, 'entry, pre-lock re-list, post-lock re-list')
  })
})

describe('real process: ci-auto-heal.mjs --heal after a concurrent landing', () => {
  it('the CLI noops on the landed heal and never spawns a heal dispatch', () => {
    const sb = sandbox()
    const shims = join(sb.dir, 'bin')
    mkdirSync(shims)
    const counter = join(sb.dir, 'lists')
    const dispatchLog = join(sb.dir, 'dispatch.log')
    const landedState = { version: 1, consecutive: 0, runs: {}, lastGreen: null }
    landed(landedState)
    const gh = join(shims, 'gh')
    writeFileSync(
      gh,
      [
        `#!${process.execPath}`,
        "const fs = require('node:fs')",
        `const replies = ${JSON.stringify({ list: JSON.stringify(RUNS), jobs: JSON.stringify(JOBS), '--log-failed': LOG })}`,
        "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
        'if (key === "list") {',
        `  const n = (fs.existsSync(${JSON.stringify(counter)}) ? Number(fs.readFileSync(${JSON.stringify(counter)}, 'utf8')) : 0) + 1`,
        `  fs.writeFileSync(${JSON.stringify(counter)}, String(n))`,
        `  if (n === 2) fs.writeFileSync(${JSON.stringify(sb.stateFile)}, ${JSON.stringify(JSON.stringify(landedState))})`,
        '}',
        'process.stdout.write(replies[key])',
      ].join('\n'),
      { mode: 0o755 },
    )
    // `node` on PATH is the heal dispatcher entry: a shim that records any spawn and fails it.
    writeFileSync(
      join(shims, 'node'),
      `#!/bin/sh\necho "$@" >> ${JSON.stringify(dispatchLog)}\nexit 1\n`,
      { mode: 0o755 },
    )
    const env = { ...process.env, ...sb.env, KOVO_GH_BIN: gh, PATH: `${shims}:${process.env.PATH}` }
    const res = spawnSync(process.execPath, [SCRIPT, '--root', sb.root, '--heal', '--json'], {
      env,
      encoding: 'utf8',
      timeout: 4_000,
    })
    assert.equal(res.status, 0, res.error?.message ?? res.stderr)
    const json = JSON.parse(res.stdout.trim().split('\n').pop()!)
    assert.equal(json.status, 'NOOP_HEAL_LANDED', res.stdout)
    assert.equal(existsSync(dispatchLog), false, 'no heal dispatch spawned')
    assert.equal(existsSync(sb.lockFile), false)
    assert.match(
      readFileSync(join(sb.state, 'ci-heal-log.jsonl'), 'utf8'),
      /"type":"heal_landed_concurrently"/,
    )
  })
})
