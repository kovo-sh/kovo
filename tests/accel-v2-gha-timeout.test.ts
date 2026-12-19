// Hermetic: GHA gets 2x test timeouts (run-fast-tests), and a GHA-only timeout whose test files pass
// locally never red-locks main (ci-auto-heal LOCAL_GREEN_CI_TIMEOUT + merge-stream ci_check). No real
// gh / network; local test re-runs go through an injected exec or a fake `npx` on PATH.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Fn = (...a: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const heal = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as Record<string, any>

const HEAD = 'd'.repeat(40)
/** A timed-out file's local re-run: `npx tsx --test <file>` behind the pinned-node `bash -c` selector. */
const isLocalRun = (cmd: string, args: string[]) => cmd === 'bash' && args.includes('npx')
const RUN_ID = 931
const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  tmpRoots.push(d)
  return d
}

const STEP = 'fast-tests (3)\tRun fast hermetic unit suites\t2026-12-05T10:01:00.000Z '
const logOf = (...msgs: string[]) => msgs.map(m => `${STEP}${m}`).join('\n')
const caseTimeoutLog = logOf(
  'Failing test files (unlisted failures):',
  '  FAIL tests/widget.test.ts (1 unlisted / 4 cases, 50210ms) — widget renders — test timed out after 50000ms',
  '    - [unlisted] widget renders (tests/widget.test.ts:12:3)',
  '      test timed out after 50000ms',
  'run-fast-tests: FAIL',
  '##[error]Process completed with exit code 1.',
)
const timeoutJobs = {
  jobs: [
    {
      name: 'fast-tests (3)',
      conclusion: 'failure',
      steps: [
        { name: 'Set up job', conclusion: 'success' },
        { name: 'Run fast hermetic unit suites', conclusion: 'failure' },
      ],
    },
  ],
}

describe('run-fast-tests: GHA gets 2x test timeouts', () => {
  // --print-timeouts is a read-only query: it must never walk / evict the shared compile cache (a du + find|sort over
  // ~10^5 entries that, under gate I/O contention, pushed this file past its 55s budget). A private cache holding one
  // 8-hex entry over a 0-MB cap is evicted by any prune, so a regression fails here at once instead of flaking.
  const budgets = (env: Record<string, string | undefined>) => {
    const cacheDir = tmp('gha-timeout-cc-')
    const canary = join(cacheDir, 'deadbeef')
    writeFileSync(canary, 'x'.repeat(4096))
    const childEnv: Record<string, string | undefined> = {
      ...process.env,
      CI: undefined,
      GITHUB_ACTIONS: undefined,
      KOVO_FAST_TEST_COMPILE_CACHE: cacheDir,
      KOVO_FAST_TEST_COMPILE_CACHE_MAX_MB: '0',
      ...env,
    }
    for (const k of Object.keys(childEnv)) if (childEnv[k] === undefined) delete childEnv[k]
    const r = spawnSync(
      'bash',
      [join(REPO_ROOT, 'scripts', 'run-fast-tests.sh'), '--print-timeouts'],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: childEnv as NodeJS.ProcessEnv,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.ok(existsSync(canary), `--print-timeouts pruned the compile cache: ${r.stderr}`)
    return JSON.parse(r.stdout.split('\n').find(l => l.startsWith('{'))!)
  }

  it('CI=true or GITHUB_ACTIONS=true doubles per-case (25000 -> 50000) and per-file (55 -> 110s) timeouts', () => {
    for (const env of [{ CI: 'true' }, { GITHUB_ACTIONS: 'true' }]) {
      const b = budgets(env)
      assert.equal(b.isCi, true)
      assert.equal(b.caseTimeoutMs, 50_000)
      assert.equal(b.fileTimeoutMs, 110_000)
      assert.equal(b.uiCaseTimeoutMs, 360_000)
      assert.equal(b.batchTimeoutCapMs, 360_000)
    }
  })
})

function scenario({ localCode = 0 }: { localCode?: number } = {}) {
  const dir = tmp('gha-timeout-heal-')
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(join(root, 'tests', 'widget.test.ts'), '')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  const lockFile = join(dir, 'state', 'main-red.lock')
  const stateFile = join(dir, 'state', 'ci-heal-state.json')
  const run = {
    databaseId: RUN_ID,
    headSha: HEAD,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-05T10:00:00Z',
    url: '',
    attempt: 1,
  }
  const calls: Array<{ cmd: string; args: string[]; opts?: any }> = []
  const exec = (cmd: string, args: string[], opts?: any) => {
    calls.push({ cmd, args, opts })
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (cmd === 'gh' && args[1] === 'list') return ok(JSON.stringify([run]))
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json'))
      return ok(JSON.stringify(timeoutJobs))
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--log-failed'))
      return ok(caseTimeoutLog)
    if (cmd === 'git' && args.includes('rev-parse') && args.includes('HEAD')) return ok(`${HEAD}\n`)
    if (cmd === 'git' && args.includes('merge-base')) return ok()
    // The node:test summary a real `npx tsx --test <file>` (run on the pinned node) prints: exit 0 is green only
    // with >= 1 passing case.
    if (isLocalRun(cmd, args))
      return { code: localCode, stdout: 'ℹ tests 1\nℹ pass 1\n', stderr: '' }
    return ok()
  }
  const go = (argv: string[]) => {
    const out: string[] = []
    const code = heal.main([...argv, '--json', '--root', root], {
      exec: exec as Fn,
      env,
      now: () => '2026-12-05T00:00:00Z',
      stdout: (s: string) => out.push(s),
    })
    return { code, json: JSON.parse(out.join('').trim().split('\n').pop()!) }
  }
  const state = () => JSON.parse(readFileSync(stateFile, 'utf8')).runs[String(RUN_ID)]
  const reruns = () => calls.filter(c => c.cmd === 'gh' && c.args[1] === 'rerun')
  const localRuns = () => calls.filter(c => isLocalRun(c.cmd, c.args))
  return { calls, go, lockFile, state, reruns, localRuns }
}

describe('ci-auto-heal: GHA-only timeouts that pass locally never lock main', () => {
  it('attempt 1: timed-out file passes locally -> LOCAL_GREEN_CI_TIMEOUT, rerun --failed, no lock, exit 0', () => {
    const s = scenario()
    const r = s.go(['--heal'])
    assert.equal(r.code, 0)
    assert.equal(r.json.status, 'LOCAL_GREEN_CI_TIMEOUT')
    assert.equal(r.json.runId, String(RUN_ID))
    assert.equal(r.json.headSha, HEAD)
    assert.deepEqual(r.json.localVerifiedFiles, ['tests/widget.test.ts'])
    assert.equal(r.json.rerunQueued, true)
    assert.equal(existsSync(s.lockFile), false)
    const [local] = s.localRuns()
    assert.deepEqual(local.args, [
      '-c',
      '. "$1" && prefer_mise_node && shift && exec "$@"',
      'ci-heal-pinned-node',
      join(REPO_ROOT, 'scripts', 'lib', 'prefer-mise-node.sh'),
      ...['npx', 'tsx', '--test', '--test-timeout=25000', 'tests/widget.test.ts'],
    ])
    assert.equal(local.opts.timeout, 55_000, 'local re-run keeps the fast 55s file budget')
    assert.equal(s.reruns().length, 1)
    assert.ok(
      s.reruns()[0].args.includes('--failed') && s.reruns()[0].args.includes(String(RUN_ID)),
    )
    assert.ok(!s.calls.some(c => c.cmd === 'node'), 'no Opus heal dispatch')
    assert.equal(s.state().classification.status, 'LOCAL_GREEN_CI_TIMEOUT')
    assert.equal(s.state().classification.runAttempt, 1)
  })

  it('locks main when the timed-out file also fails / times out locally', () => {
    const s = scenario({ localCode: 1 })
    const r = s.go(['--check'])
    assert.equal(r.code, 1)
    assert.equal(r.json.status, 'FAILED')
    assert.ok(readFileSync(s.lockFile, 'utf8').includes(`run #${RUN_ID}`))
    assert.equal(s.state().classification.status, 'LOCAL_RED_CI_TIMEOUT')
    const dry = scenario({ localCode: 1 }).go(['--heal', '--dry-run'])
    assert.equal(
      dry.json.status,
      'HEAL_OPUS',
      'a locally reproduced timeout heals like any real failure',
    )
  })
})

describe('merge-stream.sh ci_check: LOCAL_GREEN_CI_TIMEOUT never stamps main-red.lock', () => {
  function mergeStream(opts: { attempt?: number; classification?: unknown; npxCode?: number }) {
    const dir = tmp('gha-timeout-ms-')
    const repo = join(dir, 'repo')
    const git = (...args: string[]) =>
      spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).stdout.trim()
    mkdirSync(join(repo, 'tests'), { recursive: true })
    writeFileSync(join(repo, 'tests', 'widget.test.ts'), '')
    git('init', '-q', '-b', 'main')
    git('add', '-A')
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '-m', 'base')
    const head = git('rev-parse', 'main')
    const runs = [
      {
        databaseId: RUN_ID,
        headSha: head,
        status: 'completed',
        conclusion: 'failure',
        createdAt: '2026-12-05T10:00:00Z',
        url: '',
        attempt: opts.attempt ?? 1,
      },
    ]
    writeFileSync(join(dir, 'runs.json'), JSON.stringify(runs))
    writeFileSync(join(dir, 'jobs.json'), JSON.stringify(timeoutJobs))
    writeFileSync(join(dir, 'log.txt'), caseTimeoutLog)
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const gh = join(bin, 'fake-gh')
    writeFileSync(
      gh,
      [
        '#!/usr/bin/env bash',
        `case "$*" in *list*) cat '${join(dir, 'runs.json')}';; *--log-failed*) cat '${join(dir, 'log.txt')}';;`,
        `  *jobs*) cat '${join(dir, 'jobs.json')}';; *) exit 0;; esac`,
      ].join('\n'),
    )
    writeFileSync(
      join(bin, 'npx'),
      `#!/usr/bin/env bash\necho "$*" >> '${join(dir, 'npx.calls')}'\nprintf 'ℹ pass 1\\n'\nexit ${opts.npxCode ?? 0}\n`,
    )
    chmodSync(gh, 0o755)
    chmodSync(join(bin, 'npx'), 0o755)
    const stateDir = join(dir, 'state')
    mkdirSync(stateDir)
    if (opts.classification) {
      writeFileSync(
        join(stateDir, 'ci-heal-state.json'),
        JSON.stringify({
          version: 1,
          consecutive: 0,
          runs: { [RUN_ID]: { classification: opts.classification } },
        }),
      )
    }
    const lockFile = join(stateDir, 'main-red.lock')
    const res = spawnSync(
      'bash',
      [
        join(REPO_ROOT, 'scripts', 'merge-stream.sh'),
        'main',
        '--base',
        'main',
        '--gate-cmd',
        'true',
        '--dry-run',
        '--json',
      ],
      {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH}`,
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_CI_HEAL_STATE_DIR: stateDir,
          KOVO_GH_BIN: gh,
        },
      },
    )
    const status = JSON.parse(res.stdout.trim().split('\n').pop()!).status as string
    const npxCalls = existsSync(join(dir, 'npx.calls'))
      ? readFileSync(join(dir, 'npx.calls'), 'utf8')
      : ''
    return { locked: existsSync(lockFile), status, npxCalls }
  }

  it('unclassified pure timeout: delegates to ci-auto-heal, which re-runs the file locally; green -> no lock', () => {
    const r = mergeStream({})
    assert.match(r.npxCalls, /--test .*tests\/widget\.test\.ts/)
    assert.equal(r.locked, false)
    assert.notEqual(r.status, 'BLOCKED_RED_MAIN')
  })

  it('locks when the timed-out file fails locally or the classification is for another attempt', () => {
    const red = mergeStream({ npxCode: 1 })
    assert.equal(red.locked, true)
    assert.equal(red.status, 'BLOCKED_RED_MAIN')
    const stale = mergeStream({
      attempt: 2,
      classification: { status: 'LOCAL_GREEN_CI_TIMEOUT', runAttempt: 1 },
      npxCode: 1,
    })
    assert.equal(stale.locked, true)
  })
})
