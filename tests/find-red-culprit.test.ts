/**
 * scripts/find-red-culprit.mts end to end: the real command on a small real git history, whose own
 * `scripts/run-fast-tests.sh` is the test runner (`tests/<name>.test.ts` fails on a commit when a file of `src/<name>/` says
 * `broken` there), with a stand-in for `gh`. Which landing is right in general: tests/red-culprit-judge.test.ts.
 *
 * A Docker suite is a real test file that the real suite runner starts (scripts/lib/merge-docker-suite.mts); only `docker`
 * itself is a stand-in. It skips without the variable that the runner must set.
 *
 * Most cases only read the answer, and there the command evaluates its test runs itself (helpers/red-culprit-runs-inside.ts).
 * Each run is a process of its own, as in use, in every case on the pool or about a signal or a killed run, and in one each
 * for exit 0, exit 75 and a Docker suite (`findWithProcesses`).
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
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { readLeaseSnapshot } from '../scripts/lib/pool-leases.mjs'
import { git as poolGit, NODE, OTHER_NODE, sandbox } from './helpers/docker-suite-rig.ts'
import { fakeGh } from './helpers/fake-gh.ts'
import { fakeTool } from './helpers/fake-tool.ts'
import { gitScript } from './helpers/git-script.ts'
import { IDLE_PROBE, probeFixture, SATURATED_PROBE } from './helpers/pool-probe-fixture.ts'
import { serveFromPool } from './helpers/pool-served-repo.ts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const CLI = fileURLToPath(new URL('../scripts/find-red-culprit.mts', import.meta.url))
/** The command answers its own test runs: the same script, without a process for each. */
const RUNS_INSIDE = fileURLToPath(new URL('./helpers/red-culprit-runs-inside.ts', import.meta.url))
const SCHEDULER = fileURLToPath(new URL('../scripts/pool-scheduler.mjs', import.meta.url))
const RUN_FIELDS = 'databaseId,headSha,headBranch,conclusion,createdAt,url'
const A = 'tests/a.test.ts'
const B = 'tests/b.test.ts'
type Files = Readonly<Record<string, string>>
type Json = Record<string, any>

const K = (name: string, line: string): Files => ({
  [`src/${name}/k.txt`]: `line 1\n${line}\nline 3\n`,
})
const BROKEN = (name: string) => K(name, 'broken')
const DOCS = (name: string): Files => ({ [`docs/${name}.md`]: 'text\n' })

/**
 * `$RIG_RUNS` gets a line per run; on a commit in `$RIG_SILENT` the runner is killed, or ends with `$RIG_EXIT`. In a test
 * `skip` skips all of it, `// also <dir>` is a case over one more directory, and `// needs <file>` fails without that file.
 * On the commit `$RIG_FLAKE` the first run fails whatever it holds. With `$RIG_HANG` every runner adds its pid there and
 * stays; told to end, it takes a moment.
 */
const RUNNER = `files=()
while [ $# -gt 0 ]; do case "$1" in --file) files+=("$2"); shift 2;; *) shift;; esac; done
echo "$(git rev-parse HEAD) \${files[*]}" >> "$RIG_RUNS"
if [ -n "$RIG_HANG" ]; then trap 'sleep 0.5; exit 143' TERM; echo $$ >> "$RIG_HANG"; sleep 60 & wait; fi
flakes=false; if [ "$(git rev-parse HEAD)" = "$RIG_FLAKE" ] && mkdir "$RIG_RUNS.flaked" 2>/dev/null; then flakes=true; fi
case " $RIG_SILENT " in *" $(git rev-parse HEAD) "*) [ -z "$RIG_EXIT" ] || exit "$RIG_EXIT"; kill -9 $$;; esac
ok=true rows='' failed=''
for f in "\${files[@]}"; do
  name="$(basename "$f" .test.ts)" pass=1 good=true
  if grep -q skip "$f"; then pass=0
  elif $flakes || grep -rqs broken "src/$name" $(sed -n 's|^// also ||p' "$f") ||
    ! ls $(sed -n 's|^// needs ||p' "$f") > /dev/null; then good=false ok=false pass=0 failed+="{\\"file\\":\\"$f\\"},"; fi
  rows+="{\\"file\\":\\"$f\\",\\"tests\\":1,\\"pass\\":$pass,\\"ok\\":$good},"
done
echo "{\\"ok\\":$ok,\\"failedFiles\\":[\${failed%,}],\\"files\\":[\${rows%,}]}"
[ $ok = true ]
`
/** `tests/<name>.test.ts`, tagged with `tags`. With `$RIG_HANG` it adds its pid there and stays. */
const dockerSuite = (name: string, ...tags: string[]): Files => ({
  [`tests/${name}.test.ts`]: [
    ['/**', ...tags.map(tag => ` * @landing-${tag}`), ' */'].join('\n'),
    `import { appendFileSync, readFileSync } from 'node:fs'`,
    `import { test } from 'node:test'`,
    `const { KOVO_REQUIRE_DOCKER_TESTS, RIG_HANG, RIG_RUNS } = process.env`,
    `test('${name}', { skip: KOVO_REQUIRE_DOCKER_TESTS !== '1' }, async () => {`,
    `  appendFileSync(RIG_RUNS, 'docker ${name}\\n')`,
    `  if (RIG_HANG) appendFileSync(RIG_HANG, process.pid + '\\n')`,
    `  if (RIG_HANG) await new Promise(r => setTimeout(r, 60_000))`,
    `  if (readFileSync('src/${name}/k.txt', 'utf8').includes('broken')) throw new Error('broken')`,
    `})`,
    '',
  ].join('\n'),
  ...K(name, 'line 2'),
})
const D = 'tests/d.test.ts'
const PLAIN = 'docker-images x:1 y:1'
/** A `docker` that has every image but `$RIG_NO_IMAGE`, first on the PATH. */
function dockerOn(dir: string): NodeJS.ProcessEnv {
  const bin = join(dir, 'docker-bin')
  mkdirSync(bin, { recursive: true })
  fakeTool(join(bin, 'docker'), '[ "$1 $2" != "image inspect" ] || [ "$3" != "$RIG_NO_IMAGE" ]\n')
  return { PATH: `${bin}:${process.env.PATH}`, RIG_NO_IMAGE: '' }
}
const TOOLS: Files = {
  'scripts/run-fast-tests.sh': RUNNER,
  'scripts/lib/prefer-mise-node.sh': 'prefer_mise_node() { :; }\n',
}
const testText = (name: string) =>
  Array.from({ length: 9 }, (_, i) => `// ${name}: line ${i}\n`).join('')

const write = (root: string, files: Files) => {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

/** Job name -> its log lines when it failed, or its conclusion when it ended in another way, without a log. */
type Jobs = Readonly<Record<string, readonly string[] | string>>

/** GitHub for the command: run 1 green at `green`, run 2 red at `head` by `jobs`. */
function github(dir: string, green: string, head: string, jobs: Jobs) {
  const gh = fakeGh(dir)
  const run = (databaseId: number, headSha: string, conclusion: string) => ({
    ...{ databaseId, headSha, conclusion, headBranch: 'main' },
    createdAt: `2027-01-01T09:0${databaseId}:00Z`,
    url: `https://example.invalid/runs/${databaseId}`,
  })
  const step = (job: string) =>
    job === 'verify' ? 'Require every verification job and matrix shard to succeed' : `Run ${job}`
  const log = Object.entries(jobs).flatMap(([job, lines]) =>
    (typeof lines === 'string' ? [] : lines).map(
      l => `${job}\t${step(job)}\t2027-01-01T09:02:00Z ${l}\n`,
    ),
  )
  const ended = Object.entries(jobs).map(([name, how]) => {
    const conclusion = typeof how === 'string' ? how : 'failure'
    return { name, conclusion, steps: [{ name: step(name), conclusion }] }
  })
  gh.reply({
    list: JSON.stringify([run(1, green, 'success')]),
    [RUN_FIELDS]: JSON.stringify(run(2, head, 'failure')),
    jobs: JSON.stringify({ jobs: ended }),
    '--log-failed': log.join(''),
  })
  return gh
}
/** The job that only repeats the results of the others. */
const VERIFY = { verify: ['FAIL: one or more required jobs'] }
const fast = (...files: readonly string[]) => ({
  fast: [
    ...files.map(f => `  FAIL ${f} (1 unlisted / 1 cases)`),
    `Fast-test summary (1s): 3/${3 + files.length} files passed, ${files.length} failed`,
  ],
})

/**
 * A step that runs `node --test` itself, as GitHub logs it: `failing` has an entry each at the end, `fail` is the count. One
 * of its tests had printed a failed test run, another one's message quotes an entry.
 */
const byNode = (failing: readonly string[], fail = failing.length) => ({
  'plain-docker-suites': [
    '✔ the lab starts (812.5ms)',
    ...[
      'ℹ fail 1',
      '',
      '✖ failing tests:',
      '',
      'test at tests/printed.test.ts:1:1',
      '✖ inner (1ms)',
    ],
    ...failing.map((_, i) => `✖ case ${i} (1204.1ms)`),
    ...['ℹ tests 9', 'ℹ suites 0', `ℹ pass ${9 - fail}`, `ℹ fail ${fail}`, 'ℹ cancelled 0'],
    ...['ℹ skipped 0', 'ℹ todo 1', 'ℹ duration_ms 98123.4', '', '✖ failing tests:', ''],
    ...['test at tests/todo.test.ts:7:3', '⚠ not yet (1ms) # TODO', '  Error: later', ''],
    ...failing.flatMap((at, i) => [
      `test at ${at}`,
      `✖ case ${i} (1204.1ms)`,
      '  AssertionError [ERR_ASSERTION]: it printed',
      '  test at tests/quoted.test.ts:1:1',
      '  ✖ quoted',
      '      at TestContext.<anonymous> (/home/runner/work/kovo/kovo/tests/stack.test.ts:150:10)',
      '',
    ]),
    '##[error]Process completed with exit code 123.',
  ],
})

function rig(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'find-red-culprit-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const runsLog = join(dir, 'runs.log')
  writeFileSync(runsLog, '')
  const clean = Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_'))
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(clean),
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t' },
    ...{ GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
    ...{ KOVO_TMPDIR: join(dir, 'tmp'), KOVO_STATE_DIR: join(dir, 'state') },
    ...{ RIG_RUNS: runsLog, RIG_SILENT: '', RIG_EXIT: '', RIG_FLAKE: '', RIG_HANG: '' },
    ...{ HOME: dir, ...dockerOn(dir) },
  }
  const git = (...args: string[]) => gitScript({ cwd: root, env }, 'exec git "$@"', ...args)
  const tests = ['a', 'b'].map(n => [`tests/${n}.test.ts`, testText(n)])
  write(root, { ...TOOLS, ...Object.fromEntries(tests), ...K('a', 'line 2'), ...K('b', 'line 2') })
  const setUp = 'git init -q -b main; git config gc.auto 0; git remote add origin .; git add -A'
  gitScript({ cwd: root, env }, `${setUp}; git commit -q -m green`)
  const green = git('rev-parse', 'HEAD')

  const commit = (files: Files, subject: string) => {
    write(root, files)
    git('add', '-A')
    git('commit', '-q', '-m', subject)
    return git('rev-parse', 'HEAD')
  }
  const branch = (name: string, files: Files, from = 'main') => {
    git('checkout', '-q', '-b', name, from)
    commit(files, `change of ${name}`)
    git('checkout', '-q', 'main')
  }
  const merge = (name: string) => {
    git('merge', '-q', '--no-ff', '-m', `Merge ${name} (merge batch)`, name)
    return git('rev-parse', 'HEAD')
  }
  const land = (name: string, files: Files) => {
    branch(name, files)
    return merge(name)
  }
  /** The command on the red run of main as it is now; it leaves no trace in the repository. */
  const findBy = async (
    nodeArgs: readonly string[],
    jobs: Jobs,
    since = green,
    more: NodeJS.ProcessEnv = {},
  ) => {
    const gh = github(dir, since, git('rev-parse', 'main'), jobs)
    const state = () => git('for-each-ref') + git('status', '--porcelain') + git('worktree', 'list')
    git('fetch', '-q', 'origin', 'main')
    const before = state()
    const at = {
      cwd: root,
      env: { ...env, KOVO_GH_BIN: gh.bin, ...more },
      signal: t.signal,
    }
    const r = await spawnAsync(
      t,
      process.execPath,
      [...nodeArgs, CLI, '--root', root, '--run', '2', '--json'],
      at,
    )
    assert.equal(state(), before)
    const json = JSON.parse(r.stdout || '{}') as Json
    return { code: r.status, json, why: `${r.stdout}\n${r.stderr}`, at }
  }
  type Find = [jobs: Jobs, since?: string, more?: NodeJS.ProcessEnv]
  const find = (...args: Find) => findBy(['--import', RUNS_INSIDE], ...args)
  /** The same with a process for each test run. */
  const findWithProcesses = (...args: Find) => findBy([], ...args)
  const ran = () => readFileSync(runsLog, 'utf8').trim().split('\n').filter(Boolean)
  return { dir, root, env, green, git, commit, branch, merge, land, find, findWithProcesses, ran }
}

const isAlive = (pid: number) => {
  try {
    return process.kill(pid, 0)
  } catch {
    return false
  }
}
/** Ctrl-C while `count` test runners hang; `watch` is asked again and again until the command has ended. */
async function interrupted(
  t: TestContext,
  argv: readonly string[],
  at: { cwd: string; env: NodeJS.ProcessEnv },
  count: number,
  watch: (isRunning: () => boolean) => void = () => {},
) {
  const pidFile = at.env.RIG_HANG!
  const { child, output } = startForTest(t, process.execPath, argv, at)
  const tick = () => delay(25, undefined, { signal: t.signal })
  const runners = () =>
    existsSync(pidFile) ? readFileSync(pidFile, 'utf8').split('\n').filter(Boolean).map(Number) : []
  const isRunning = () => runners().some(isAlive)
  while (runners().length < count) {
    assert.equal(child.exitCode, null, output())
    await tick()
  }
  t.after(() => runners().forEach(pid => isAlive(pid) && process.kill(pid, 'SIGKILL')))
  process.kill(-child.pid!, 'SIGINT') // what a terminal sends
  while (child.exitCode === null && child.signalCode === null) {
    watch(isRunning)
    await tick()
  }
  return { code: child.exitCode, isRunning: isRunning(), why: output() }
}
const named = (json: Json) =>
  json.files.map((f: Json) => [f.file, f.kind === 'named' ? f.branches : f.reason, f.commit])

describe('the landing that broke main', { concurrency: 4 }, () => {
  it('each file gets its own; the other job is listed; the revert is tried on main', async t => {
    const sb = rig(t)
    sb.land('agents/before', DOCS('1'))
    const a = sb.land('agents/breaks-a', BROKEN('a'))
    const b = sb.land('agents/breaks-b', BROKEN('b'))
    const jobs = { ...fast(A, B), typecheck: ['src/x.ts(1,7): error TS2322'] }
    const r = await sb.find(jobs)
    assert.equal(r.code, 75, r.why) // no landing is searched for the type check
    assert.deepEqual(named(r.json), [
      [A, ['agents/breaks-a'], a],
      [B, ['agents/breaks-b'], b],
    ])
    assert.deepEqual(r.json.notSearched, [{ job: 'typecheck', why: 'names no test file' }])
    assert.deepEqual(r.json.files[0].revert, { kind: 'clean' })

    // Main moves on over the same line: the revert of the same landing no longer applies.
    const head = r.json.run.headSha
    sb.land('agents/after', K('a', 'something else'))
    const gh = github(sb.dir, sb.green, head, jobs)
    const env = { ...r.at.env, KOVO_GH_BIN: gh.bin }
    const argv = ['--import', RUNS_INSIDE, CLI, '--root', sb.root, '--run', '2']
    const human = await spawnAsync(t, process.execPath, argv, { ...r.at, env })
    assert.equal(human.status, 75, human.stderr)
    const [, , rowA, rowB, job] = human.stdout.split('\n')
    assert.match(
      rowA!,
      /^tests\/a\.test\.ts +agents\/breaks-a, commit \w{12} +conflicts in src\/a\/k\.txt$/,
    )
    assert.match(rowB!, /^tests\/b\.test\.ts +agents\/breaks-b, commit \w{12} +applies cleanly$/)
    assert.match(job!, /^job typecheck +not searched: names no test file$/)
  })

  it('a landing that only moved the test file is not named for the break before it', async t => {
    const sb = rig(t)
    const broke = sb.land('agents/breaks-a', BROKEN('a'))
    sb.git('checkout', '-q', '-b', 'agents/moves-tests')
    mkdirSync(join(sb.root, 'tests/unit'))
    sb.git('mv', A, 'tests/unit/a.test.ts')
    sb.commit({}, 'move tests')
    sb.git('checkout', '-q', 'main')
    sb.merge('agents/moves-tests')
    const r = await sb.find(fast('tests/unit/a.test.ts'))
    assert.deepEqual(named(r.json), [['tests/unit/a.test.ts', ['agents/breaks-a'], broke]], r.why)
  })

  it('a test that came with a landing and fails there: nothing proves who broke it, and it says so', async t => {
    const sb = rig(t)
    sb.land('agents/before', DOCS('1'))
    const added = sb.land('agents/adds-c', { 'tests/c.test.ts': '// new\n', ...BROKEN('c') })
    sb.land('agents/after', DOCS('2'))
    const r = await sb.find(fast('tests/c.test.ts'))
    assert.deepEqual([r.code, r.json.files[0].kind], [0, 'nobody'], r.why)
    const brought = `without ${added.slice(0, 12)} (Merge agents/adds-c (merge batch)) there is no such test`
    assert.ok(r.json.files[0].reason.endsWith(brought), r.why)
  })

  it('a landing that brought a test is not named once its own break is repaired', async t => {
    const sb = rig(t)
    sb.land('agents/adds-c', { 'tests/c.test.ts': '// new\n', ...BROKEN('c') })
    sb.land('agents/breaks-2', { 'src/c/two.txt': 'broken\n' })
    sb.land('agents/breaks-3', { 'src/c/three.txt': 'broken\n' })
    sb.land('agents/repairs-c', K('c', 'fine'))
    const r = await sb.find(fast('tests/c.test.ts'))
    assert.equal(r.json.files[0].kind, 'nobody', r.why)
  })

  it('a test that was removed and put back: the landing that broke it while it was away', async t => {
    const sb = rig(t)
    sb.git('checkout', '-q', '-b', 'agents/takes-a-out')
    sb.git('rm', '-q', A)
    sb.commit({}, 'take a out')
    sb.git('checkout', '-q', 'main')
    sb.merge('agents/takes-a-out')
    const broke = sb.land('agents/breaks-a', BROKEN('a'))
    sb.land('agents/puts-a-back', { [A]: testText('a') })
    const r = await sb.find(fast(A))
    assert.deepEqual(named(r.json), [[A, ['agents/breaks-a'], broke]], r.why)
  })

  it('a branch from before the green run that main moved onto does not hide the landing', async t => {
    const sb = rig(t)
    sb.commit(BROKEN('a'), 'an old break')
    sb.branch('agents/old', DOCS('old'))
    const green = sb.land('agents/repairs-a', K('a', 'fine'))
    const broke = sb.land('agents/breaks-a', { 'src/a/two.txt': 'broken\n' })
    sb.git('checkout', '-q', 'agents/old')
    const sync = 'Merge origin/main into agents/old (kovo-dispatch target sync)'
    sb.git('merge', '-q', '--no-ff', '-m', sync, 'main')
    sb.git('checkout', '-q', 'main')
    sb.git('merge', '-q', '--ff-only', 'agents/old')
    const r = await sb.find(fast(A), green)
    assert.deepEqual(named(r.json), [[A, ['agents/breaks-a'], broke]], r.why)
  })

  it('exit 0 is for a run whose every red job was searched', async t => {
    const sb = rig(t)
    const broke = sb.land('agents/breaks-a', BROKEN('a'))
    const r = await sb.findWithProcesses({ ...fast(A), ...VERIFY })
    assert.deepEqual([r.code, r.json.files[0].commit, r.json.notSearched], [0, broke, []], r.why)
  })

  it('one flaky fail on the green commit is not "it fails there already"', async t => {
    const sb = rig(t)
    sb.land('agents/breaks-a', BROKEN('a'))
    const r = await sb.find(fast(A), sb.green, { RIG_FLAKE: sb.green })
    const reason = `cannot be told: it both passes and fails on ${sb.green.slice(0, 12)}`
    assert.deepEqual([r.code, r.json.files[0].reason], [0, reason], r.why)
  })

  it('a browser test never runs on the pool: its job is listed, the other files are searched', async t => {
    const sb = rig(t)
    const broke = sb.land('agents/breaks-a', BROKEN('a'))
    const r = await sb.find(fast(A, 'tests/ui/page.test.ts'))
    assert.deepEqual([r.code, r.json.files.map((f: Json) => f.commit)], [75, [broke]], r.why)
    const why = 'browser tests run on GitHub only: tests/ui/page.test.ts'
    assert.deepEqual(r.json.notSearched, [{ job: 'fast', why }])
    assert.ok(sb.ran().every(line => !String(line).includes('tests/ui/')))
  })

  it('the job that repeats the others is listed when it alone is red', async t => {
    const line = "FAIL: needs entry 'new-job' is not in REQUIRED_JOBS; list it explicitly"
    const r = await rig(t).find({ verify: [line] })
    const notSearched = [{ job: 'verify', why: `also failed: ${line}` }]
    assert.deepEqual([r.code, r.json.files, r.json.notSearched], [75, [], notSearched], r.why)
  })

  it('Ctrl-C ends the test run it started and leaves no checkout', async t => {
    const sb = rig(t)
    sb.land('agents/breaks-a', BROKEN('a'))
    const gh = github(sb.dir, sb.green, sb.git('rev-parse', 'main'), fast(A))
    const env = { ...sb.env, KOVO_GH_BIN: gh.bin, RIG_HANG: join(sb.dir, 'runner.pid') }
    const argv = [CLI, '--root', sb.root, '--run', '2']
    const r = await interrupted(t, argv, { cwd: sb.root, env }, 1)
    assert.deepEqual([r.code, r.isRunning, sb.ran().length], [130, false, 1], r.why)
    assert.equal(sb.git('worktree', 'list').split('\n').length, 1)
    assert.deepEqual(
      readdirSync(join(sb.dir, 'tmp')).filter(f => f.endsWith('.lock')),
      [],
    )
  })

  for (const others of [{}, fast(A)])
    it(`a part without a result is listed, and not every file has an answer (${Object.keys(others).length} red parts)`, async t => {
      const sb = rig(t)
      sb.land('agents/breaks-a', BROKEN('a'))
      const ended = { 'fast-tests (2)': 'cancelled', 'fast-tests (3)': 'a_new_kind' }
      const fine = { lint: 'success', docs: 'skipped' }
      const r = await sb.find({ ...others, ...ended, ...fine })
      assert.equal(r.code, 75, r.why)
      const listed = Object.entries(ended).map(([job, how]) => ({
        job,
        why: `has no result (${how})`,
      }))
      assert.deepEqual(r.json.notSearched, listed)
      assert.equal(r.json.files.length, Object.keys(others).length)
    })

  it('a branch that took main in and landed without a merge commit is not named for main', async t => {
    const sb = rig(t)
    sb.branch('agents/b', DOCS('b'))
    const broke = sb.land('agents/breaks-a', BROKEN('a'))
    sb.git('checkout', '-q', 'agents/b')
    const sync = 'Merge origin/main into agents/b (kovo-dispatch target sync)'
    sb.git('merge', '-q', '--no-ff', '-m', sync, 'main')
    sb.git('checkout', '-q', 'main')
    sb.git('merge', '-q', '--ff-only', 'agents/b')
    const r = await sb.find(fast(A))
    assert.deepEqual(named(r.json), [[A, ['agents/breaks-a'], broke]], r.why)
  })

  it('a batch in one landing: the branch inside it that brings the failure', async t => {
    const sb = rig(t)
    sb.branch('agents/part-1', DOCS('1'))
    sb.branch('agents/part-2', BROKEN('a'))
    sb.branch('agents/batch', DOCS('3'))
    sb.git('checkout', '-q', 'agents/batch')
    sb.merge('agents/part-1')
    const inner = sb.merge('agents/part-2')
    sb.git('checkout', '-q', 'main')
    sb.merge('agents/batch')
    const r = await sb.find(fast(A))
    assert.deepEqual(named(r.json), [[A, ['agents/part-2'], inner]], r.why)
  })

  it('of two landings that broke one file, the one whose break is still open', async t => {
    const sb = rig(t)
    sb.land('agents/first', BROKEN('a'))
    sb.branch('agents/the-fix', K('a', 'fixed'))
    const second = sb.land('agents/second', { 'src/a/other.txt': 'broken\n' })
    sb.merge('agents/the-fix')
    const r = await sb.find(fast(A))
    assert.deepEqual(named(r.json), [[A, ['agents/second'], second]], r.why)
  })

  it('a file whose cases were all skipped cannot be told, and that is an answer', async t => {
    const sb = rig(t)
    sb.land('agents/skips', { [A]: '// skip\n' })
    sb.land('agents/breaks-a', { ...BROKEN('a'), [A]: testText('a') })
    const r = await sb.find(fast(A))
    assert.equal(r.code, 0, r.why)
    assert.equal(r.json.files[0].kind, 'nobody')
    assert.match(
      r.json.files[0].reason,
      /^cannot be told: on \w+ none of its 1 cases passed or failed$/,
    )
  })

  for (const [how, exit] of [
    ['is killed', ''],
    ['refuses its host (Node version)', '78'],
    ['refuses its host (set-up)', '2'],
    ['ends without a report', '1'],
  ] as const)
    it(`a lost run leaves its file open, with the results there are; ask again: the runner ${how}`, async t => {
      const sb = rig(t)
      const before = sb.land('agents/before', DOCS('1'))
      sb.land('agents/breaks-a', BROKEN('a'))
      const find = exit === '' ? sb.findWithProcesses : sb.find
      const r = await find(fast(A), sb.green, { RIG_SILENT: before, RIG_EXIT: exit })
      assert.equal(r.code, 75, r.why)
      const [file] = r.json.files
      assert.equal(file.kind, 'open')
      const seen = file.runs.map((x: Json) => x.seen.map((s: Json) => s.kind).join())
      assert.deepEqual(seen, ['pass', 'lost', 'fail'])
    })

  it('the landing that added a case is only a candidate: without it the case is gone too', async t => {
    const sb = rig(t)
    const added = sb.land('agents/adds-case', {
      [A]: `${testText('a')}// also src/more\n`,
      ...BROKEN('more'),
    })
    sb.branch('agents/repairs-it', K('more', 'fine'))
    sb.land('agents/open-break', { 'src/more/two.txt': 'broken\n' })
    sb.merge('agents/repairs-it')
    const r = await sb.find(fast(A))
    assert.deepEqual([r.code, r.json.files[0].kind], [0, 'nobody'], r.why)
    const candidate = `cannot be told: one candidate is ${added.slice(0, 12)} (Merge agents/adds-case (merge batch)): `
    assert.ok(r.json.files[0].reason.startsWith(candidate), r.why)
    assert.match(r.json.files[0].reason, /changed the test file/)
  })

  it('a landing whose file was deleted later is only a candidate: without it the file is back', async t => {
    const sb = rig(t)
    const needs = { [A]: `${testText('a')}// needs src/a/k.txt\n` }
    const green = sb.land('agents/needs-k', needs)
    const first = sb.land('agents/breaks-a', BROKEN('a'))
    sb.git('checkout', '-q', '-b', 'agents/drops-k')
    sb.git('rm', '-q', 'src/a/k.txt')
    sb.commit({}, 'drop k')
    sb.git('checkout', '-q', 'main')
    sb.merge('agents/drops-k')
    const r = await sb.find(fast(A), green)
    assert.deepEqual([r.code, r.json.files[0].kind], [0, 'nobody'], r.why)
    assert.ok(r.json.files[0].reason.includes(`one candidate is ${first.slice(0, 12)} `), r.why)
    assert.match(
      r.json.files[0].reason,
      /brings back src\/a\/k\.txt, which a later landing deleted$/,
    )
  })

  const STOPPED = "The action 'Run ui' has timed out after 20 minutes."
  const STALE = 'stale quarantine entry — remove: tests/b.test.ts :: b'
  for (const [what, jobs, left] of [
    [
      'a step out of time',
      { ...fast(A), ui: [`##[error]${STOPPED}`] },
      { job: 'ui', why: `also failed: ${STOPPED}` },
    ],
    [
      'a stale quarantine entry beside a failed file',
      { fast: [...fast(A).fast, `  STALE ${STALE}`] },
      { job: 'fast', why: `also failed: STALE ${STALE}` },
    ],
    [
      'tests that failed and name no file',
      {
        ...fast(A),
        'docker suites': ['not ok 1 - a case', '##[error]Process completed with exit code 1.'],
      },
      { job: 'docker suites', why: 'names no test file' },
    ],
    [
      'an install that failed before any test',
      { ...fast(A), 'fast-tests (5)': ['npm error code E503'] },
      { job: 'fast-tests (5)', why: 'names no test file' },
    ],
    [
      'tests in a job that does not say so',
      { ...fast(A), 'docker-smoke': ['✖ tests/docker-boundary-fidelity.test.ts'] },
      { job: 'docker-smoke', why: 'names no test file' },
    ],
    [
      'fewer names than failed files',
      { fast: [fast(A).fast[0]!, fast(A, B).fast[2]!] },
      { job: 'fast', why: 'names only 1 of its 2 failed files' },
    ],
  ] as const)
    it(`a named landing does not hide what else failed: ${what}`, async t => {
      const sb = rig(t)
      const broke = sb.land('agents/breaks-a', BROKEN('a'))
      const r = await sb.find({ ...jobs, ...VERIFY })
      assert.deepEqual([r.code, r.json.files[0].commit], [75, broke], r.why)
      assert.deepEqual(r.json.notSearched, [left])
    })

  it('a Docker suite and another file of one run: each gets the landing that broke it', async t => {
    const sb = rig(t)
    const green = sb.land('agents/adds-d', dockerSuite('d', PLAIN))
    const d = sb.land('agents/breaks-d', BROKEN('d'))
    const a = sb.land('agents/breaks-a', BROKEN('a'))
    // Two failed cases of one file: both are explained.
    const jobs = { ...fast(A), ...byNode([`${D}:133:3`, `${D}:150:3`]), ...VERIFY }
    const r = await sb.find(jobs, green)
    assert.deepEqual([r.code, r.json.notSearched], [0, []], r.why)
    assert.deepEqual(named(r.json), [
      [A, ['agents/breaks-a'], a],
      [D, ['agents/breaks-d'], d],
    ])
    assert.ok(
      sb.ran().every(line => !line.includes(D)),
      'the runner of the other files never gets it',
    )
  })

  // Node counts no failed case for a hook of a suite, but gives it an entry: here it fills up the count of the case beside it.
  it('a failure in a helper is listed, also when the counts add up through a failed hook', async t => {
    const sb = rig(t)
    const green = sb.land('agents/adds-d', dockerSuite('d', PLAIN))
    const d = sb.land('agents/breaks-d', BROKEN('d'))
    const r = await sb.find(byNode([`${D}:12:1`, 'tests/helpers/cases.ts:40:3'], 1), green)
    assert.deepEqual(named(r.json), [[D, ['agents/breaks-d'], d]], r.why)
    assert.deepEqual(r.json.notSearched, [
      { job: 'plain-docker-suites', why: 'names no test file for 1 of its failures' },
    ])
    assert.equal(r.code, 75, r.why)
  })

  it('a Docker suite that passes on the red commit names nobody', async t => {
    const sb = rig(t)
    const green = sb.land('agents/adds-d', dockerSuite('d', PLAIN))
    const head = sb.land('agents/after', DOCS('1'))
    const r = await sb.findWithProcesses(byNode([`${D}:133:3`]), green)
    const reason = `it passes on ${head.slice(0, 12)}`
    assert.deepEqual([r.code, r.json.files[0].reason], [0, reason], r.why)
  })

  it('a missing image is no failure of the suite: its file stays open', async t => {
    const sb = rig(t)
    const green = sb.land('agents/adds-d', dockerSuite('d', PLAIN))
    sb.land('agents/breaks-d', BROKEN('d'))
    const r = await sb.find(byNode([`${D}:133:3`]), green, { RIG_NO_IMAGE: 'y:1' })
    const [file] = r.json.files
    assert.deepEqual([r.code, file.kind], [75, 'open'], r.why)
    assert.match(file.reason, /image y:1 is missing on /)
    assert.deepEqual(sb.ran(), [])
  })

  it('a Docker suite with every case skipped did not pass, and cannot be told', async t => {
    const sb = rig(t)
    const suite = dockerSuite('d', PLAIN)
    const skips = { ...suite, [D]: suite[D]!.replace(/skip: [^}]*/, 'skip: true ') }
    const green = sb.land('agents/adds-d', skips)
    sb.land('agents/breaks-d', BROKEN('d'))
    const r = await sb.find(byNode([`${D}:133:3`]), green)
    assert.deepEqual([r.code, r.json.files[0].kind], [0, 'nobody'], r.why)
    assert.match(r.json.files[0].reason, /on \w+ none of its cases passed or failed$/)
  })

  it('a suite that needs more than Docker is listed with what it needs, and never runs', async t => {
    const sb = rig(t)
    sb.land('agents/adds-them', {
      ...dockerSuite('kvm', PLAIN, 'requires-kvm'),
      ...dockerSuite('podman', PLAIN, 'requires-podman'),
      ...dockerSuite('tree', 'docker-images x:1 kovo-worker:tree'),
      ...dockerSuite('untagged'),
    })
    const files = ['kvm', 'podman', 'tree', 'untagged'].map(n => `tests/${n}.test.ts`)
    const r = await sb.find(byNode(files.map(f => `${f}:1:1`)))
    const [kvm, podman, tree, untagged] = files
    const why =
      `no plain Docker suite: ${kvm} (needs KVM), ${podman} (needs Podman), ` +
      `${tree} (needs the worker image of its tree), ${untagged} (no image tag)`
    assert.deepEqual([r.code, r.json.files], [75, []], r.why)
    assert.deepEqual(r.json.notSearched, [{ job: 'plain-docker-suites', why }])
    assert.deepEqual(sb.ran(), [])
  })

  for (const [what, entries, left] of [
    [
      'more failures than entries',
      [`${D}:133:3`],
      'names the file of only 1 of its 2 failed tests',
    ],
    [
      'an entry that names a helper',
      [`${D}:133:3`, 'tests/helpers/lab.ts:9:3'],
      'names the file of only 1 of its 2 failed tests',
    ],
  ] as const)
    it(`a step of Docker suites with ${what} is listed, and the named file is searched`, async t => {
      const sb = rig(t)
      const green = sb.land('agents/adds-d', dockerSuite('d', PLAIN))
      const broke = sb.land('agents/breaks-d', BROKEN('d'))
      const r = await sb.find(byNode(entries, 2), green)
      assert.deepEqual([r.code, r.json.files.map((f: Json) => f.commit)], [75, [broke]], r.why)
      assert.deepEqual(r.json.notSearched, [{ job: 'plain-docker-suites', why: left }])
    })

  it('wrong use is exit 2, and a GitHub that does not answer is exit 75; nothing runs', async t => {
    const sb = rig(t)
    const gh = github(sb.dir, sb.green, sb.green, fast(A))
    const env = { ...process.env, KOVO_GH_BIN: gh.bin, RIG_RUNS: '' }
    const at = { cwd: sb.root, env, signal: t.signal }
    const call = async (...args: string[]) =>
      (await spawnAsync(t, process.execPath, [CLI, '--root', sb.root, ...args], at)).status
    assert.equal(await call(), 2)
    assert.equal(await call('--run', 'x'), 2)
    assert.equal(await call('--run', '2', '--heal'), 2)
    gh.reply({})
    assert.equal(await call('--run', '2'), 75)
    assert.deepEqual(sb.ran(), [])
  })
})

/**
 * The same command where this host may run no test: two pool nodes, over an `ssh` that runs the remote side here. What broke is
 * `a`, or the Docker suite `d`.
 */
function poolRig(
  t: TestContext,
  nodes: readonly string[] = [NODE, OTHER_NODE],
  broken: 'a' | 'd' = 'a',
) {
  const { local, env, dir } = sandbox(t, 1)
  serveFromPool(local)
  poolGit(local, 'checkout', '-q', '--', '.')
  poolGit(local, 'remote', 'add', 'origin', '.')
  poolGit(local, 'checkout', '-q', 'main')
  const commit = (files: Files) => {
    write(local, files)
    poolGit(local, 'add', '-A')
    poolGit(local, 'commit', '-qm', 'landing')
    return poolGit(local, 'rev-parse', 'HEAD')
  }
  const tests = { [A]: testText('a'), ...K('a', 'line 2'), ...dockerSuite('d', PLAIN) }
  const green = commit({ ...TOOLS, ...tests })
  const before = commit(DOCS('1'))
  const bad = commit(BROKEN(broken))
  const head = commit(DOCS('2'))
  const gh = github(dir, green, head, broken === 'a' ? fast(A) : byNode([`${D}:133:3`]))
  const scratch = mkdtempSync('/tmp/kp-')
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const ssh = join(dir, 'ssh-but-not-for-one-commit')
  fakeTool(
    ssh,
    `case "$*" in *"$RIG_UNREACHED"*) exit 255;; esac\nexec '${env.KOVO_SSH_BIN}' "$@"\n`,
  )
  const remote = join(dir, 'remote-repo')
  const pool = [
    { name: 'local', disabled: true },
    ...nodes.map(name => ({ name, repoDir: remote })),
  ]
  const probes = Object.fromEntries(nodes.map(n => [n, IDLE_PROBE]))
  const at = (unreached: string) => {
    const own = {
      ...{ TMPDIR: scratch, KOVO_GH_BIN: gh.bin, KOVO_SSH_BIN: ssh, RIG_UNREACHED: unreached },
      ...{ RIG_RUNS: join(dir, 'runs.log'), RIG_SILENT: '', RIG_FLAKE: '', RIG_HANG: '' },
      ...dockerOn(dir),
      KOVO_COMPUTE_POOL: JSON.stringify({ nodes: pool }),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, ...probes }),
    }
    return { cwd: local, env: { ...env, ...own }, signal: t.signal }
  }
  const argv = [CLI, '--root', local, '--run', '2', '--json']
  const find = async (unreached: string) => {
    const r = await spawnAsync(t, process.execPath, argv, at(unreached))
    return { code: r.status, file: JSON.parse(r.stdout).files[0] as Json, why: r.stderr }
  }
  /** The pool's own command, as the merge train calls it. */
  const scheduler = async (...args: string[]) => {
    const r = await spawnAsync(
      t,
      process.execPath,
      [SCHEDULER, ...args, '--json'],
      at('no such commit'),
    )
    return JSON.parse(r.stdout) as Json
  }
  const start = () => startForTest(t, process.execPath, argv, at('no such commit'))
  const ran = () => existsSync(join(dir, 'runs.log'))
  /** Ctrl-C while two runs hang on their nodes; `watch` gets the leases there are, and then whether a run is alive. */
  const interrupt = (watch: (leases: number, isRunning: boolean) => void) => {
    const { cwd, env } = at('no such commit')
    const own = { ...env, RIG_HANG: join(dir, 'runner.pid') }
    const leases = () => readLeaseSnapshot({ env: own }).leases.length
    const look = (isRunning: () => boolean) => watch(leases(), isRunning())
    return interrupted(t, argv, { cwd, env: own }, 2, look).then(r => ({ ...r, leases: leases() }))
  }
  return { green, before, bad, head, find, start, scheduler, ran, interrupt }
}

describe('on the pool', { concurrency: 2 }, () => {
  it('each commit runs on a node, also the red head without the suspect, which no branch holds', async t => {
    const { bad, find } = poolRig(t)
    const { code, file, why } = await find('no such commit')
    assert.deepEqual([code, file.kind, file.commit], [0, 'named', bad], why)
    const passed = file.runs.filter((r: Json) => r.seen.every((s: Json) => s.kind === 'pass'))
    assert.equal(
      passed.length,
      3,
      'the green head, the landing before, and the red head without the suspect',
    )
  })

  it('a commit that gets no node leaves the file open, and the results of the others are there', async t => {
    const { green, before, bad, head, find } = poolRig(t)
    const { code, file, why } = await find(before)
    assert.deepEqual([code, file.kind], [75, 'open'], why)
    const seen = file.runs.map((r: Json) => [r.commit, r.seen[0].kind])
    assert.deepEqual(
      seen,
      [
        [green, 'pass'],
        [before, 'lost'],
        [bad, 'fail'],
        [head, 'fail'],
      ],
      why,
    )
  })

  it('Ctrl-C ends the runs on the nodes, and only then gives the nodes back', async t => {
    const r = await poolRig(t).interrupt((leases, isRunning) =>
      assert.ok(leases > 0 || !isRunning, 'the nodes are free while a run is still there'),
    )
    assert.deepEqual([r.code, r.isRunning, r.leases], [130, false, 0], r.why)
  })

  it('a Docker suite runs on the nodes, in the lowest lane, and a failure on both', async t => {
    const { bad, find } = poolRig(t, [NODE, OTHER_NODE], 'd')
    const { code, file, why } = await find('no such commit')
    assert.deepEqual([code, file.kind, file.commit], [0, 'named', bad], why)
    const routes = why.split('\n').filter(l => l.startsWith('POST_JOB_OFFLOAD host='))
    assert.ok(
      routes.length > 0 && routes.every(l => l.endsWith(`caller=pre-queue suite=${D}`)),
      why,
    )
    assert.ok(!routes.some(l => l.includes('host=local')), why)
    assert.match(why, /first=failed outcome=failed decides=failed_again/)
  })

  it('Ctrl-C ends the Docker suites on the nodes', async t => {
    const r = await poolRig(t, [NODE, OTHER_NODE], 'd').interrupt(() => {})
    assert.deepEqual([r.code, r.isRunning, r.leases], [130, false, 0], r.why)
  })

  it('while a landing holds the only node it waits in line, says so, and then gets its answer', async t => {
    const { bad, start, scheduler, ran } = poolRig(t, [NODE])
    const gate = ['--job', 'merge-gate', '--exclude-node', 'local']
    const landing = await scheduler('pick', ...gate, '--lease-pid', `${process.pid}`)
    assert.equal(landing.node, NODE)
    const { child, output } = start()
    while (!output().includes('POST_JOB_PLACEMENT_WAIT')) {
      assert.equal(child.exitCode, null, output())
      await delay(25, undefined, { signal: t.signal })
    }
    assert.equal(ran(), false, 'nothing runs beside the landing')
    await scheduler('release', '--lease-id', landing.leaseId)
    const [code] = await once(child, 'close')
    assert.equal(code, 0, output())
    const report = JSON.parse(
      output()
        .split('\n')
        .find(l => l.startsWith('{"run"'))!,
    ) as Json
    assert.equal(report.files[0].commit, bad, output())
  })
})
