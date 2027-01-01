/**
 * scripts/find-red-culprit.mts end to end: the real command on a small real git history, whose own
 * `scripts/run-fast-tests.sh` is the test runner (`tests/<name>.test.ts` fails on a commit when a file of `src/<name>/` says
 * `broken` there), with a stand-in for `gh`. Which landing is right in general: tests/red-culprit-judge.test.ts.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { git as poolGit, NODE, OTHER_NODE, sandbox } from './helpers/docker-suite-rig.ts'
import { fakeGh } from './helpers/fake-gh.ts'
import { fakeTool } from './helpers/fake-tool.ts'
import { gitScript } from './helpers/git-script.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = fileURLToPath(new URL('../scripts/find-red-culprit.mts', import.meta.url))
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

/** `$RIG_RUNS` gets a line per run; on a commit in `$RIG_SILENT` the runner is killed; `skip` in a test skips all of it. */
const RUNNER = `files=()
while [ $# -gt 0 ]; do case "$1" in --file) files+=("$2"); shift 2;; *) shift;; esac; done
echo "$(git rev-parse HEAD) \${files[*]}" >> "$RIG_RUNS"
case " $RIG_SILENT " in *" $(git rev-parse HEAD) "*) kill -9 $$;; esac
ok=true rows='' failed=''
for f in "\${files[@]}"; do
  name="$(basename "$f" .test.ts)" pass=1 good=true
  if grep -q skip "$f"; then pass=0
  elif grep -rqs broken "src/$name"; then good=false ok=false pass=0 failed+="{\\"file\\":\\"$f\\"},"; fi
  rows+="{\\"file\\":\\"$f\\",\\"tests\\":1,\\"pass\\":$pass,\\"ok\\":$good},"
done
echo "{\\"ok\\":$ok,\\"failedFiles\\":[\${failed%,}],\\"files\\":[\${rows%,}]}"
[ $ok = true ]
`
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
  const step = (job: string) => `Run ${job}`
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
const fast = (...files: readonly string[]) => ({
  fast: [
    ...files.map(f => `  FAIL ${f} (1 unlisted / 1 cases)`),
    `Fast-test summary (1s): 3/${3 + files.length} files passed, ${files.length} failed`,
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
    ...{ RIG_RUNS: runsLog, RIG_SILENT: '' },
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
  const find = async (jobs: Jobs, silent = '', since = green) => {
    const gh = github(dir, since, git('rev-parse', 'main'), jobs)
    const state = () => git('for-each-ref') + git('status', '--porcelain') + git('worktree', 'list')
    git('fetch', '-q', 'origin', 'main')
    const before = state()
    const at = {
      cwd: root,
      env: { ...env, KOVO_GH_BIN: gh.bin, RIG_SILENT: silent },
      signal: t.signal,
    }
    const r = await spawnAsync(
      t,
      process.execPath,
      [CLI, '--root', root, '--run', '2', '--json'],
      at,
    )
    assert.equal(state(), before)
    const json = JSON.parse(r.stdout || '{}') as Json
    return { code: r.status, json, why: `${r.stdout}\n${r.stderr}`, at }
  }
  const ran = () => readFileSync(runsLog, 'utf8').trim().split('\n').filter(Boolean)
  return { dir, root, green, git, commit, branch, merge, land, find, ran }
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
    assert.equal(r.code, 0, r.why)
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
    const human = await spawnAsync(t, process.execPath, [CLI, '--root', sb.root, '--run', '2'], {
      ...r.at,
      env,
    })
    assert.equal(human.status, 0, human.stderr)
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
    const r = await sb.find(fast(A), '', green)
    assert.deepEqual(named(r.json), [[A, ['agents/breaks-a'], broke]], r.why)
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

  it('a lost run leaves its file open, with the results there are; ask again', async t => {
    const sb = rig(t)
    const before = sb.land('agents/before', DOCS('1'))
    sb.land('agents/breaks-a', BROKEN('a'))
    const r = await sb.find(fast(A), before)
    assert.equal(r.code, 75, r.why)
    const [file] = r.json.files
    assert.equal(file.kind, 'open')
    const seen = file.runs.map((x: Json) => x.seen.map((s: Json) => s.kind).join())
    assert.deepEqual(seen, ['pass', 'lost', 'fail'])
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

/** The same command where this host may run no test: two pool nodes, over an `ssh` that runs the remote side here. */
function poolRig(t: TestContext) {
  const { local, env, dir } = sandbox(t, 1)
  poolGit(local, 'checkout', '-q', '--', '.')
  poolGit(local, 'remote', 'add', 'origin', '.')
  poolGit(local, 'checkout', '-q', 'main')
  const commit = (files: Files) => {
    write(local, files)
    poolGit(local, 'add', '-A')
    poolGit(local, 'commit', '-qm', 'landing')
    return poolGit(local, 'rev-parse', 'HEAD')
  }
  const green = commit({ ...TOOLS, [A]: testText('a'), ...K('a', 'line 2') })
  const before = commit(DOCS('1'))
  const bad = commit(BROKEN('a'))
  const head = commit(DOCS('2'))
  const gh = github(dir, green, head, fast(A))
  const scratch = mkdtempSync('/tmp/kp-')
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const ssh = join(dir, 'ssh-but-not-for-one-commit')
  fakeTool(
    ssh,
    `case "$*" in *"$RIG_UNREACHED"*) exit 255;; esac\nexec '${env.KOVO_SSH_BIN}' "$@"\n`,
  )
  const remote = join(dir, 'remote-repo')
  const nodes = [NODE, OTHER_NODE]
  const pool = [
    { name: 'local', disabled: true },
    ...nodes.map(name => ({ name, repoDir: remote })),
  ]
  const probes = Object.fromEntries(nodes.map(n => [n, IDLE_PROBE]))
  const find = async (unreached: string) => {
    const own = {
      ...{ TMPDIR: scratch, KOVO_GH_BIN: gh.bin, KOVO_SSH_BIN: ssh, RIG_UNREACHED: unreached },
      ...{ RIG_RUNS: join(dir, 'runs.log'), RIG_SILENT: '' },
      KOVO_COMPUTE_POOL: JSON.stringify({ nodes: pool }),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, ...probes }),
    }
    const at = { cwd: local, env: { ...env, ...own }, signal: t.signal }
    const r = await spawnAsync(
      t,
      process.execPath,
      [CLI, '--root', local, '--run', '2', '--json'],
      at,
    )
    return { code: r.status, file: JSON.parse(r.stdout).files[0] as Json, why: r.stderr }
  }
  return { green, before, bad, head, find }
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
})
