/**
 * An `enqueued` heal is only handed to the merge train; the train can still reject it. ci-auto-heal used to count
 * `enqueued` as landed, so a heal the train failed short-circuited every later tick to NOOP_HEAL_LANDED and red main
 * was never re-healed or escalated. Now the tick reads the ticket back: landed means the fix sha is on origin/<branch>;
 * a live ticket waits (NOOP_HEAL_ENQUEUED); a failed / missing ticket heals on (next attempt, owned fix, escalation);
 * an unreadable queue is a FAULT (no second dispatch over a heal that may still land).
 * scripts/ci-auto-heal.mjs --heal runs against a sandbox git repo, a `gh` shim, a stub kovo-dispatch.mjs and a stub
 * merge-train-queue.mjs backed by a JSON queue file the test edits; no network. One tick per exit code (0, 2, 75) is the
 * real process; the others call the same `main` in this one, because loading the script costs more CPU than its tick.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { MAX_FAILING_TESTS, extractFailingTests } from '../scripts/lib/ci-heal-dossier.mts'
import { fakeGh } from './helpers/fake-gh.ts'
import { COPYABLE, copyPrepared, gitScript } from './helpers/git-script.ts'
import { exactEnv, runCliInProcess, type CliMain } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const { main: healMain } = (await import('../scripts/ci-auto-heal.mjs' as string)) as {
  main: CliMain
}
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CI_HEAL = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const RUN_ID = 50377229001
const HEAL_BRANCH = `agents/ci-heal-${RUN_ID}`
const OWNED_BRANCH = `${HEAL_BRANCH}-owned`

interface Entry {
  branch: string
  sha: string
  state: string
  status?: string
}

const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

const GIT_ID = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}
const FIX =
  'git checkout -q -b "$1" "$2"; git commit -q --allow-empty -m "fix $1"; git rev-parse HEAD; git checkout -q main'

/** The sandbox every case copies: `repo` with its stub scripts and both heal branches; the stubs find their files beside it. */
function prepare() {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-train-rejected-base-'))
  after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    "import { appendFileSync } from 'node:fs'\n" +
      "appendFileSync(new URL('../../dispatch.log', import.meta.url), process.argv.slice(2).join(' ') + '\\n')\n",
  )
  // The stub train: `enqueue` appends a queued ticket and prints it; `status` prints the queue document;
  // `KOVO_TEST_STATUS_FAIL=1` makes `status` crash.
  writeFileSync(
    join(root, 'scripts', 'lib', 'merge-train-queue.mjs'),
    [
      "import { readFileSync, writeFileSync } from 'node:fs'",
      "const file = new URL('../../../queue.json', import.meta.url)",
      'const q = JSON.parse(readFileSync(file, "utf8"))',
      'const arg = (k) => process.argv[process.argv.indexOf(k) + 1]',
      "if (process.argv[2] === 'status') {",
      "  if (process.env.KOVO_TEST_STATUS_FAIL === '1') { process.stderr.write('ssh: forward refused\\n'); process.exit(1) }",
      "  process.stdout.write(JSON.stringify(q) + '\\n')",
      '} else {',
      "  const ticket = { branch: arg('--branch'), sha: arg('--sha'), state: 'queued' }",
      '  q.entries.push(ticket)',
      '  writeFileSync(file, JSON.stringify(q))',
      "  process.stdout.write(JSON.stringify(ticket) + '\\n')",
      '}',
    ].join('\n'),
  )
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  const at = { cwd: root, env: { ...process.env, ...GIT_ID } }
  const init = `git init -q -b main\n${COPYABLE}\ngit add -A; git commit -q -m base; git rev-parse HEAD`
  const head = gitScript(at, init)
  // Each heal branch carries a real fix commit on top of the failed head.
  const [healSha, ownedSha] = [HEAL_BRANCH, OWNED_BRANCH].map(b => gitScript(at, FIX, b, head))
  return { root, head, healSha: healSha!, ownedSha: ownedSha! }
}
const base = prepare()

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-train-rejected-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  const queueFile = join(dir, 'queue.json')
  const dispatchLog = join(dir, 'dispatch.log')
  mkdirSync(state)
  writeFileSync(queueFile, JSON.stringify({ schema: 1, entries: [] }))
  copyPrepared(base.root, root)
  const { head, healSha, ownedSha } = base
  const at = { cwd: root, env: { ...process.env, ...GIT_ID } }
  const git = (...args: string[]) => gitScript(at, 'exec git "$@"', ...args)
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-23T08:00:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const jobs = {
    jobs: [
      {
        name: 'typecheck',
        conclusion: 'failure',
        steps: [{ name: 'Run tsc', conclusion: 'failure' }],
      },
    ],
  }
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify(jobs),
    '--log-failed': 'typecheck\tRun tsc\t2026-12-23T08:01:00.000Z error TS2322: bad type\n',
  }
  const gh = fakeGh(dir)
  gh.reply(replies)
  /** A newer completed red run `id` on `headSha` whose shards failed on `shards` (test files), plus the aggregator. */
  const redTests = (id: number, shards: readonly (readonly string[])[], headSha = head) => {
    const step = 'Run tests/ui Playwright tier'
    const aggregator = 'Require every verification job and matrix shard to succeed'
    const job = (name: string, s: string) => ({
      name,
      conclusion: 'failure',
      steps: [{ name: s, conclusion: 'failure' }],
    })
    gh.reply({
      list: JSON.stringify([
        { ...run, databaseId: id, headSha, createdAt: `2026-12-23T09:00:0${id % 10}Z` },
      ]),
      jobs: JSON.stringify({
        jobs: [...shards.map((_, i) => job(`e2e-ui (${i + 1})`, step)), job('verify', aggregator)],
      }),
      '--log-failed': [
        ...shards.flatMap((files, i) =>
          files.map(
            f =>
              `e2e-ui (${i + 1})\t${step}\t2026-12-23T09:01:00.000Z   FAIL ${f} (1 unlisted / 2 cases)`,
          ),
        ),
        `verify\t${aggregator}\t2026-12-23T09:02:00.000Z ##[error]Process completed with exit code 1.`,
      ].join('\n'),
    })
    const absent = `[ -z "$(git branch --list "$1")" ] || exit 0; ${FIX}`
    gitScript(at, absent, `agents/ci-heal-${id}`, headSha)
  }
  const env = {
    ...baseEnv(),
    KOVO_GH_BIN: gh.bin,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
  }
  /** One tick; `real` starts the script as its own process. */
  const heal = async (
    maxAttempts: number,
    { real = false, extraEnv = {} }: { real?: boolean; extraEnv?: Record<string, string> } = {},
  ) => {
    const argv = ['--root', root, '--heal', '--max-attempts', String(maxAttempts), '--json']
    const childEnv = { ...env, ...extraEnv }
    const at = { cwd: process.cwd(), env: childEnv, timeout: 15_000 }
    const r = real
      ? await spawnAsync(t, process.execPath, [CI_HEAL, ...argv], at)
      : await runCliInProcess(healMain, argv, { env: exactEnv(childEnv) })
    assert.notEqual(r.status, null, `the tick was killed (timeout?): ${r.stderr}`)
    return {
      code: r.status,
      stderr: r.stderr,
      json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}'),
    }
  }
  const queue = () => (JSON.parse(readFileSync(queueFile, 'utf8')) as { entries: Entry[] }).entries
  /** The train settles every ticket of `branch`: e.g. a merged-tree gate FAIL. */
  const settle = (branch: string, patch: Partial<Entry>) =>
    writeFileSync(
      queueFile,
      JSON.stringify({
        schema: 1,
        entries: queue().map(e => (e.branch === branch ? { ...e, ...patch } : e)),
      }),
    )
  const enqueue = (entry: Entry) =>
    writeFileSync(queueFile, JSON.stringify({ schema: 1, entries: [...queue(), entry] }))
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const dispatches = () =>
    existsSync(dispatchLog) ? readFileSync(dispatchLog, 'utf8').trim().split('\n') : []
  const record = () =>
    (
      JSON.parse(readFileSync(join(state, 'ci-heal-state.json'), 'utf8')) as {
        runs: Record<
          string,
          { attempts: Record<string, unknown>[]; ownedFix?: Record<string, unknown> }
        >
      }
    ).runs[String(RUN_ID)]!
  const prompt = (id: number, attempt: number) =>
    readFileSync(join(dir, 'prompts', `ci-heal-${id}-attempt${attempt}.prompt.md`), 'utf8')
  return {
    ...{ git, head, healSha, ownedSha, heal, queue, settle, dispatches, record, redTests, prompt },
    ...{ enqueue, write },
  }
}

describe('a heal handed to the merge train', () => {
  it('a heal the train rejects is never NOOP_HEAL_LANDED: the next tick re-heals with the next attempt', async t => {
    const sb = sandbox(t)
    const first = await sb.heal(2, { real: true })
    assert.equal(first.code, 0, first.stderr)
    assert.equal(first.json.status, 'HEAL_ENQUEUED', JSON.stringify(first.json))
    assert.equal(first.json.sha, sb.healSha)
    // While the ticket is live the tick waits on the train: no duplicate dispatch.
    const waiting = await sb.heal(2)
    assert.equal(waiting.json.status, 'NOOP_HEAL_ENQUEUED', JSON.stringify(waiting.json))
    assert.equal(sb.dispatches().length, 1)

    sb.settle(HEAL_BRANCH, { state: 'failed', status: 'GATE_FAILED' })
    const again = await sb.heal(2)
    assert.equal(again.json.status, 'HEAL_ENQUEUED', JSON.stringify(again.json))
    assert.equal(again.json.attempt, 2)
    assert.equal(sb.dispatches().length, 2, 'the rejected heal is re-healed, not short-circuited')
    assert.deepEqual(
      sb.record().attempts.map(a => [a.n, a.outcome, a.reason ?? null]),
      [
        [1, 'enqueued', 'train failed:GATE_FAILED'],
        [2, 'enqueued', null],
      ],
    )
  })

  it('attempts and the owned fix all rejected by the train escalate to the coordinator', async t => {
    const sb = sandbox(t)
    assert.equal((await sb.heal(1)).json.status, 'HEAL_ENQUEUED')
    sb.settle(HEAL_BRANCH, { state: 'failed', status: 'GATE_FAILED' })
    const owned = await sb.heal(1)
    assert.equal(owned.json.status, 'HEAL_ENQUEUED', JSON.stringify(owned.json))
    assert.equal(owned.json.attempt, 'owned')
    assert.deepEqual(
      [sb.record().ownedFix?.status, sb.record().ownedFix?.sha],
      ['enqueued', sb.ownedSha],
    )
    // An operator drop retires the owned fix's ticket: still not landed.
    sb.settle(OWNED_BRANCH, { state: 'superseded' })
    const out = await sb.heal(1, { real: true })
    assert.equal(out.code, 2, out.stderr)
    assert.equal(out.json.status, 'COORDINATOR_ESCALATE', JSON.stringify(out.json))
    assert.match(
      JSON.stringify(out.json),
      /owned_fix=ci-heal-\d+-owned:enqueued:.*train superseded/,
    )
    assert.equal(sb.dispatches().length, 2)
  })

  it('landed means the fix sha is on origin: the tick awaits CI on it, whatever the stale ticket says', async t => {
    const sb = sandbox(t)
    assert.equal((await sb.heal(2)).json.status, 'HEAL_ENQUEUED')
    sb.settle(HEAL_BRANCH, { state: 'failed' }) // a stale ticket never outranks the fix sha on origin
    sb.git('update-ref', 'refs/remotes/origin/main', sb.healSha)
    const r = await sb.heal(2)
    assert.equal(r.json.status, 'NOOP_AWAITING_CI', JSON.stringify(r.json))
    assert.equal(r.json.originHead, sb.healSha)
    assert.equal(sb.dispatches().length, 1)
  })

  it('an unreadable train queue is a FAULT, never a second dispatch over a heal that may still land', async t => {
    const sb = sandbox(t)
    assert.equal((await sb.heal(2)).json.status, 'HEAL_ENQUEUED')
    const r = await sb.heal(2, { real: true, extraEnv: { KOVO_TEST_STATUS_FAIL: '1' } })
    assert.equal(r.code, 75, r.stderr)
    assert.equal(r.json.status, 'FAULT', JSON.stringify(r.json))
    assert.equal(r.json.reason, 'merge_train_status_failed')
    assert.match(String(r.json.detail), /exit 1: ssh: forward refused/)
    assert.equal(sb.dispatches().length, 1)
  })

  it('a heal ticket the train settled landed/NOOP (already in base) is rejected: the next tick re-heals', async t => {
    const sb = sandbox(t)
    assert.equal((await sb.heal(2)).json.status, 'HEAL_ENQUEUED')
    // NOOP: the heal added nothing over base, so it is not a fix still in flight (never NOOP_HEAL_ENQUEUED forever).
    sb.settle(HEAL_BRANCH, { state: 'landed', status: 'NOOP' })
    const again = await sb.heal(2)
    assert.equal(again.json.status, 'HEAL_ENQUEUED', JSON.stringify(again.json))
    assert.equal(again.json.attempt, 2)
    assert.equal(sb.dispatches().length, 2)
  })

  it('a red whose failing tests have a fix in the train gets no second worker; a new failure beside them does', async t => {
    const sb = sandbox(t)
    const [queued, other] = ['tests/ui/a-ux.test.ts', 'tests/ui/b-browser.test.ts']
    sb.redTests(501, [[queued]])
    assert.equal((await sb.heal(5)).json.status, 'HEAL_ENQUEUED')
    sb.redTests(502, [[queued]])
    const same = await sb.heal(5)
    assert.equal(same.json.status, 'NOOP_FIX_QUEUED', JSON.stringify(same.json))
    assert.deepEqual(same.json.files, [queued])
    assert.equal(sb.dispatches().length, 1)

    sb.redTests(503, [[queued], [other]])
    const both = await sb.heal(5)
    assert.equal(both.json.status, 'HEAL_ENQUEUED', JSON.stringify(both.json))
    const brief = sb.prompt(503, both.json.attempt)
    assert.ok(brief.includes(other) && !brief.includes(queued), brief)

    // The train rejects the first fix: its test is nobody's again.
    sb.settle('agents/ci-heal-501', { state: 'failed', status: 'GATE_FAILED' })
    sb.redTests(504, [[queued]])
    assert.equal((await sb.heal(5)).json.status, 'HEAL_ENQUEUED')
    assert.equal(sb.dispatches().length, 3)
  })

  it("a person's fix, queued or just landed, holds the red until CI judges it; then a still-red run heals", async t => {
    const sb = sandbox(t)
    const file = 'tests/ui/a-ux.test.ts'
    sb.git('checkout', '-q', '-b', 'agents/by-hand', sb.head)
    sb.write(file, '// fixed by hand\n')
    sb.git('add', '-A')
    sb.git('commit', '-q', '-m', 'fix the test by hand')
    const sha = sb.git('rev-parse', 'HEAD')
    sb.git('checkout', '-q', 'main')
    sb.git('update-ref', 'refs/remotes/origin/main', sb.head)
    sb.enqueue({ branch: 'agents/by-hand', sha, state: 'in_flight' })
    sb.redTests(601, [[file]])
    const queued = await sb.heal(5)
    assert.equal(queued.json.status, 'NOOP_FIX_QUEUED', JSON.stringify(queued.json))
    assert.deepEqual(queued.json.files, [file])

    sb.settle('agents/by-hand', { state: 'landed', status: 'MERGED' })
    sb.git('merge', '-q', '--ff-only', sha)
    sb.git('update-ref', 'refs/remotes/origin/main', sha)
    sb.redTests(601, [[file]])
    assert.match((await sb.heal(5)).json.status, /^NOOP_/)
    assert.equal(sb.dispatches().length, 0)

    sb.redTests(602, [[file]], sha)
    assert.equal((await sb.heal(5)).json.status, 'HEAL_ENQUEUED')
    assert.equal(sb.dispatches().length, 1)
  })

  it('a train ticket that changes no failing test does not hold the red', async t => {
    const sb = sandbox(t)
    sb.git('update-ref', 'refs/remotes/origin/main', sb.head)
    sb.enqueue({ branch: OWNED_BRANCH, sha: sb.ownedSha, state: 'queued' })
    sb.redTests(603, [['tests/ui/a-ux.test.ts']])
    assert.equal((await sb.heal(5)).json.status, 'HEAL_ENQUEUED')
  })

  it('a truncated list of failing tests always holds exactly the cap, so it never passes for complete', () => {
    const cases = (n: number) =>
      Array.from({ length: n }, (_, i) => `      - [unlisted] case ${i} (3ms)`)
    const log = (n: number) => [
      '  FAIL tests/ui/a-ux.test.ts (9 unlisted / 99 cases)',
      ...cases(n),
      '  FAIL tests/ui/b-browser.test.ts (1 unlisted / 2 cases)',
    ]
    assert.equal(extractFailingTests(log(MAX_FAILING_TESTS + 5)).length, MAX_FAILING_TESTS)
    assert.equal(extractFailingTests(log(MAX_FAILING_TESTS - 1)).length, MAX_FAILING_TESTS)
    assert.deepEqual(extractFailingTests(log(1)), [
      'tests/ui/a-ux.test.ts :: case 0',
      'tests/ui/b-browser.test.ts',
    ])
  })

  for (const refGone of [false, true])
    it(`a red on a head that already contains the landed fix is healed again (heal ref gone: ${refGone})`, async t => {
      const sb = sandbox(t)
      const file = 'tests/ui/a-ux.test.ts'
      sb.redTests(501, [[file]])
      const first = await sb.heal(5)
      assert.equal(first.json.status, 'HEAL_ENQUEUED', JSON.stringify(first.json))
      // The train lands the fix and keeps its ticket; the next run on that head fails on the same file.
      sb.settle('agents/ci-heal-501', { state: 'landed', status: 'MERGED' })
      sb.git('merge', '-q', '--ff-only', first.json.sha)
      sb.git('update-ref', 'refs/remotes/origin/main', first.json.sha)
      if (refGone) sb.git('branch', '-q', '-D', 'agents/ci-heal-501')
      sb.redTests(502, [[file]], first.json.sha)
      const again = await sb.heal(5)
      assert.equal(again.json.status, 'HEAL_ENQUEUED', JSON.stringify(again.json))
      assert.equal(sb.dispatches().length, 2)
      assert.ok(sb.prompt(502, again.json.attempt).includes(file))
    })

  it('a queue document of any size is read: the tick waits on the live ticket, never a FAULT', async t => {
    const sb = sandbox(t)
    assert.equal((await sb.heal(2)).json.status, 'HEAL_ENQUEUED')
    // 2026-12-26: the train's 13.6 MB document overran the 8 MiB read, so no red with a handed-off fix was ever healed.
    sb.settle(HEAL_BRANCH, { lease: 'x'.repeat(20 * 1024 * 1024) } as object)
    const waiting = await sb.heal(2)
    assert.equal(waiting.json.status, 'NOOP_HEAL_ENQUEUED', waiting.stderr.slice(-400))
  })
})
