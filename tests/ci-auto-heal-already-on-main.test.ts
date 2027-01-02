/**
 * A CI heal whose fix landed on main after the failed run's head but before the heal started: the heal dispatch carries
 * that head (`--already-fixed-after-sha`), its brief declares the failing tests as the `## Deliverable Check`, and a
 * dispatcher that proved ALREADY_ON_MAIN ends the heal HEAL_ALREADY_ON_MAIN: no enqueue, no merge, no further attempt.
 * Real processes: scripts/ci-auto-heal.mjs --heal against a sandbox repo, a `gh` shim and stub dispatch / queue CLIs,
 * and scripts/kovo-dispatch.mjs --dry-run for the flag. No network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { it, type TestContext } from 'node:test'
import { parseDeliverableCheck } from '../scripts/lib/cutover-manifest-check.mts'
import { buildHealPrompt } from '../scripts/lib/ci-heal-prompt.mts'
import { formatNoCommitsLine } from '../scripts/lib/no-commits-outcome.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const RUN_ID = 50377221448
const STREAM = `ci-heal-${RUN_ID}`
const TEST_FILE = 'tests/x.test.ts'

const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-on-main-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

it('a proven ALREADY_ON_MAIN ends the heal: anchored dispatch, nothing enqueued, one attempt', t => {
  const dir = scratch(t)
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  mkdirSync(state)
  const dispatchLog = join(dir, 'dispatch.log')
  const enqueueLog = join(dir, 'enqueue.log')
  const proof = formatNoCommitsLine(STREAM, {
    kind: 'already_on_main',
    verifiedBy: 'cited_ancestor_and_deliverable',
    citedSha: 'c'.repeat(40),
  })
  const logArgv = (file: string) =>
    `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(file)}, process.argv.slice(2).join(' ') + '\\n')\n`
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    `${logArgv(dispatchLog)}process.stderr.write(${JSON.stringify(`${proof}\n`)})\n`,
  )
  writeFileSync(join(root, 'scripts', 'lib', 'merge-train-queue.mjs'), logArgv(enqueueLog))
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const head = git('rev-parse', 'HEAD')
  git('branch', `agents/${STREAM}`)
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const steps = [{ name: 'Run tsc', conclusion: 'failure' }]
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify({ jobs: [{ name: 'typecheck', conclusion: 'failure', steps }] }),
    '--log-failed': 'typecheck\tRun tsc\t2026-12-18T20:09:00.000Z error TS2322: bad type\n',
  }
  const gh = join(dir, 'fake-gh')
  writeFileSync(
    gh,
    `#!${process.execPath}\nconst replies = ${JSON.stringify(replies)}\n` +
      "process.stdout.write(replies[process.argv[3] === 'list' ? 'list' : process.argv.at(-1)])\n",
    { mode: 0o755 },
  )
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/ci-auto-heal.mjs'), '--root', root, '--heal', '--json'],
    {
      env: {
        ...baseEnv(),
        KOVO_GH_BIN: gh,
        KOVO_CI_HEAL_STATE_DIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
      },
      encoding: 'utf8',
      timeout: 15_000,
    },
  )
  const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}')
  assert.deepEqual([r.status, out.status], [0, 'HEAL_ALREADY_ON_MAIN'], r.stderr)
  const dispatches = readFileSync(dispatchLog, 'utf8').trim().split('\n')
  assert.equal(dispatches.length, 1)
  assert.match(dispatches[0]!, new RegExp(` --already-fixed-after-sha ${head}( |$)`))
  const enqueues = existsSync(enqueueLog) ? readFileSync(enqueueLog, 'utf8') : ''
  assert.doesNotMatch(enqueues, /^enqueue /m)
  const saved = JSON.parse(readFileSync(join(state, 'ci-heal-state.json'), 'utf8'))
  const attempts = saved.runs[String(RUN_ID)].attempts as { outcome: string; reason: string }[]
  assert.deepEqual(
    attempts.map(a => [a.outcome, a.reason]),
    [['already_on_main', proof]],
  )
})

it('the dispatcher carries the flag into the job plan and refuses anything but a full sha', t => {
  const dir = scratch(t)
  const promptFile = join(dir, 'brief.md')
  // Its own registry: a gate host's compute-pool.json may disable `local`.
  const env = hermeticHostEnv(join(dir, 'host'), {
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local' }]),
  })
  writeFileSync(promptFile, '# Stream: x\n\nFix the failing test.\n')
  const sha = 'a'.repeat(40)
  const dry = (value: string) =>
    spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'),
        ...['--stream', 'x', '--prompt-file', promptFile, '--pool', 'local', '--hold'],
        ...['--already-fixed-after-sha', value, '--dry-run', '--json'],
      ],
      { cwd: REPO_ROOT, env, encoding: 'utf8' },
    )
  const ok = dry(sha)
  assert.equal(ok.status, 0, ok.stderr)
  assert.match(ok.stdout, new RegExp(`"alreadyFixedAfterSha": ?"${sha}"`))
  const bad = dry('main')
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /alreadyFixedAfterSha must be a full 40-hex commit sha/)
})

it('the heal brief declares the failing tests as its check only when they are the whole failure', () => {
  const failedJob = (failingTests: string[]) => ({
    jobName: 'tests',
    failedSteps: ['Run tests'],
    failingTests,
    errorSnippet: [],
  })
  const manifest = (jobs: ReturnType<typeof failedJob>[], extra: object = {}, ciOnly = false) =>
    parseDeliverableCheck(
      buildHealPrompt({
        dossier: {
          ...{ runId: '1', headSha: 'c'.repeat(40), url: '', suspectCommits: [] },
          failedJobs: jobs,
          ...extra,
        },
        ...{ attempt: 1, maxAttempts: 3, branch: 'main', stream: 'x', ciOnly },
      }),
    )
  const named = failedJob([`${TEST_FILE} :: case one`, TEST_FILE])
  const present = manifest([named])
  assert.equal(present.kind, 'present')
  assert.deepEqual(present.kind === 'present' && present.manifest.exit_commands.map(c => c.cmd), [
    ['npx', 'tsx', '--test', TEST_FILE],
  ])
  assert.equal(manifest([named, failedJob([])]).kind, 'absent', 'a job that names no test')
  assert.equal(manifest([named], { logUnreadable: 'truncated' }).kind, 'absent')
  assert.equal(manifest([named], {}, true).kind, 'absent', 'a GitHub-only failure')
})
