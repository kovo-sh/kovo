/**
 * ci-auto-heal hands a green-main heal to the merge train. merge-stream.sh waits on `merge-queue.lock`, which the
 * standing train consumer holds while its queue is non-empty: a heal landing through it on a busy train blocked the
 * oneshot service for the whole lock wait (its timer went silent for 30 min, twice). With no red lock on disk the heal
 * branch is now enqueued (`merge-train-queue.mjs enqueue --branch <b> --sha <full sha> --priority normal`) and the job
 * ends HEAL_ENQUEUED: no merge-stream, no lock wait, no own `git push`. A refused enqueue settles the attempt
 * `enqueue_failed` with its output. A waivable red lock still lands through merge-stream `--clear-red-lock-if <id>`.
 * Real process: scripts/ci-auto-heal.mjs --heal against a sandbox git repo, a `gh` shim, a stub kovo-dispatch.mjs,
 * a stub merge-stream.sh and a stub merge-train-queue.mjs (each records its argv); no network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { MAIN_RED_LOCK_SOURCE } from '../scripts/lib/merge-batch-main-red.mts'
import { PRIVATE_SOURCES } from './helpers/private-sources.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CI_HEAL = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const RUN_ID = 50377221447
const HEAL_BRANCH = `agents/ci-heal-${RUN_ID}`

const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

/** `enqueueBody`: the stub merge-train-queue.mjs body after it logs its argv. */
function sandbox(t: TestContext, enqueueBody: string) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-enqueue-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  mkdirSync(state)
  const logs = {
    dispatch: join(dir, 'dispatch.log'),
    merge: join(dir, 'merge.log'),
    enqueue: join(dir, 'enqueue.log'),
  }
  const logArgv = (file: string) =>
    `require('node:fs').appendFileSync(${JSON.stringify(file)}, process.argv.slice(2).join(' ') + '\\n')`
  // The heal worker succeeds: every attempt reaches the landing step.
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    `import { createRequire } from 'node:module'\nconst require = createRequire(import.meta.url)\n${logArgv(logs.dispatch)}\n`,
  )
  writeFileSync(
    join(root, 'scripts', 'lib', 'merge-train-queue.mjs'),
    [
      "import { createRequire } from 'node:module'",
      'const require = createRequire(import.meta.url)',
      logArgv(logs.enqueue),
      // `status` reads the train ticket back: the queue holds the enqueued heal head, still queued.
      "if (process.argv[2] === 'status') {",
      `  const sha = require('node:child_process').execFileSync('git', ['-C', ${JSON.stringify(root)}, 'rev-parse', ${JSON.stringify(HEAL_BRANCH)}], { encoding: 'utf8' }).trim()`,
      `  process.stdout.write(JSON.stringify({ schema: 1, entries: [{ branch: ${JSON.stringify(HEAL_BRANCH)}, sha, state: 'queued' }] }) + '\\n')`,
      '  process.exit(0)',
      '}',
      enqueueBody,
    ].join('\n'),
  )
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  writeFileSync(
    join(root, 'scripts', 'merge-stream.sh'),
    [
      `echo "$*" >> ${JSON.stringify(logs.merge)}`,
      `echo '{"status":"BLOCKED_RED_MAIN","reason":"main locked red"}'`,
      'exit 1',
    ].join('\n'),
  )
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const head = git('rev-parse', 'HEAD')
  git('branch', HEAL_BRANCH)
  git('branch', `${HEAL_BRANCH}-owned`)
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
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
    '--log-failed': 'typecheck\tRun tsc\t2026-12-18T20:09:00.000Z error TS2322: bad type\n',
  }
  const gh = join(dir, 'fake-gh')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      `const replies = ${JSON.stringify(replies)}`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
      'if (!(key in replies)) process.exit(1)',
      'process.stdout.write(replies[key])',
    ].join('\n'),
    { mode: 0o755 },
  )
  const env: Record<string, string | undefined> = {
    ...baseEnv(),
    KOVO_GH_BIN: gh,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_PRIVATE_SOURCES: PRIVATE_SOURCES, // a heal that pushes checks for private content first
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
  }
  const heal = (maxAttempts = 1) => {
    const r = spawnSync(
      process.execPath,
      [CI_HEAL, '--root', root, '--heal', '--max-attempts', String(maxAttempts), '--json'],
      { env, encoding: 'utf8', timeout: 15_000 },
    )
    assert.equal(r.error, undefined)
    return {
      code: r.status,
      stderr: r.stderr,
      json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}'),
    }
  }
  const lines = (file: string) =>
    existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n') : []
  const attempts = () => {
    const st = JSON.parse(readFileSync(join(state, 'ci-heal-state.json'), 'utf8')) as {
      runs: Record<
        string,
        { attempts: Record<string, unknown>[]; ownedFix?: Record<string, unknown> }
      >
    }
    return st.runs[String(RUN_ID)]!
  }
  const lockFile = join(state, 'main-red.lock')
  const lock = () =>
    stampRedLock(
      lockFile,
      `locked_at=2026-12-18T20:10:00Z\nbase=main\nsha=${head}\nreason=gate red\nsource=${MAIN_RED_LOCK_SOURCE}\n`,
      'create',
    )
  return {
    head,
    env,
    heal,
    attempts,
    lock,
    lockFile,
    dispatches: () => lines(logs.dispatch),
    merges: () => lines(logs.merge),
    enqueues: () => lines(logs.enqueue),
  }
}

const TICKET = (sha: string) =>
  JSON.stringify({ branch: HEAL_BRANCH, sha, state: 'queued', enqueued: true })

it('green main: the heal branch is enqueued on the train (no merge-stream, no push) and ends HEAL_ENQUEUED', t => {
  const sb = sandbox(
    t,
    `process.stdout.write('pre-enqueue check ok\\n' + ${JSON.stringify(TICKET('SHA'))}.replace('SHA', process.argv[process.argv.indexOf('--sha') + 1]) + '\\n')`,
  )
  const r = sb.heal()
  assert.equal(r.code, 0, r.stderr)
  assert.equal(r.json.status, 'HEAL_ENQUEUED', JSON.stringify(r.json))
  assert.deepEqual([r.json.attempt, r.json.branch, r.json.sha], [1, HEAL_BRANCH, sb.head])
  assert.deepEqual(sb.enqueues(), [
    `enqueue --branch ${HEAL_BRANCH} --sha ${sb.head} --priority normal`,
  ])
  assert.deepEqual(
    sb.merges(),
    [],
    'never merge-stream (and its merge-queue.lock wait) on a green main',
  )
  assert.match(
    r.stderr,
    new RegExp(`^HEAL_ENQUEUED run=${RUN_ID} branch=${HEAL_BRANCH} sha=${sb.head}$`, 'm'),
  )
  const rec = sb.attempts().attempts
  assert.deepEqual(
    rec.map(a => [a.n, a.outcome, a.sha, (a.ticket as { state?: string }).state]),
    [[1, 'enqueued', sb.head, 'queued']],
  )
  // The next tick reads the train ticket back: no second dispatch while the train holds it queued.
  const again = sb.heal()
  assert.equal(again.json.status, 'NOOP_HEAL_ENQUEUED', JSON.stringify(again.json))
  assert.deepEqual([again.json.ticket.state, again.json.ticket.sha], ['queued', sb.head])
  assert.equal(sb.dispatches().length, 1)
  assert.deepEqual(sb.enqueues().slice(1), ['status'])
})

it('a refused enqueue settles the attempt enqueue_failed with its output, never silently', t => {
  const sb = sandbox(
    t,
    "process.stderr.write('merge-train: ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL branch=x\\n'); process.exit(1)",
  )
  const r = sb.heal()
  assert.equal(r.json.status, 'COORDINATOR_ESCALATE', JSON.stringify(r.json))
  assert.equal(sb.merges().length, 0)
  const run = sb.attempts()
  assert.deepEqual(
    run.attempts.map(a => [a.n, a.outcome, a.step, a.exitCode]),
    [[1, 'enqueue_failed', 'enqueue', 1]],
  )
  assert.match(String(run.attempts[0]!.reason), /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL/)
  assert.equal(sb.enqueues().length, 2, 'attempt 1 and the owned fix each tried the train once')
  assert.equal(run.ownedFix?.status, 'failed')
  assert.match(String(run.ownedFix?.detail), /^enqueue_failed: .*ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL/)
})

it('a waivable red lock still lands through merge-stream --clear-red-lock-if <lock id>, never the train', t => {
  const sb = sandbox(t, 'process.exit(0)')
  const stamped = sb.lock()
  assert.equal(stamped.outcome, 'created')
  const r = sb.heal()
  assert.equal(r.json.status, 'HEAL_STOPPED_RED_MAIN', JSON.stringify(r.json))
  assert.deepEqual(sb.enqueues(), [])
  assert.equal(sb.merges().length, 1)
  assert.match(
    sb.merges()[0]!,
    new RegExp(`^${HEAL_BRANCH} .*--clear-red-lock-if ${readRedLock(sb.lockFile)?.token} `),
  )
})

it('no verdict of the train on private content costs no try, however often, and unusable sources no dispatch', t => {
  const sb = sandbox(
    t,
    "process.stderr.write('merge-train: ENQUEUE_REFUSED_PRIVATE_UNCHECKED sha=x\\n'); process.exit(75)",
  )
  for (let tick = 1; tick <= 3; tick++) {
    const r = sb.heal()
    assert.deepEqual([r.code, r.json.status, r.json.attempt], [0, 'HEAL_DEFERRED', 1], r.stderr)
    assert.equal(sb.dispatches().length, tick)
  }
  assert.equal(sb.attempts().ownedFix, undefined)

  // The sources are broken already when the tick starts: no worker is started for a heal nobody could land.
  const broken = `${sb.lockFile}.sources.json`
  writeFileSync(broken, '{')
  const usable = sb.env.KOVO_PRIVATE_SOURCES
  sb.env.KOVO_PRIVATE_SOURCES = broken
  const r = sb.heal()
  assert.equal(r.json.status, 'HEAL_DEFERRED', r.stderr)
  assert.match(r.json.reason, /private content not checked/)
  assert.equal(sb.dispatches().length, 3)
  // A host without a sources file lets the train check.
  sb.env.KOVO_PRIVATE_SOURCES = `${broken}.none`
  sb.heal()
  assert.equal(sb.dispatches().length, 4)
  sb.env.KOVO_PRIVATE_SOURCES = usable
})

it('a train that gave no verdict for another reason gives the try back once', t => {
  const sb = sandbox(t, "process.stderr.write('TICKET_BEING_LANDED\\n'); process.exit(75)")
  assert.equal(sb.heal().json.status, 'HEAL_DEFERRED')
  assert.equal(sb.heal().json.status, 'HEAL_DEFERRED')
  assert.equal(sb.heal().json.attempt, 'owned')
})
