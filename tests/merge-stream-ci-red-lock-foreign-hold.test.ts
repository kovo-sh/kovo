/**
 * merge-stream.sh step 0 (verify.yml failure -> main-red.lock) must not take over a lock another writer owns.
 * An operator hold (`--set-red-lock`, no `source=`) or a merge-batch `source=merge_batch_main_red` lock must stay
 * byte-identical (same lockId) when a direct-mode run, even `--dry-run`, sees a failed CI run on HEAD: a rewrite
 * to `source=ci_check` hands the hold to the CI auto-clear paths and gives it a fresh lockId, so a pending
 * `--clear-red-lock-if <id>` no longer matches. Clean twins: no lock -> a ci_check lock is created; an
 * existing ci_check lock keeps its id across the re-stamp.
 * The landing side: `--clear-red-lock-if <lockId|none>` waives only the lock carrying that id (ci-auto-heal pins the
 * lock it read before dispatch); a lock replaced meanwhile blocks the landing and survives.
 * Real child processes against a temp git repo with a PATH-shimmed fake gh; no network.
 */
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
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM = join(ROOT, 'scripts/merge-stream.sh')
const LOCK_CLI = join(ROOT, 'scripts/lib/main-red-lock-ownership.mts')
const RUN_ID = 424242

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ci-red-hold-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).stdout.trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '-m', 'base')
  const head = git('rev-parse', 'main')
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-13T10:00:00Z',
    attempt: 1,
  }
  writeFileSync(join(dir, 'runs.json'), JSON.stringify([run]))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const gh = join(bin, 'fake-gh')
  writeFileSync(
    gh,
    `#!/usr/bin/env bash\ncase "$*" in *"run list"*) cat '${join(dir, 'runs.json')}';;` +
      ` *jobs*) echo '{"jobs":[]}';; *) exit 0;; esac\n`,
  )
  writeFileSync(join(bin, 'npx'), '#!/usr/bin/env bash\nexit 1\n')
  chmodSync(gh, 0o755)
  chmodSync(join(bin, 'npx'), 0o755)
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir)
  const lockFile = join(stateDir, 'main-red.lock')
  const env = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_CI_HEAL_STATE_DIR: stateDir,
    KOVO_GH_BIN: gh,
    KOVO_MERGE_SKIP_CI_CHECK: '0',
  }
  const mergeStream = (args: string[], extraEnv: Record<string, string> = {}) =>
    spawnSync('bash', [MERGE_STREAM, ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...env, ...extraEnv },
      timeout: 20_000,
    })
  const lockText = () => (existsSync(lockFile) ? readFileSync(lockFile, 'utf8') : '')
  const stamp = (body: string) => {
    const r = spawnSync(
      process.execPath,
      [LOCK_CLI, 'stamp', '--file', lockFile, '--mode', 'create'],
      {
        input: body,
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim().split(' ')[1] ?? ''
  }
  /** A direct-mode dry run: step 0 queries verify.yml (failed on HEAD) before anything else. */
  const dryRun = () =>
    mergeStream(['main', '--base', 'main', '--gate-cmd', 'true', '--dry-run', '--json'])
  /** A feature branch landed with `--clear-red-lock-if <pin>` (local gate `true`, no CI / kernel / remote steps). */
  const land = (pin: string) => {
    git('checkout', '-qb', 'feat/x')
    writeFileSync(join(repo, 'b.txt'), 'feature\n')
    git('add', '-A')
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '-m', 'feature')
    git('checkout', '-q', 'main')
    const r = mergeStream(
      ['feat/x', '--base', 'main', '--clear-red-lock-if', pin, '--gate-cmd', 'true', '--json'],
      {
        KOVO_MERGE_SKIP_KERNEL_REVIEW: '1',
        KOVO_MERGE_LOCK_DIR: 'off',
        KOVO_NO_REMOTE_SYNC: '1',
        KOVO_MERGE_WARM_SLOTS: '0',
        KOVO_DEFER_RED_LOCK_CLEAR: '',
      },
    )
    const json = JSON.parse(r.stdout.trim().split('\n').pop() || '{}') as { status?: string }
    return { r, json, main: () => git('rev-parse', 'main') }
  }
  return { head, stateDir, lockText, stamp, mergeStream, dryRun, land }
}

const field = (text: string, key: string) =>
  new RegExp(`^${key}=(.*)$`, 'm').exec(text)?.[1] ?? null

test('an operator --set-red-lock hold survives a failed-CI dry run byte-identical (no source=ci_check takeover)', t => {
  const f = fixture(t)
  const set = f.mergeStream(['--set-red-lock', 'operator hold: investigating'])
  assert.equal(set.status, 0, set.stderr)
  const hold = f.lockText()
  assert.equal(field(hold, 'source'), null, 'manual hold has no source=')
  assert.ok(field(hold, 'lockId'), hold)

  f.dryRun()
  const after = f.lockText()
  assert.equal(field(after, 'source'), null, `manual hold rewritten as CI lock:\n${after}`)
  assert.equal(after, hold)
})

test('a merge_batch_main_red lock keeps its lockId (red-revert --clear-red-lock-if token) through a failed-CI dry run', t => {
  const f = fixture(t)
  f.stamp(
    `locked_at=t0\nbase=main\nsha=${f.head}\nreason=merge batch landed red\nsource=merge_batch_main_red\n`,
  )
  const before = f.lockText()
  const id = field(before, 'lockId')
  assert.ok(id, before)

  f.dryRun()
  const after = f.lockText()
  assert.equal(field(after, 'source'), 'merge_batch_main_red', after)
  assert.equal(field(after, 'lockId'), id)
})

test('clean twin: no lock -> a failed CI run on HEAD creates a source=ci_check lock', t => {
  const f = fixture(t)
  f.dryRun()
  const text = f.lockText()
  assert.equal(field(text, 'source'), 'ci_check', text)
  assert.equal(field(text, 'sha'), f.head)
  assert.match(
    text,
    new RegExp(`^reason=CI verify\\.yml run #${RUN_ID} concluded failure on main$`, 'm'),
  )
})

test('clean twin: an existing ci_check lock is re-stamped with the same lockId', t => {
  const f = fixture(t)
  f.stamp(
    `locked_at=t0\nbase=main\nsha=${f.head}\nreason=CI verify.yml run #${RUN_ID} concluded failure on main\nsource=ci_check\n`,
  )
  const id = field(f.lockText(), 'lockId')
  assert.ok(id)
  f.dryRun()
  const after = f.lockText()
  assert.equal(field(after, 'source'), 'ci_check')
  assert.equal(field(after, 'lockId'), id)
  assert.notEqual(field(after, 'locked_at'), 't0', 'same-source re-stamp refreshes the body')
})

const CI_LOCK = (head: string) =>
  `locked_at=t0\nbase=main\nsha=${head}\nreason=CI verify.yml run #${RUN_ID} concluded failure on main\nsource=ci_auto_heal\n`

test('--clear-red-lock-if <id>: the pinned lock is waived and cleared on PASS', t => {
  const f = fixture(t)
  const id = f.stamp(CI_LOCK(f.head))
  const { r, json, main } = f.land(id)
  assert.equal(json.status, 'PASS', `${r.stdout}\n${r.stderr}`)
  assert.notEqual(main(), f.head, 'main advanced')
  assert.equal(f.lockText(), '', 'the pinned lock is cleared')
})

test('--clear-red-lock-if <id>: a lock replaced since the pin blocks the landing and stays byte-identical', t => {
  const f = fixture(t)
  const pinned = f.stamp(CI_LOCK(f.head))
  const set = f.mergeStream(['--set-red-lock', 'operator hold'])
  assert.equal(set.status, 0, set.stderr)
  const hold = f.lockText()
  assert.notEqual(field(hold, 'lockId'), pinned)
  const { r, json, main } = f.land(pinned)
  assert.equal(json.status, 'BLOCKED_RED_MAIN', `${r.stdout}\n${r.stderr}`)
  assert.equal(main(), f.head, 'main not moved')
  assert.equal(f.lockText(), hold)
})

test('--clear-red-lock-if none: any lock on disk blocks; a malformed pin is a usage error', t => {
  const f = fixture(t)
  f.stamp(CI_LOCK(f.head))
  const before = f.lockText()
  const { r, json, main } = f.land('none')
  assert.equal(json.status, 'BLOCKED_RED_MAIN', `${r.stdout}\n${r.stderr}`)
  assert.equal(main(), f.head)
  assert.equal(f.lockText(), before)
  const bad = f.mergeStream(['feat/x', '--clear-red-lock-if', 'rl-nothex', '--json'])
  assert.equal(bad.status, 2, bad.stderr)
})

// QA-03aad72e4: the LOCAL_GREEN_CI_TIMEOUT notice path clears a red lock only through the primitive's writer check
// (`clear --ci-run`), never by matching reason text — a foreign lock whose reason quotes the run must survive.
const RUN_REASON = `reason=CI verify.yml run #${RUN_ID} concluded failure on main`
function localGreen(f: ReturnType<typeof fixture>) {
  const state = {
    runs: { [RUN_ID]: { classification: { status: 'LOCAL_GREEN_CI_TIMEOUT', runAttempt: 1 } } },
  }
  writeFileSync(join(f.stateDir, 'ci-heal-state.json'), JSON.stringify(state))
}

for (const [label, body] of [
  ['merge_batch_main_red', `${RUN_REASON}\nsource=merge_batch_main_red\n`],
  ['operator hold (no source=)', `${RUN_REASON}\n`],
] as const) {
  test(`local-green CI notice keeps a ${label} lock whose reason quotes the run`, t => {
    const f = fixture(t)
    localGreen(f)
    f.stamp(`locked_at=t0\nbase=main\nsha=${f.head}\n${body}`)
    const before = f.lockText()
    f.dryRun() // --json: progress goes to the quiet log, so judge the lock file
    assert.equal(f.lockText(), before)
  })
}

test('clean twin: local-green CI notice clears the ci_check lock for that run', t => {
  const f = fixture(t)
  localGreen(f)
  f.stamp(`locked_at=t0\nbase=main\nsha=${f.head}\n${RUN_REASON}\nsource=ci_check\n`)
  f.dryRun()
  assert.equal(f.lockText(), '')
})
