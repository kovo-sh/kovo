/**
 * scripts/merge-batch.mjs --push against an origin that refuses the landing (secret-scanning push protection,
 * modelled by a bare origin whose pre-receive hook prints the protection message and exits 1): the refusal is a
 * typed landing incident — exactly one `LANDING_PUSH_BLOCKED reason=<class>`, no local landing, no second landing,
 * ledgered so `merge-queue-daemon.mjs --status` shows it — and the next landing that reaches origin resolves it.
 * Hermetic: real temp git repo + real bare origin + real git processes; real-process runs of both scripts.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const inc = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-push-incident.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'incident-test',
  GIT_AUTHOR_EMAIL: 'incident@test.local',
  GIT_COMMITTER_NAME: 'incident-test',
  GIT_COMMITTER_EMAIL: 'incident@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const PROTECTION_HOOK = `#!/bin/sh
echo "error: GH013: Repository rule violations found for refs/heads/main." >&2
echo "- GITHUB PUSH PROTECTION: Push cannot contain secrets" >&2
exit 1
`

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Repo with branches `names` off main, a bare origin at main, and a toggleable push-protection hook on origin. */
function setup(t: TestContext, names: readonly string[]) {
  const repo = tmp(t, 'kovo-incident-repo-')
  const stateDir = tmp(t, 'kovo-incident-state-')
  const origin = join(tmp(t, 'kovo-incident-origin-'), 'origin.git')
  const gitIn =
    (cwd: string) =>
    (...args: string[]) => {
      const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const name of names) {
    git('checkout', '-q', '-b', name, 'main')
    writeFileSync(join(repo, `${name}.txt`), `${name}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', name)
  }
  git('checkout', '-q', 'main')
  assert.equal(spawnSync('git', ['init', '-q', '--bare', origin], { env: GIT_ENV }).status, 0)
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  const hook = join(origin, 'hooks', 'pre-receive')
  const protect = (on: boolean) => {
    if (!on) return rmSync(hook, { force: true })
    writeFileSync(hook, PROTECTION_HOOK)
    chmodSync(hook, 0o755)
  }
  const originMain = () => gitIn(origin)('rev-parse', 'main')
  return { repo, stateDir, git, originMain, protect }
}

function runMergeBatchCli(t: TestContext, env: ReturnType<typeof setup>, branches: string[]) {
  return spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts', 'merge-batch.mjs'),
      ...branches,
      '--push',
      '--remote-gate',
      'off',
      '--no-opus-review',
      '--json',
    ],
    {
      cwd: env.repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        ...GIT_ENV,
        KOVO_MERGE_BATCH_GATE_CMD: 'true',
        KOVO_GATE_STATE_DIR: env.stateDir,
        KOVO_MERGE_LOCK_DIR: join(tmp(t, 'kovo-incident-lock-'), 'merge.lock'),
        KOVO_MERGE_NO_PUSH: '',
      },
    },
  )
}

function runStatusCli(env: ReturnType<typeof setup>, json: boolean) {
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs'), '--status', ...(json ? ['--json'] : [])],
    {
      cwd: env.repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: { ...GIT_ENV, KOVO_GATE_STATE_DIR: env.stateDir },
    },
  )
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  return r.stdout
}

const blockedLines = (text: string) => [...text.matchAll(/^LANDING_PUSH_BLOCKED reason=(\S+)/gm)]

describe('landing push incident: a refusing origin halts the train', () => {
  test('real process: push protection -> one LANDING_PUSH_BLOCKED, no landing, --status shows it; a later push resolves it', t => {
    const env = setup(t, ['b1'])
    env.protect(true)
    const before = env.git('rev-parse', 'main')
    const r = runMergeBatchCli(t, env, ['b1'])
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
    const s = JSON.parse(r.stdout)
    assert.equal(s.results[0].status, 'FF_FAILED')
    assert.match(s.results[0].note, /LANDING_PUSH_BLOCKED reason=push_protection/)
    assert.deepEqual(
      blockedLines(r.stderr).map(m => m[1]),
      ['push_protection'],
      `exactly one incident line:\n${r.stderr}`,
    )
    assert.equal(env.git('rev-parse', 'main'), before, 'no local-only landing')
    assert.equal(env.originMain(), before)
    assert.doesNotMatch(r.stderr, /LANDING_PUSHED|push manually/)

    const ledger = inc.readLandingPushIncident(env.stateDir)
    assert.equal(ledger.reason, 'push_protection')
    assert.equal(ledger.sha, env.git('rev-parse', 'b1'))
    assert.deepEqual(ledger.branches, ['b1'])
    assert.match(
      runStatusCli(env, false),
      /^ {2}LANDING_PUSH_BLOCKED reason=push_protection base=main .*landings halted/m,
    )
    assert.equal(JSON.parse(runStatusCli(env, true)).landingPushBlocked.reason, 'push_protection')

    env.protect(false) // operator resolved the refusal: the next landing reaches origin and clears the incident
    const again = runMergeBatchCli(t, env, ['b1'])
    assert.equal(again.status, 0, `${again.stdout}\n${again.stderr}`)
    assert.deepEqual(JSON.parse(again.stdout).merged, ['b1'])
    assert.match(again.stderr, /^LANDING_PUSH_UNBLOCKED reason=push_protection /m)
    assert.equal(env.originMain(), env.git('rev-parse', 'main'))
    assert.ok(!existsSync(join(env.stateDir, inc.LANDING_PUSH_INCIDENT_FILE)))
    assert.doesNotMatch(runStatusCli(env, false), /LANDING_PUSH_BLOCKED/)
  })

  test('two landings in one run: the first refusal blocks; the second landing is never pushed', async t => {
    const env = setup(t, ['b1', 'b2'])
    env.protect(true)
    const before = env.git('rev-parse', 'main')
    const pushes: string[][] = []
    const runHook = (cmd: string, args: string[], o: { cwd: string }) => {
      if (cmd === 'git' && args[0] === 'push') pushes.push(args)
      return spawnSync(cmd, args, { cwd: o.cwd, encoding: 'utf8', env: GIT_ENV })
    }
    const files = (sha: string) => new Set(env.git('ls-tree', '--name-only', sha).split('\n'))
    // The combined batch is red, each solo is green: two separate landings.
    const gate = async ({ tipSha }: { tipSha: string }) => {
      const f = files(tipSha)
      if (!(f.has('b1.txt') && f.has('b2.txt'))) return { ok: true, host: 'mock' }
      const logPath = join(env.stateDir, 'gate.log')
      writeFileSync(logPath, 'FAIL tests/pair.test.ts\n')
      return { ok: false, host: 'mock', logPath }
    }
    const lines: string[] = []
    const write = process.stderr.write
    process.stderr.write = ((c: string | Uint8Array) => (
      lines.push(String(c)),
      true
    )) as typeof process.stderr.write
    let s
    try {
      s = await mb.runMergeBatch(
        {
          repo: env.repo,
          base: 'main',
          remoteGate: 'off',
          stateDir: env.stateDir,
          branches: ['b1', 'b2'],
          push: true,
          opusReview: false,
        },
        {
          gate,
          runHook,
          skipSync: true,
          kernelReview: () => ({ ok: true }),
          landingChecks: async () => ({ ok: true }),
          rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
          pickSoloFanoutHosts: async () => ['w1', 'w2'],
          pickBisectHosts: async () => ['w1', 'w2'],
        },
      )
    } finally {
      process.stderr.write = write
    }
    const stderr = lines.join('')
    assert.equal(pushes.length, 1, `one push attempt, never a second landing:\n${stderr}`)
    assert.equal(blockedLines(stderr).length, 1, stderr)
    assert.deepEqual(s.merged, [])
    for (const row of s.results) assert.equal(row.status, 'FF_FAILED')
    assert.equal(env.git('rev-parse', 'main'), before, 'local main never stacked a landing')
    assert.equal(s.hooks, undefined, 'no end-of-run catch-up push past the incident')
  })

  test('classifyPushFailure reads git per-ref status tokens', () => {
    assert.equal(
      inc.classifyPushFailure(
        'remote: error: GH013\nTo github.com:o/r.git\n ! [remote rejected] abc -> main (push declined due to repository rule violations)\n',
      ),
      'push_protection',
    )
    assert.equal(
      inc.classifyPushFailure(' ! [rejected]        abc -> main (non-fast-forward)\n'),
      'non_fast_forward',
    )
    assert.equal(
      inc.classifyPushFailure('fatal: Authentication failed for https://example.invalid/'),
      'transport',
    )
  })

  test('a malformed ledger is still an open incident', t => {
    const dir = tmp(t, 'kovo-incident-ledger-')
    assert.equal(inc.readLandingPushIncident(dir), null)
    writeFileSync(join(dir, inc.LANDING_PUSH_INCIDENT_FILE), '{not json')
    assert.equal(inc.readLandingPushIncident(dir).reason, 'ledger_unreadable')
  })
})
