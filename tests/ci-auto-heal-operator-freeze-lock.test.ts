// A CI heal lands with `--clear-red-lock-if <token>` over the main-red.lock it observed before dispatch. It may only
// waive a lock raised by a CI / merge-train signal (`ciHealMayWaiveRedLock`); an operator freeze (source=manual, a
// bare `--set-red-lock` hold, an unknown writer) blocks the heal: HEAL_BLOCKED_OPERATOR_LOCK, exit 3, nothing
// dispatched, no attempt burned, the lock byte-identical.
// Real process: spawns scripts/ci-auto-heal.mjs --heal against a real git repo + bare origin, a `gh` shim, and
// `node` / `bash` PATH shims that stand in for kovo-dispatch.mjs / merge-stream.sh (everything else runs for real).
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  ciHealMayWaiveRedLock,
  readRedLock,
  stampRedLock,
} from '../scripts/lib/main-red-lock-ownership.mts'
import { MAIN_RED_LOCK_SOURCE } from '../scripts/lib/merge-batch-main-red.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const RUN_ID = 900

const lockBody = (sha: string, source: string | null) =>
  `locked_at=t0\nbase=main\nsha=${sha}\nreason=CI verify.yml run #${RUN_ID} concluded failure on main\n` +
  (source === null ? '' : `source=${source}\n`)

function sandbox(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-operator-freeze-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const origin = join(dir, 'origin.git')
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: root,
      encoding: 'utf8',
      input: '',
    }).trim()
  execFileSync('git', ['init', '-q', '--bare', '-b', 'main', origin])
  execFileSync('git', ['init', '-q', '-b', 'main', root])
  mkdirSync(join(root, 'scripts'))
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [] }),
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'red head')
  const head = git('rev-parse', 'HEAD')
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  git('switch', '-q', '-c', `agents/ci-heal-${RUN_ID}`)
  writeFileSync(join(root, 'fix.txt'), 'fix\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'heal')
  git('switch', '-q', 'main')

  const stateDir = join(dir, 'state')
  mkdirSync(stateDir)
  const lockFile = join(stateDir, 'main-red.lock')
  const calls = join(dir, 'calls.jsonl')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const realBash = execFileSync('sh', ['-c', 'command -v bash'], { encoding: 'utf8' }).trim()
  const shim = (name: string, script: string, real: string) =>
    writeFileSync(
      join(bin, name),
      [
        `#!${process.execPath}`,
        "const { appendFileSync } = require('node:fs')",
        "const { spawnSync } = require('node:child_process')",
        'const a = process.argv.slice(2)',
        `if (a[0] === ${JSON.stringify(script)}) {`,
        `  appendFileSync(${JSON.stringify(calls)}, JSON.stringify({ cmd: ${JSON.stringify(name)}, a }) + '\\n')`,
        `  if (${JSON.stringify(name)} === 'bash') process.stdout.write('{"status":"PASS"}\\n')`,
        '  process.exit(0)',
        '}',
        `const r = spawnSync(${JSON.stringify(real)}, a, { stdio: 'inherit' })`,
        'process.exit(r.status ?? 1)',
      ].join('\n'),
      { mode: 0o755 },
    )
  shim('node', 'scripts/kovo-dispatch.mjs', process.execPath)
  shim('bash', 'scripts/merge-stream.sh', realBash)
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-13T10:00:00Z',
    url: 'https://example.invalid/runs/900',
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
    '--log-failed': 'typecheck\tRun tsc\t2026-12-13T10:01:00.000Z error TS2322: bad type\n',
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
  const heal = () => {
    const res = spawnSync(process.execPath, [SCRIPT, '--root', root, '--heal', '--json'], {
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH ?? ''}`,
        KOVO_GH_BIN: gh,
        KOVO_CI_HEAL_STATE_DIR: stateDir,
        KOVO_GATE_STATE_DIR: stateDir,
        KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
      },
      encoding: 'utf8',
      timeout: 15_000,
    })
    assert.equal(res.error, undefined)
    const json = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}')
    const recorded = existsSync(calls)
      ? readFileSync(calls, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as { cmd: string; a: string[] })
      : []
    const state = JSON.parse(readFileSync(join(stateDir, 'ci-heal-state.json'), 'utf8'))
    return { code: res.status, stderr: res.stderr, json, recorded, state }
  }
  return { head, lockFile, heal }
}

describe('ci-auto-heal never waives an operator freeze lock', () => {
  for (const [label, source] of [
    ['source=manual', 'manual'],
    ['a bare --set-red-lock hold (no source=)', null],
    ['an unknown writer', 'someone_else'],
  ] as const) {
    it(`${label}: HEAL_BLOCKED_OPERATOR_LOCK, exit 3, nothing dispatched, lock byte-identical`, t => {
      const sb = sandbox(t)
      stampRedLock(sb.lockFile, lockBody(sb.head, source), 'replace')
      const before = readFileSync(sb.lockFile)
      const r = sb.heal()
      assert.equal(r.code, 3, r.stderr)
      assert.equal(r.json.status, 'HEAL_BLOCKED_OPERATOR_LOCK', JSON.stringify(r.json))
      assert.ok(r.stderr.includes(`HEAL_BLOCKED_OPERATOR_LOCK run=${RUN_ID}`), r.stderr)
      assert.deepEqual(r.recorded, [], 'no dispatch, no merge-stream landing')
      assert.equal(r.state.consecutive, 0, 'a blocked heal burns no attempt')
      assert.deepEqual(
        readFileSync(sb.lockFile),
        before,
        'the operator freeze stays byte-identical',
      )
    })
  }

  it('clean twin: a ci_check lock is waived by its lockId and cleared after the push', t => {
    const sb = sandbox(t)
    const stamped = stampRedLock(sb.lockFile, lockBody(sb.head, 'ci_check'), 'replace')
    assert.equal(stamped.outcome, 'created')
    const token = readRedLock(sb.lockFile)?.token
    const r = sb.heal()
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.json.status, 'HEALED', JSON.stringify(r.json))
    const merge = r.recorded.find(c => c.cmd === 'bash')
    assert.ok(merge, JSON.stringify(r.recorded))
    assert.equal(merge.a[merge.a.indexOf('--clear-red-lock-if') + 1], token)
    assert.equal(readRedLock(sb.lockFile), null, 'the waived CI lock is cleared by its lockId')
  })
})

describe('ciHealMayWaiveRedLock (the lock primitive owns the allowed-source decision)', () => {
  it('admits CI and merge-train signals, refuses operator / unknown writers', t => {
    const dir = mkdtempSync(join(tmpdir(), 'ci-heal-waivable-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const lockFile = join(dir, 'main-red.lock')
    const verdict = (source: string | null) => {
      stampRedLock(lockFile, lockBody('a'.repeat(40), source), 'replace')
      const lock = readRedLock(lockFile)
      assert.ok(lock)
      return ciHealMayWaiveRedLock(lock)
    }
    for (const source of ['ci_check', 'ci_auto_heal', MAIN_RED_LOCK_SOURCE])
      assert.equal(verdict(source), true, source)
    for (const source of ['manual', 'operator', 'someone_else', null])
      assert.equal(verdict(source), false, String(source))
  })
})
