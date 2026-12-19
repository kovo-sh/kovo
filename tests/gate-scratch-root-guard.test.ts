/**
 * GATE-SCRATCH-ROOT (scripts/worker-gate.sh): a gate scratch root inside a foreign git work tree (a stray
 * `$HOME/.git`) is an infra fault — exit 75, `INFRA_FAULT setup`, no worker-gate verdict line, so the merge train's
 * InfraVerdict path retries elsewhere instead of blaming a suite. A scratch root inside the gate checkout itself
 * passes. Real `worker-gate.sh --preflight` processes against throwaway repos under ~/.cache/kovo/tmp.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const WORKER_GATE = join(REPO_ROOT, 'scripts/worker-gate.sh')
const SCRATCH_ROOT = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
const VERDICT_RE = /^worker-gate: (?:PREFLIGHT )?(?:PASS|FAIL) \(\d+s/m
const BASE_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_PREFLIGHT_SKIP_TESTS: '1',
}
for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_CEILING_DIRECTORIES']) delete BASE_ENV[k]

function gitInit(dir: string): void {
  const r = spawnSync('git', ['-C', dir, 'init', '-q'], { env: BASE_ENV, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
}

/** `stray-home/` is an unborn `git init` repo (what a stray $HOME/.git leaves) holding a scratch root. */
function lab(t: TestContext) {
  mkdirSync(SCRATCH_ROOT, { recursive: true })
  const root = mkdtempSync(join(SCRATCH_ROOT, 'gate-scratch-guard-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const stray = join(root, 'stray-home')
  const strayScratch = join(stray, '.cache', 'kovo', 'tmp')
  mkdirSync(strayScratch, { recursive: true })
  gitInit(stray)
  return { root, stray, strayScratch }
}

const gate = (cwd: string, script: string, env: NodeJS.ProcessEnv) =>
  spawnSync('bash', [script, '--preflight'], {
    cwd,
    encoding: 'utf8',
    timeout: 30_000,
    env: { ...BASE_ENV, ...env },
  })

describe('worker-gate.sh scratch-root guard', () => {
  test('a scratch root under a stray enclosing repo stops the gate: exit 75, INFRA_FAULT, no verdict', t => {
    const l = lab(t)
    const r = gate(REPO_ROOT, WORKER_GATE, { KOVO_TMPDIR: l.strayScratch })
    assert.equal(r.status, 75, r.stdout + r.stderr)
    assert.match(
      r.stderr,
      /^worker-gate: INFRA_FAULT setup: gate scratch root .* inside foreign git work tree /m,
    )
    assert.ok(r.stderr.includes(`Move ${l.stray}/.git aside.`), r.stderr)
    assert.doesNotMatch(r.stdout + r.stderr, VERDICT_RE)
  })

  test('an inherited GIT_DIR / GIT_CEILING_DIRECTORIES cannot hide the stray repo', t => {
    const l = lab(t)
    const r = gate(REPO_ROOT, WORKER_GATE, {
      KOVO_TMPDIR: l.strayScratch,
      GIT_DIR: join(REPO_ROOT, '.git'),
      GIT_CEILING_DIRECTORIES: l.root,
    })
    assert.equal(r.status, 75, r.stdout + r.stderr)
    assert.match(r.stderr, /^worker-gate: INFRA_FAULT setup: /m)
  })

  test('a scratch root inside the gate checkout itself passes the guard and reaches a verdict', t => {
    const l = lab(t)
    const checkout = join(l.root, 'checkout')
    mkdirSync(join(checkout, 'scripts'), { recursive: true })
    mkdirSync(join(checkout, '.kovo', 'tmp'), { recursive: true })
    copyFileSync(WORKER_GATE, join(checkout, 'scripts', 'worker-gate.sh'))
    gitInit(checkout)
    const r = gate(checkout, join(checkout, 'scripts', 'worker-gate.sh'), {
      KOVO_TMPDIR: join(checkout, '.kovo', 'tmp'),
    })
    assert.doesNotMatch(r.stderr, /INFRA_FAULT/)
    assert.notEqual(r.status, 75, r.stdout + r.stderr)
    assert.match(r.stdout + r.stderr, VERDICT_RE, 'the gate ran past the guard to its own verdict')
  })
})
