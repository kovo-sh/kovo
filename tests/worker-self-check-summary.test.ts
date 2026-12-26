/**
 * DEVEX-FRICTION-FIX a: scripts/worker-self-check.sh ends a failed run with `worker-self-check: FAILED_STEPS=<steps>`
 * and the last 15 log lines of each failed command; a passing run (cold tsc buildinfo included) prints neither. A
 * static-ratchet exit 75 (no verdict) is reported as INCONCLUSIVE: never OK, never a failed step. The real script
 * runs in a temp git checkout whose step commands are stubs (node scripts printing known output).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { SELF_CHECK_RUN, SELF_CHECK_SELECT, selectionStub } from './helpers/self-check-checkout.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** A stub node script: prints `lines` then exits `code`. */
const stub = (lines: readonly string[], code: number) =>
  `${lines.map(l => `console.log(${JSON.stringify(l)})`).join('\n')}\nprocess.exit(${code})\n`

function checkout(t: { after(fn: () => void): void }, o: { oxfmt: number; ratchets: number }) {
  const dir = mkdtempSync(join(tmpdir(), 'self-check-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  copyFileSync(
    join(ROOT, 'scripts/worker-self-check.sh'),
    join(dir, 'scripts/worker-self-check.sh'),
  )
  put('scripts/lib/prefer-mise-node.sh', 'prefer_mise_node() { :; }\n')
  const fmt = Array.from({ length: 20 }, (_, i) => `oxfmt line ${i + 1}`)
  put('scripts/check-oxfmt-changed.mjs', stub(o.oxfmt ? fmt : ['oxfmt-changed: OK'], o.oxfmt))
  put('scripts/lib/pre-enqueue-static-ratchets.mts', stub(['ratchet: check-x drifted'], o.ratchets))
  put('node_modules/typescript/bin/tsc', stub([], 0))
  put(SELF_CHECK_SELECT, selectionStub([]))
  put(SELF_CHECK_RUN, '')
  put('scripts/kernel-manifest.json', JSON.stringify({ files: [] }))
  put('scripts/self-check-kernel-parity.sh', 'exit 0\n')
  put('scripts/lib/stale-revert-guard.mts', stub(['stale-revert: PASS'], 0))
  put('scripts/check-zero-contention-registries.ts', stub(['zero-contention: PASS'], 0))
  const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'ignore' })
  git('init', '-q', '-b', 'main')
  git(
    '-c',
    'user.email=t@example.test',
    '-c',
    'user.name=t',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'base',
  )
  put('src/changed.ts', 'export const x = 1\n')
  return dir
}

const selfCheck = (dir: string) => {
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_WORKER_BRIEF
  return spawnSync('bash', ['scripts/worker-self-check.sh', '--base', 'main'], {
    cwd: dir,
    env,
    encoding: 'utf8',
  })
}

test('real process: failed steps are named in FAILED_STEPS= with the last 15 lines of each failed log', t => {
  const r = selfCheck(checkout(t, { oxfmt: 1, ratchets: 3 }))
  assert.equal(r.status, 1, r.stdout + r.stderr)
  const tail = r.stdout.slice(r.stdout.lastIndexOf('worker-self-check: FAILED_STEPS='))
  assert.match(
    tail,
    /^worker-self-check: FAILED_STEPS=oxfmt \(changed files\); static ratchets \(pre-enqueue registry\)$/m,
  )
  assert.match(tail, /^-- oxfmt \(changed files\) \(last 15 log lines\)$/m)
  assert.match(tail, /^ {3}\| oxfmt line 20$/m)
  assert.match(tail, /^ {3}\| oxfmt line 6$/m)
  assert.doesNotMatch(tail, /\| oxfmt line 5$/m, 'only the last 15 lines')
  assert.match(
    tail,
    /^-- static ratchets \(pre-enqueue registry\) \(last 15 log lines\)\n {3}\| ratchet: check-x drifted$/m,
  )
  assert.match(tail, /worker-self-check: FAILED in \d+s\s*$/)
})

test('real process: a green run (cold tsc buildinfo) prints a note, no FAILED_STEPS, and exits 0', t => {
  const r = selfCheck(checkout(t, { oxfmt: 0, ratchets: 0 }))
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /note: cold \.kovo\/tsc\.tsbuildinfo/)
  assert.doesNotMatch(r.stdout, /FAILED/)
  assert.match(r.stdout, /worker-self-check: OK in \d+s\s*$/)
})

test('real process: a ratchet exit 75 is INCONCLUSIVE (deferred to merge gate): exit 0, neither OK nor FAILED', t => {
  const r = selfCheck(checkout(t, { oxfmt: 0, ratchets: 75 }))
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(
    r.stdout,
    /^worker-self-check: static ratchets INCONCLUSIVE \(deferred to merge gate\): not a pass, not a branch failure$/m,
  )
  assert.match(
    r.stdout,
    /^worker-self-check: INCONCLUSIVE_STEPS=static ratchets \(pre-enqueue registry\) \(deferred to merge gate/m,
  )
  assert.doesNotMatch(r.stdout, /FAILED/)
  assert.doesNotMatch(r.stdout, /worker-self-check: OK in/)
  assert.match(r.stdout, /worker-self-check: INCONCLUSIVE in \d+s\s*$/)
})

test('real process: a ratchet exit 75 beside a failed step still fails the self-check', t => {
  const r = selfCheck(checkout(t, { oxfmt: 1, ratchets: 75 }))
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.match(r.stdout, /^worker-self-check: FAILED_STEPS=oxfmt \(changed files\)$/m)
  assert.match(r.stdout, /worker-self-check: FAILED in \d+s\s*$/)
})
