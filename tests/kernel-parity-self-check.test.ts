/**
 * Per-commit `Parity-case:` trailer fail-fast (worker-self-check step 5 + every kernel repair brief).
 *
 * 1. Real-process: `scripts/self-check-kernel-parity.sh` spawned in a loopback git repo delegates to the merge gate's
 *    own `scripts/check-contract-change.ts`, failing closed on a kernel commit without `Parity-case:` and passing
 *    once every kernel commit carries an accurate one (a non-kernel diff skips the checker).
 * 2. Every repair brief builder adds the per-commit requirement on kernel branches only, and never copies a trailer
 *    value (the only `Parity-case:` it prints is the `<case-id>` placeholder).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  classifyGateFailure,
  renderBoundedRepairBrief,
} from '../scripts/lib/kovo-dispatch-gate-repair.mts'
import type { AutoRepairDecision } from '../scripts/lib/kovo-dispatch-gate-repair.mts'
import { KERNEL_PARITY_CASE_BRIEF_LINES } from '../scripts/lib/kernel-parity-case-brief.mts'
import {
  buildKernelRevisionPrompt,
  buildRepairPrompt,
} from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import { buildP0Brief } from '../scripts/lib/post-merge-p0-brief.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const HELPER = join(REPO_ROOT, 'scripts/self-check-kernel-parity.sh')
const KERNEL = 'src/server/kernel/oracle-core.ts'
const CASE_ID = 'oracle-core-fp'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'parity',
  GIT_AUTHOR_EMAIL: 'parity@test.local',
  GIT_COMMITTER_NAME: 'parity',
  GIT_COMMITTER_EMAIL: 'parity@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function makeRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-parity-self-check-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  write('scripts/kernel-manifest.json', `${JSON.stringify({ version: 1, files: [KERNEL] })}\n`)
  write(KERNEL, 'export const oracleCore = (x: number): boolean => x > 1\n')
  write(
    `tests/parity/corpus/${CASE_ID}.json`,
    `${JSON.stringify({ id: CASE_ID, side: 'fp', covers: { files: [KERNEL], classes: ['authorization'] }, expected: { confirmed: false } })}\n`,
  )
  write('src/feature.ts', 'export const feature = 1\n')
  commit('base')
  git('checkout', '-q', '-b', 'agents/kernel-fix')
  return { repo, git, write, commit }
}

function runHelper(repo: string, changed: readonly string[]) {
  return spawnSync('bash', [HELPER, '--base', 'main'], {
    cwd: repo,
    encoding: 'utf8',
    input: `${changed.join('\n')}\n`,
    env: GIT_ENV,
    timeout: 20_000,
  })
}

describe('self-check-kernel-parity.sh (real process, loopback git repo)', () => {
  test('fails closed when a kernel repair commit lacks Parity-case, passes once each kernel commit carries one', t => {
    const r = makeRepo(t)
    r.write(
      KERNEL,
      'export const oracleCore = (x: number): boolean => x > 1 && Number.isFinite(x)\n',
    )
    r.commit(`fix(kernel): reject non-finite input\n\nParity-case: ${CASE_ID}`)
    r.write(
      KERNEL,
      'export const oracleCore = (x: number): boolean => Number.isFinite(x) && x > 1\n',
    )
    r.commit('refactor(kernel): reorder the finite check')
    const bad = runHelper(r.repo, [KERNEL])
    assert.equal(bad.status, 1, `stdout=${bad.stdout} stderr=${bad.stderr}`)
    assert.match(bad.stdout, new RegExp(`kernel files touched: ${KERNEL}`))
    assert.match(bad.stderr, /parity-gate .*FAIL/)
    assert.match(bad.stderr, /Parity-case/)

    r.git(
      'commit',
      '-q',
      '--amend',
      '-m',
      `refactor(kernel): reorder the finite check\n\nParity-case: ${CASE_ID}`,
    )
    const good = runHelper(r.repo, [KERNEL])
    assert.equal(good.status, 0, `stdout=${good.stdout} stderr=${good.stderr}`)
    assert.match(good.stdout, /parity-gate .*PASS/)
  })

  test('a non-kernel diff skips the checker; an unreadable manifest fails closed', t => {
    const r = makeRepo(t)
    r.write('src/feature.ts', 'export const feature = 2\n')
    r.commit('feat: bump feature')
    const skip = runHelper(r.repo, ['src/feature.ts'])
    assert.equal(skip.status, 0, skip.stderr)
    assert.match(skip.stdout, /no kernel files touched/)

    r.write('scripts/kernel-manifest.json', '{not json')
    const broken = runHelper(r.repo, ['src/feature.ts'])
    assert.equal(broken.status, 1)
    assert.match(broken.stderr, /kernel membership unknown/)
  })

  test('worker-self-check.sh runs the helper over its changed-file list', () => {
    const sh = readFileSync(join(REPO_ROOT, 'scripts/worker-self-check.sh'), 'utf8')
    assert.match(
      sh,
      /run bash scripts\/self-check-kernel-parity\.sh --base "\$BASE" < <\(printf '%s\\n' "\$\{CHANGED\[@\]\}"\)/,
    )
  })
})

/** The brief carries the shared section and prints `Parity-case:` only as the `<case-id>` placeholder. */
function assertParityRule(brief: string, present: boolean) {
  const section = KERNEL_PARITY_CASE_BRIEF_LINES.join('\n')
  assert.equal(brief.includes(section), present)
  const values = [...brief.matchAll(/Parity-case:\s*([^\s`]+)/g)].map(m => m[1])
  assert.deepEqual([...new Set(values)], present ? ['<case-id>'] : [])
}

describe('kernel repair briefs require an accurate per-commit Parity-case trailer', () => {
  test('the shared section forbids copying trailers from earlier commits', () => {
    const text = KERNEL_PARITY_CASE_BRIEF_LINES.join('\n')
    assert.match(text, /EVERY commit/)
    assert.match(text, /Never copy a `Parity-case:` trailer mechanically/)
  })

  test('merge-bounce brief: kernel branches only', () => {
    const args = {
      stream: 's',
      branch: 'agents/s',
      reason: 'static',
      summary: '',
      phaseTails: '',
      rebase: { conflict: false, note: 'ok' },
      attempt: 1,
      attempts: 2,
    }
    assertParityRule(buildRepairPrompt({ ...args, touchesKernel: true }), true)
    assertParityRule(buildRepairPrompt({ ...args, touchesKernel: false }), false)
  })

  test('bounded / preflight repair brief: kernel branches only', () => {
    const decision = (touchesKernel: boolean) =>
      classifyGateFailure({
        conflictFiles: [],
        failingTestFiles: ['tests/a.test.ts'],
        failedPhases: [],
        isRedLock: false,
        isR305ReviewRejection: false,
        touchesKernel,
        priorRepairRounds: 0,
      }) as AutoRepairDecision
    const brief = (k: boolean) =>
      renderBoundedRepairBrief({
        stream: 's',
        branch: 'agents/s',
        lease: ['tests/a.test.ts'],
        decision: decision(k),
      })
    assertParityRule(brief(true), true)
    assertParityRule(brief(false), false)
  })

  test('kernel-review revision brief always carries it', () => {
    const brief = buildKernelRevisionPrompt({
      stream: 's',
      branch: 'agents/s',
      kernelFiles: [KERNEL],
      fixesTrailers: ['R3-05'],
      excerpt: 'counterexample',
      attempt: 1,
      maxRevisions: 1,
    })
    assertParityRule(brief, true)
  })

  test('post-merge P0 brief: kernel findings only', () => {
    const f = {
      id: 'pmr-0123456789ab',
      ruleId: 'R6',
      file: KERNEL,
      line: 1,
      edge: 'a -> b',
      proof: 'p',
      branch: 'agents/feat',
      blame: 'merge-batch' as const,
      base: 'a1',
      head: 'b2',
    }
    const brief = (kernel: boolean) =>
      buildP0Brief(f, {
        kernel,
        chain: null,
        members: [],
        stall: null,
        landing: { kind: 'range', base: 'a1', head: 'b2' },
      })
    assertParityRule(brief(true).template, true)
    assertParityRule(brief(false).template, false)
  })
})
