/**
 * QA 1b5ccd802 P2: three gates read a callee's exit through a local guess instead of its declared vocabulary.
 *
 * 1. run-static-checks grades every check with STATIC_CHECK_EXITS ({0, 1}; 2 = inconclusive), but a ratchet baseline
 *    deleted on the branch came back from enforceBaseRatchet as exit 2, so a branch-caused violation read as "no
 *    verdict". It is now exit 1 (FAIL); a base-ref read fault stays exit 2. Real process: the real
 *    scripts/check-security-optional.ts (linked tree) in a temp git repo whose branch deleted the baseline.
 * 2. host-deliverable-gate failed the branch on ANY nonzero checker status (offload host fault 75, status null, the
 *    checker's usage exit 2). Only the checker's exit-1 verdict (CUTOVER_MANIFEST_EXITS) fails the branch; the rest is
 *    the typed `deliverable-check-infra-fault` (never a pass). Real processes: git repo, scratch worktree, the real
 *    base-pinned checker for the verdict arms.
 * 3. kovo-dispatch-kernel-review kernelGatesFailure read any nonzero check-kernel-review.ts exit as a red gate; exits
 *    2 (usage) and 3 (git read) are faults (CHECK_KERNEL_REVIEW_EXITS), settled `kernel-check-fault`. Real process:
 *    the real check-kernel-review.ts usage exit.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CHECK_KERNEL_REVIEW_EXITS } from '../scripts/check-kernel-review.ts'
import { BASELINE_REL_PATH } from '../scripts/check-security-optional.ts'
import { CUTOVER_MANIFEST_EXITS } from '../scripts/lib/check-cutover-manifest-exits.mts'
import { runHostDeliverableGate } from '../scripts/lib/host-deliverable-gate.mts'
import {
  KernelCheckFaultError,
  kernelGateFailure,
  settleKernelCheckFault,
} from '../scripts/lib/kernel-gate-verdict.mts'
import { gateVerdict, STATIC_CHECK_EXITS } from '../scripts/lib/merge-infra-verdict.mts'
import type { RunResult } from '../scripts/lib/post-job-remote-offload.mts'
import { enforceBaseRatchet } from '../scripts/lib/ratchet-base-compare.ts'
import { checkerClosure, seedGraderTree } from './helpers/pinned-grader-fixture.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const NODE = process.execPath
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-exit-p2-')))
after(() => rmSync(root, { recursive: true, force: true }))
const gitEnv = {
  ...process.env,
  NODE_TEST_CONTEXT: undefined,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim(), stderr: String(r.stderr) }
}
const sh = (cwd: string, ...args: string[]): string => {
  const r = git(cwd, args)
  assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}
const put = (repo: string, rel: string, body: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
function initRepo(name: string): string {
  const repo = join(root, name)
  mkdirSync(repo)
  sh(repo, 'init', '-q', '-b', 'main')
  put(repo, '.gitignore', '/node_modules/\n/.kovo/\n')
  return repo
}

test('static checks: a ratchet baseline deleted on the branch is a FAIL verdict (exit 1), never inconclusive', () => {
  const entry = 'scripts/check-security-optional.ts'
  const repo = initRepo('ratchet')
  // The real checker tree, each entry linked (untracked) beside a real committed baseline: --preserve-symlinks keeps
  // the checker's repo root at this temp repo.
  mkdirSync(join(repo, 'scripts'))
  for (const name of readdirSync(join(ROOT, 'scripts')))
    if (`scripts/${name}` !== BASELINE_REL_PATH)
      symlinkSync(join(ROOT, 'scripts', name), join(repo, 'scripts', name))
  for (const dir of ['node_modules', 'src']) symlinkSync(join(ROOT, dir), join(repo, dir))
  put(repo, BASELINE_REL_PATH, readFileSync(join(ROOT, BASELINE_REL_PATH), 'utf8'))
  sh(repo, 'add', '.gitignore', BASELINE_REL_PATH)
  sh(repo, 'commit', '-q', '-m', 'base: the ratchet baseline')
  sh(repo, 'checkout', '-q', '-b', 'agents/drop')
  sh(repo, 'rm', '-q', BASELINE_REL_PATH)
  sh(repo, 'commit', '-q', '-m', 'drop the ratchet')

  const r = spawnSync(
    NODE,
    ['--preserve-symlinks', '--preserve-symlinks-main', join(repo, entry)],
    {
      cwd: repo,
      env: { ...gitEnv, KOVO_GATE_BASE_REF: 'main' },
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 1, `${r.stdout}${r.stderr}`)
  assert.match(r.stderr, /was deleted on this branch; the ratchet cannot be removed/)
  // run-static-checks' per-check grading: a conclusive FAIL, not exit 2's INCONCLUSIVE.
  assert.deepEqual(gateVerdict(r.status!, 'security-optional', STATIC_CHECK_EXITS), {
    kind: 'conclusive',
    value: 'fail',
  })

  // A base ref that does not resolve is still a fault (exit 2: no verdict), never a FAIL.
  const parse = (text: string) => JSON.parse(text) as unknown
  const compare = () => []
  const input = { root: repo, baselineRel: BASELINE_REL_PATH, parse, compare }
  const missing = enforceBaseRatchet({ ...input, candidate: null, baseRef: 'refs/heads/zz-gone' })
  assert.equal(missing.exitCode, 2, JSON.stringify(missing))
  assert.equal(gateVerdict(missing.exitCode, 'x', STATIC_CHECK_EXITS).kind, 'inconclusive')
  // Clean twin: the baseline kept at its base allowance passes.
  const kept = enforceBaseRatchet({ ...input, candidate: {}, baseRef: 'main' })
  assert.deepEqual(kept, { exitCode: 0, messages: [] })
})

// ---- host deliverable gate ------------------------------------------------------------------------------------
const deliverRepo = initRepo('deliver')
seedGraderTree(deliverRepo, checkerClosure())
sh(deliverRepo, 'add', '-A')
sh(deliverRepo, 'commit', '-q', '-m', 'base: the checker')
sh(deliverRepo, 'checkout', '-q', '-b', 'agents/feat')
put(deliverRepo, 'src/b.ts', 'export const b = 2\n')
sh(deliverRepo, 'add', '-A')
sh(deliverRepo, 'commit', '-q', '-m', 'feat')
const state = join(root, 'deliver-state')
mkdirSync(state)
writeFileSync(
  join(state, 'compute-pool.json'),
  JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'kovo-test-nohost-1'] }),
)
const promptFile = join(root, 'brief.md')
const proof = { id: 'proof', cmd: [NODE, '-e', 'require("fs").statSync("src/b.ts")'] }
writeFileSync(
  promptFile,
  `# Stream: feat\n\n## Deliverable Check\n\n\`\`\`json\n${JSON.stringify({ exit_commands: [proof] })}\n\`\`\`\n`,
)

/** The gate with the heavy placement answering `place(argv, cwd, runLocal)` (local parked: every run offloads). */
function deliver(
  place: (
    argv: readonly string[],
    cwd: string,
    runLocal: (a: readonly string[], cwd: string) => RunResult,
  ) => RunResult,
) {
  const lines: string[] = []
  const env = {
    ...gitEnv,
    KOVO_POOL_OFF: undefined,
    CI: undefined,
    KOVO_TMPDIR: root,
    KOVO_STATE_DIR: state,
  }
  const verdict = runHostDeliverableGate(
    { stream: 'feat', branch: 'agents/feat', promptFile },
    {
      repoRoot: deliverRepo,
      env,
      git,
      say: l => void lines.push(l),
      runHeavy: s => place(s.argv, s.cwd, s.runLocal),
    },
  )
  return { verdict, log: lines.join('\n') }
}

test('deliverable gate: only the checker exit-1 verdict fails the branch; host faults are typed infra faults', () => {
  assert.deepEqual(CUTOVER_MANIFEST_EXITS.codes, [0, 1])
  // Clean twin: the real base-pinned checker run (placed "remotely" = run here) passes.
  const pass = deliver((argv, cwd, runLocal) => runLocal(argv, cwd))
  assert.equal(pass.verdict.ok, true, JSON.stringify(pass))
  // The real checker's exit 1 (the exit command's own verdict) fails the branch.
  const red = deliver((argv, cwd, runLocal) => {
    rmSync(join(cwd, 'src/b.ts'))
    return runLocal(argv, cwd)
  })
  assert.equal(red.verdict.ok, false)
  assert.equal(
    !red.verdict.ok && red.verdict.detail,
    'deliverable-check-failed',
    JSON.stringify(red),
  )
  assert.match(red.log, /DELIVERABLE_CHECK_FAILED job=feat branch=agents\/feat exit=1 /)

  const faults: [string, RunResult][] = [
    ['offload host fault', { status: 75, stdout: '', stderr: 'remote-exec: node unreachable' }],
    ['unplaced / timed out', { status: null, stdout: '', stderr: 'deliverable-exit-cmd not run' }],
    [
      'checker usage',
      { status: 2, stdout: '', stderr: 'Usage: node scripts/check-cutover-manifest.mts' },
    ],
    ['killed', { status: 137, stdout: '', stderr: '' }],
  ]
  for (const [name, run] of faults) {
    const r = deliver(() => run)
    assert.equal(r.verdict.ok, false, `${name}: a fault never passes`)
    assert.equal(
      !r.verdict.ok && r.verdict.detail,
      'deliverable-check-infra-fault',
      `${name}: ${JSON.stringify(r)}`,
    )
    assert.match(r.log, /DELIVERABLE_CHECK_INFRA_FAULT job=feat branch=agents\/feat /, name)
    assert.doesNotMatch(r.log, /DELIVERABLE_CHECK_FAILED/, name)
  }
})

// ---- R3-05 post-review kernel gates ---------------------------------------------------------------------------
test('kernel gates: check-kernel-review exit 1 is a red gate; exits 2 / 3 are faults (kernel-check-fault)', () => {
  const cmd = [
    NODE,
    'scripts/check-kernel-review.ts',
    '--fail-on-pending',
    '--base',
    'main',
    '--range-only',
  ]
  assert.equal(kernelGateFailure(cmd, { status: 0, stdout: 'PASS', stderr: '' }, 'PASS'), null)
  assert.match(
    kernelGateFailure(cmd, { status: 1, stdout: '', stderr: 'pending' }, 'pending') ?? '',
    /--range-only exit=1: pending/,
  )
  assert.match(
    kernelGateFailure(cmd, { status: null, stdout: '', stderr: '' }, 'x') ?? '',
    /exit=signal/,
  )

  // Real process: the real gate's usage exit (2) is a declared fault, never a red gate.
  const usage = spawnSync(NODE, [join(ROOT, 'scripts/check-kernel-review.ts'), '--no-such-flag'], {
    cwd: ROOT,
    env: gitEnv,
    encoding: 'utf8',
  })
  assert.equal(usage.status, 2, usage.stderr)
  const real = { status: usage.status, stdout: usage.stdout, stderr: usage.stderr }
  assert.throws(() => kernelGateFailure(cmd, real, usage.stderr), KernelCheckFaultError)
  assert.throws(
    () => kernelGateFailure(cmd, { status: 3, stdout: '', stderr: '' }, 'git read'),
    (e: unknown) => e instanceof KernelCheckFaultError && /declared gitRead fault/.test(e.reason),
  )
  assert.deepEqual([...CHECK_KERNEL_REVIEW_EXITS.faults.keys()].sort(), [2, 3])

  // The chain settles the fault as its typed infra-fault row; a red gate stays the chain's own verdict.
  const said: string[] = []
  const settled = settleKernelCheckFault(
    () => kernelGateFailure(cmd, { status: 3, stdout: '', stderr: '' }, 'git read'),
    's1',
    l => void said.push(l),
  )
  assert.deepEqual(
    { ok: (settled as { ok: boolean }).ok, detail: (settled as { detail: string }).detail },
    { ok: false, detail: 'kernel-check-fault' },
  )
  assert.match(said.join('\n'), /KERNEL_CHECK_FAULT job=s1 .*infra fault, not a verdict/)
  assert.equal(
    settleKernelCheckFault(
      () => 'red',
      's1',
      () => {},
    ),
    'red',
  )
})
