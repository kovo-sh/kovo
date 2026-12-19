/**
 * ci-auto-heal CI_ONLY rung vs the runner toolchain (real process): a failing test file that passes every conclusive
 * worker re-run at the run head is CI_ONLY and never locks main, even when the worker's installed dependencies differ
 * from what CI's `npm ci` installed (the deps digest is not part of the attestation). A worker reproduction, an
 * inconclusive re-run or a Node mismatch still locks. The stub runner attests through the real attestation module, as
 * run-fast-tests.sh does. Hermetic: gh shim + sandbox repo; no network, Docker or real suite.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  attestRunnerToolchain,
  formatToolchainAttestation,
} from '../scripts/lib/gate-toolchain-attestation.mts'
import { gateToolchain } from '../scripts/lib/gate-tree-cache.mts'
import { readNodePin } from '../scripts/lib/node-runtime-pin.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ATTESTATION = join(REPO_ROOT, 'scripts', 'lib', 'gate-toolchain-attestation.mts')
const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const RUN_ID = 903
const FILE = 'tests/widget.test.ts'
const TS = '2026-12-13T00:00:00.0000000Z'
const TEST_JOB = 'fast-tests (1)'
const TEST_STEP = 'Run fast hermetic unit suites (shard 1/4, quarantine & orphan enforced)'
const AGGREGATOR = {
  name: 'verify',
  conclusion: 'failure',
  steps: [
    { name: 'Require every verification job and matrix shard to succeed', conclusion: 'failure' },
  ],
}

/** A gitignored node_modules install whose hidden lockfile pins `widget-lib@version`. */
function install(root: string, version: string) {
  mkdirSync(join(root, 'node_modules'), { recursive: true })
  const hidden = {
    name: 'sandbox',
    lockfileVersion: 3,
    packages: { 'node_modules/widget-lib': { version } },
  }
  writeFileSync(join(root, 'node_modules', '.package-lock.json'), JSON.stringify(hidden))
}

/** Stub merge-gate runner: attests its own toolchain like run-fast-tests.sh, behaviour picked by `modeFile`. */
function stubRunner(modeFile: string) {
  return [
    "import { readFileSync } from 'node:fs'",
    `const { attestRunnerToolchain } = await import(${JSON.stringify(pathToFileURL(ATTESTATION).href)})`,
    `const mode = readFileSync(${JSON.stringify(modeFile)}, 'utf8').trim()`,
    "if (mode === 'inconclusive') process.exit(75)",
    'const own = attestRunnerToolchain(process.cwd())',
    "const toolchain = mode === 'other-node' ? { ...own, toolchain: { ...own.toolchain, node: 'v1.0.0' } } : own",
    "const fail = mode === 'reproduce'",
    `const file = { file: ${JSON.stringify(FILE)}, tests: 3, pass: fail ? 2 : 3, ok: !fail }`,
    `const failedFiles = fail ? [{ file: ${JSON.stringify(FILE)} }] : []`,
    'process.stdout.write(JSON.stringify({ ok: !fail, toolchain, files: [file], failedFiles }))',
    'process.exit(fail ? 1 : 0)',
  ].join('\n')
}

/** `runnerNode`: the node the stub runner execs (`PATH`: whatever `node` PATH resolves, like a real gate script). */
function sandbox(runnerNode: string = process.execPath) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-tc-mismatch-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [] }),
  )
  writeFileSync(join(root, FILE), '')
  writeFileSync(join(root, '.gitignore'), 'node_modules/\n')
  const modeFile = join(dir, 'runner-mode')
  writeFileSync(join(root, 'scripts', 'gate-stub.mjs'), stubRunner(modeFile))
  writeFileSync(
    join(root, 'scripts', 'run-fast-tests.sh'),
    `exec ${runnerNode === 'PATH' ? 'node' : `'${runnerNode}'`} scripts/gate-stub.mjs "$@"\n`,
  )
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'run head')
  const stateDir = join(dir, 'state')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
  }
  return { dir, root, env, modeFile, stateDir, head: git('rev-parse', 'HEAD') }
}

/** The failing CI job's `gh` replies: one test-only failure of FILE, attesting `ciInstall`'s real toolchain. */
function ghShim(sb: ReturnType<typeof sandbox>, ciInstall: string) {
  const ci = attestRunnerToolchain(ciInstall)
  assert.equal(ci.kind, 'attested')
  const log = [
    formatToolchainAttestation(ci),
    'Fast-test summary (12.3s): 40/41 files passed, 1 failed (2/3 cases passed)',
    'Failing test files (unlisted failures):',
    `  FAIL ${FILE} (1 unlisted / 3 cases, 120ms) — 1 failing case`,
  ]
    .map(msg => `${TEST_JOB}\t${TEST_STEP}\t${TS} ${msg}`)
    .join('\n')
  const run = {
    databaseId: RUN_ID,
    headSha: sb.head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-13T00:00:00Z',
    url: `https://github.com/kovo-sh/kovo/actions/runs/${RUN_ID}`,
    attempt: 1,
  }
  const testJob = {
    name: TEST_JOB,
    conclusion: 'failure',
    steps: [{ name: TEST_STEP, conclusion: 'failure' }],
  }
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify({ jobs: [testJob, AGGREGATOR] }),
    '--log-failed': log,
  }
  const gh = join(sb.dir, 'fake-gh')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      `const replies = ${JSON.stringify(replies)}`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
      'process.stdout.write(replies[key])',
    ].join('\n'),
    { mode: 0o755 },
  )
  return gh
}

type RunnerMode = 'pass' | 'reproduce' | 'inconclusive' | 'other-node'

/** One spawned `ci-auto-heal.mjs --check` tick with the stub runner in `mode`, from a clean state. */
function check(
  sb: ReturnType<typeof sandbox>,
  gh: string,
  mode: RunnerMode,
  extraEnv: Record<string, string> = {},
) {
  const lockFile = join(sb.stateDir, 'main-red.lock')
  const stateFile = join(sb.stateDir, 'ci-heal-state.json')
  rmSync(lockFile, { force: true })
  rmSync(stateFile, { force: true })
  writeFileSync(sb.modeFile, mode)
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/ci-auto-heal.mjs'), '--root', sb.root, '--check', '--json'],
    {
      env: { ...process.env, ...sb.env, KOVO_GH_BIN: gh, ...extraEnv },
      encoding: 'utf8',
      timeout: 30_000,
    },
  )
  const state = JSON.parse(readFileSync(stateFile, 'utf8')) as {
    runs: Record<string, { workerVerify?: { verdict: string; reason: string } }>
  }
  const wv = state.runs[String(RUN_ID)]?.workerVerify
  return {
    status: JSON.parse(r.stdout.trim().split('\n').pop()!).status as string,
    locked: existsSync(lockFile),
    verdict: wv?.verdict,
    reason: wv?.reason,
  }
}

describe('ci-auto-heal CI_ONLY: the dependency install never decides the lock (real process)', () => {
  it('green re-runs on a different install clear as CI_ONLY; reproduce / inconclusive / node mismatch lock', () => {
    const sb = sandbox()
    const ciInstall = join(sb.dir, 'ci-install')
    install(ciInstall, '2.0.0') // what CI's `npm ci` installed
    install(sb.root, '1.0.0') // the worker checkout's older install
    assert.notEqual(gateToolchain(ciInstall).deps, gateToolchain(sb.root).deps)
    const gh = ghShim(sb, ciInstall)

    assert.deepEqual(check(sb, gh, 'pass'), {
      status: 'CI_ONLY_NO_LOCK',
      locked: false,
      verdict: 'ci_only',
      reason: 'all_failed_files_pass_on_worker',
    })
    assert.deepEqual(check(sb, gh, 'reproduce'), {
      status: 'FAILED',
      locked: true,
      verdict: 'reproduced',
      reason: 'failed_file_fails_on_worker',
    })
    assert.deepEqual(check(sb, gh, 'inconclusive'), {
      status: 'FAILED',
      locked: true,
      verdict: 'inconclusive',
      reason: 'worker_rerun_named_no_verdict',
    })
    assert.deepEqual(check(sb, gh, 'other-node'), {
      status: 'FAILED',
      locked: true,
      verdict: 'unverifiable',
      reason: 'worker_environment_differs_from_ci',
    })
  })
})

describe('ci-auto-heal CI_ONLY: worker re-runs run on the pinned node (real process)', () => {
  it('an off-pin node first on PATH is upgraded to the mise.toml pin before each re-run, so Node matches CI', () => {
    const sb = sandbox('PATH')
    const gh = ghShim(sb, sb.root) // CI ran the pin: the test's own node
    // This host's pinned mise install (the real node), and an off-pin `node` ahead of it on PATH.
    const mise = join(sb.dir, 'mise')
    const pinnedBin = join(mise, 'installs', 'node', readNodePin(), 'bin')
    mkdirSync(pinnedBin, { recursive: true })
    symlinkSync(process.execPath, join(pinnedBin, 'node'))
    const offPin = join(sb.dir, 'off-pin-bin')
    mkdirSync(offPin)
    const fake = 'Object.defineProperty(process,"version",{value:"v24.23.0"})'
    writeFileSync(
      join(offPin, 'node'),
      `#!/bin/sh\nexec '${process.execPath}' --import 'data:text/javascript,${fake}' "$@"\n`,
      { mode: 0o755 },
    )
    const env = { PATH: `${offPin}:${process.env.PATH ?? ''}`, MISE_DATA_DIR: mise }
    assert.deepEqual(check(sb, gh, 'pass', env), {
      status: 'CI_ONLY_NO_LOCK',
      locked: false,
      verdict: 'ci_only',
      reason: 'all_failed_files_pass_on_worker',
    })
  })
})
