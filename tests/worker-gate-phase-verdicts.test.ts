/**
 * worker-gate.sh phase verdicts (QA 12c462955, aa7824a8a): the typecheck, unwired-export, production-dependency and
 * fast-suite phase exits are classified through the shared gateVerdict rc table (merge-gate-phases.mts static-rc over
 * merge-infra-verdict.mts), never mapped by hand. Exit 1 is FAIL (gate exit 1); a SIGKILL (137), a timeout (124) or a
 * phase that died without its rc is INFRA (gate exit 75: re-gate, never blame); exit 0 is PASS (gate exit 0).
 *
 * Real process: a fixture mini-repo running the copied worker-gate.sh in full (non-preflight) mode with a PATH `node`
 * shim standing in for the typecheck helper, check-unwired.ts and check-prod-deps.ts, a stub run-fast-tests.sh, and a
 * stub `vite` + `npm` so check-prod-deps takes its deferred (background-prebuild) path. The gate's rc classifier runs
 * for real. Each phase's rc comes from its own env var.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { spawnDisposable } from './helpers/disposable.ts'

/** `<n>` exits n; `signal` SIGKILLs itself (rc 137); `crash` SIGKILLs its bg_launch subshell (no rc file written). */
const LANE = `lane() {
  case "$1" in
    signal) kill -KILL $$ ;;
    crash) kill -KILL "$PPID"; exit 0 ;;
    *) echo "lane exits $1"; exit "$1" ;;
  esac
}`
const NODE_SHIM = `#!/usr/bin/env bash
${LANE}
case "$1" in
  */incremental-tsc.mts) lane "\${PH_TSC:-0}" ;;
  scripts/check-unwired.ts) lane "\${PH_UNWIRED:-0}" ;;
  scripts/check-prod-deps.ts) lane "\${PH_PROD:-0}" ;;
  scripts/check-*.ts|scripts/check-*.mts|scripts/check-agent-docs-author.mts) ;;
  *) exec "$GATE_TEST_NODE" "$@" ;;
esac
`
/** Inventory (`--check-only`) fails, so the whole fast run waits for the prebuild (the deferred `fast-late` run). */
const FAST_RUNNER = `${LANE}
for a in "$@"; do [[ "$a" == --check-only ]] && exit 1; done
lane "\${PH_FAST:-0}"
`
const NPM_SHIM = `#!/usr/bin/env bash
mkdir -p build/server build/client && : >build/server/server.js
`

function gateFixture(t: TestContext): string {
  const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(scratch, { recursive: true })
  const repo = mkdtempSync(join(scratch, 'gate-phase-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'fixture')
  const tree = git('write-tree')
  const head = git(
    '-c',
    'user.name=g',
    '-c',
    'user.email=g@example.com',
    'commit-tree',
    tree,
    '-m',
    'f',
  )
  git('update-ref', 'HEAD', head)
  for (const d of ['scripts/lib', 'bin', 'node_modules/.bin'])
    mkdirSync(join(repo, d), { recursive: true })
  for (const f of ['worker-gate.sh', 'lib/merge-gate-phases.mts', 'lib/merge-infra-verdict.mts'])
    copyFileSync(new URL(`../scripts/${f}`, import.meta.url), join(repo, 'scripts', f))
  writeFileSync(join(repo, 'scripts/lib/incremental-tsc.mts'), '')
  writeFileSync(join(repo, 'scripts/run-fast-tests.sh'), FAST_RUNNER)
  writeFileSync(join(repo, 'package.json'), '{"scripts":{"build":"vite build"}}\n')
  writeFileSync(join(repo, 'node_modules/.bin/vite'), '#!/bin/sh\n', { mode: 0o755 })
  writeFileSync(join(repo, 'bin/node'), NODE_SHIM, { mode: 0o755 })
  writeFileSync(join(repo, 'bin/npm'), NPM_SHIM, { mode: 0o755 })
  return repo
}

type Phases = { PH_TSC?: string; PH_UNWIRED?: string; PH_PROD?: string; PH_FAST?: string }

function runGate(
  t: TestContext,
  repo: string,
  phases: Phases,
): Promise<{ status: number | null; output: string }> {
  const { child } = spawnDisposable(t, 'bash', ['scripts/worker-gate.sh'], {
    cwd: repo,
    timeout: 15_000,
    env: {
      ...process.env,
      ...phases,
      KOVO_GATE_FIXTURE_REPO: '1',
      HOME: join(repo, 'home'),
      PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
      KOVO_TMPDIR: join(repo, 'scratch'),
      KOVO_GATE_FULL: '1',
      KOVO_GATE_SHARD_NODES: '0',
      GATE_TEST_NODE: process.execPath,
    },
  })
  let output = ''
  child.stdout?.on('data', c => (output += c))
  child.stderr?.on('data', c => (output += c))
  return new Promise((resolveRun, reject) => {
    child.on('error', reject)
    child.on('close', status => resolveRun({ status, output }))
  })
}

const PHASES: ReadonlyArray<{ env: keyof Phases; label: string }> = [
  { env: 'PH_TSC', label: 'typecheck' },
  { env: 'PH_UNWIRED', label: 'unwired-export ratchet' },
  { env: 'PH_PROD', label: 'production dependency reachability' },
  { env: 'PH_FAST', label: 'fast behavioral suites / quarantine / orphan check' },
]
const OUTCOMES: ReadonlyArray<{ lane: string; status: string; rc: number }> = [
  { lane: '1', status: 'FAIL', rc: 1 },
  { lane: 'signal', status: 'INFRA', rc: INFRA_FAULT_EXIT },
  { lane: '124', status: 'INFRA', rc: INFRA_FAULT_EXIT },
  { lane: 'crash', status: 'INFRA', rc: INFRA_FAULT_EXIT },
]
const row = (status: string, label: string) =>
  new RegExp(`^ {2}${status} +\\S+s {2}${label.replace(/[/()]/g, '\\$&')}`, 'm')

test('worker-gate: all four phases exit 0 -> PASS rows, gate exit 0', async t => {
  const res = await runGate(t, gateFixture(t), {})
  assert.equal(res.status, 0, res.output)
  for (const p of PHASES) assert.match(res.output, row('PASS', p.label), p.label)
  assert.match(res.output, /worker-gate: PASS/)
})

for (const p of PHASES) {
  test(`worker-gate: ${p.label} exit 1 is FAIL; SIGKILL / timeout / no rc is INFRA (exit 75)`, async t => {
    const runs = await Promise.all(
      OUTCOMES.map(async o => ({ o, res: await runGate(t, gateFixture(t), { [p.env]: o.lane }) })),
    )
    for (const { o, res } of runs) {
      const why = `${p.label} lane=${o.lane}\n${res.output}`
      assert.equal(res.status, o.rc, why)
      assert.match(res.output, row(o.status, p.label), why)
      if (o.status === 'INFRA') {
        assert.match(res.output, /worker-gate: INFRA_FAULT/, why)
        assert.doesNotMatch(res.output, row('FAIL', p.label), why)
      }
    }
  })
}
