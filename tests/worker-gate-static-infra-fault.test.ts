/**
 * worker-gate.sh static lanes: an infrastructure fault (rc 75 from a check timeout / inconclusive lane, 137 OOM kill,
 * a lane that died without writing its rc) is no verdict on the branch -> gate exit 75 (EX_TEMPFAIL, re-gate), never
 * 1. A real lane failure still exits 1 (and wins over a sibling infra fault); all-pass exits 0.
 *
 * Real process: a fixture mini-repo running the copied worker-gate.sh `--preflight` with a PATH `node` shim whose two
 * static guards exit the rc each case asks for; the gate's own rc classifier (merge-gate-phases.mts static-rc over the
 * merge-infra-verdict.mts rc table) runs for real. `shared` cases also ship scripts/lib/gate-static.sh with a runner
 * that dies before writing any per-check rc: its lane rc decides (1 = the branch broke the runner, 75 / 137 = infra).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'

/** `<n>` exits n; `signal` SIGKILLs itself (rc 137); `crash` SIGKILLs its bg_launch subshell, so no rc file is written. */
const NODE_SHIM = `#!/usr/bin/env bash
lane() {
  case "$1" in
    signal) kill -KILL $$ ;;
    crash) kill -KILL "$PPID"; exit 0 ;;
    *) echo "lane exits $1"; exit "$1" ;;
  esac
}
case "$1" in
  scripts/check-v8-contamination.ts) lane "\${LANE_V8:-0}" ;;
  scripts/check-fixture-contamination.ts) lane "\${LANE_FIX:-0}" ;;
  scripts/check-*.ts|scripts/check-agent-docs-author.mts) ;;
  *) exec "$GATE_TEST_NODE" "$@" ;;
esac
`
/** Shared-parse lane runner that writes no per-check rc: exits LANE_RUNNER, or SIGKILLs itself for `signal`. */
const LANE_RUNNER = `const rc = process.env.LANE_RUNNER ?? '0'
if (rc === 'signal') process.kill(process.pid, 'SIGKILL')
console.error('lane runner died: ' + rc)
process.exit(Number(rc))
`

function gateFixture(t: TestContext, shared: boolean): string {
  const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(scratch, { recursive: true })
  const repo = mkdtempSync(join(scratch, 'gate-infra-'))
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
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  mkdirSync(join(repo, 'bin'))
  const ship = ['worker-gate.sh', 'lib/merge-gate-phases.mts', 'lib/merge-infra-verdict.mts']
  for (const f of shared ? [...ship, 'lib/gate-static.sh'] : ship)
    copyFileSync(new URL(`../scripts/${f}`, import.meta.url), join(repo, 'scripts', f))
  shipGateTscHelper(repo)
  writeStubTypescript(join(repo, 'node_modules'))
  writeFileSync(
    join(repo, 'scripts/run-static-checks.ts'),
    shared ? LANE_RUNNER : 'throw new Error("serial runner must not run")\n',
  )
  writeFileSync(join(repo, 'bin/node'), NODE_SHIM, { mode: 0o755 })
  return repo
}

function runGate(
  repo: string,
  lanes: { LANE_V8?: string; LANE_FIX?: string; LANE_RUNNER?: string },
) {
  const r = spawnSync('bash', ['scripts/worker-gate.sh', '--preflight'], {
    cwd: repo,
    encoding: 'utf8',
    timeout: 8_000,
    env: {
      ...process.env,
      ...lanes,
      KOVO_GATE_FIXTURE_REPO: '1',
      HOME: join(repo, 'home'),
      PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
      KOVO_TMPDIR: join(repo, 'scratch'),
      KOVO_GATE_FULL: '1',
      KOVO_GATE_SHARD_NODES: '0',
      GATE_TEST_NODE: process.execPath,
    },
  })
  assert.ifError(r.error)
  return { status: r.status, output: r.stdout + r.stderr }
}

const CASES: ReadonlyArray<{
  name: string
  lanes: { LANE_V8?: string; LANE_FIX?: string; LANE_RUNNER?: string }
  shared?: true
  rc: number
  re: RegExp[]
}> = [
  { name: 'all pass', lanes: {}, rc: 0, re: [/worker-gate: PREFLIGHT PASS/] },
  {
    name: 'real failure beside an infra fault',
    lanes: { LANE_V8: '1', LANE_FIX: '75' },
    rc: 1,
    re: [
      / {2}FAIL +\S+s {2}static: v8 anti-contamination lint/,
      / {2}INFRA +\S+s {2}static: fixture-contamination/,
    ],
  },
  {
    name: 'rc 75 + SIGKILL (137) only',
    lanes: { LANE_V8: '75', LANE_FIX: 'signal' },
    rc: INFRA_FAULT_EXIT,
    re: [
      /INFRA_FAULT: v8 anti-contamination lint \(exit 75\)/,
      /INFRA_FAULT: fixture-contamination ratchet lint \(exit 137\)/,
      /worker-gate: PREFLIGHT INFRA_FAULT/,
    ],
  },
  {
    name: 'shared lane runner exits 0 without per-check rcs (never PASS)',
    lanes: { LANE_RUNNER: '0' },
    shared: true,
    rc: 1,
    re: [/static lane exited 0 without an rc for v8 anti-contamination lint/, /PREFLIGHT FAIL/],
  },
]

test('static lanes: real failure -> 1, infra-only fault (75 / 137 / crash) -> 75, all pass -> 0', t => {
  for (const c of CASES) {
    const { status, output } = runGate(gateFixture(t, c.shared === true), c.lanes)
    assert.equal(status, c.rc, `${c.name}:\n${output}`)
    for (const re of c.re) assert.match(output, re, c.name)
    if (c.shared) assert.match(output, /static checks: \d+ in \d+ shared-parse lane\(s\)/, c.name)
    if (c.rc !== 1)
      assert.doesNotMatch(output, /FAILED: /, `${c.name}: an infra fault never blames the branch`)
  }
})
