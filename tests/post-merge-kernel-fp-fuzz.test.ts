/**
 * Post-merge kernel FP fuzz subscriber (`scripts/post-merge-kernel-fp-fuzz.mts`):
 * - the soak classifier names every breach line, and a soak without a verdict is never a failure;
 * - the real CLI drives the real pool-scheduler pick + remote-exec over loopback ssh / scp shims (the "node" is a clone
 *   under a fake HOME): the property suites and the clean-twin soak both run at the landed commit, and either one failing
 *   fails the receipt and files the row.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { shellExit } from '../scripts/lib/merge-infra-verdict.mts'
import {
  classifySoak,
  type FuzzOutcome,
  foldSoak,
  type FuzzReceipt,
  type FuzzRunClass,
  KERNEL_FP_FUZZ_SOAK,
  KERNEL_FP_FUZZ_SUITES,
} from '../scripts/post-merge-kernel-fp-fuzz.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = resolve(import.meta.dirname, '../scripts/post-merge-kernel-fp-fuzz.mts')
const FP = 'CLEAN_TWIN_FP {"mutator":"m","evaluator":"persisted","confirmed":true}'
const FN = 'NOISE_RECALL_REGRESSION {"cell":"noise.m::case"}'

test('classifySoak: a breach fails, an exit without one names no verdict', () => {
  const of = (rc: number, stderr: string) => {
    const { verdict, failedNames } = classifySoak(shellExit(rc), stderr)
    return [verdict, failedNames]
  }
  assert.deepEqual(of(0, 'KNOWN_PERSISTED_DRIFT {"fixture":"f"}\n'), ['pass', []])
  assert.deepEqual(of(1, `${FP}\nkernel-clean-twin-fuzzer: FAIL 1\n`), ['fail', [FP]])
  assert.deepEqual(of(2, `${FN}\n`), ['fail', [FN]])
  // An older commit whose fuzzer has no soak, a dead worker pool, a timeout, a kill.
  assert.deepEqual(of(2, 'kernel-clean-twin-fuzzer: unknown argument --soak\n'), ['inconclusive', []])
  assert.deepEqual(of(75, ''), ['inconclusive', []])
  assert.deepEqual(of(124, `${FP}\n`), ['inconclusive', []])
  assert.deepEqual(of(137, ''), ['inconclusive', []])
})

test('foldSoak: a failure of either run wins, then an inconclusive one', () => {
  const suites = (verdict: FuzzRunClass['verdict']): FuzzRunClass => ({
    verdict,
    passedTests: 1,
    failedTests: 0,
    failedNames: [],
    seedCases: 1,
    durationMs: 1,
    detail: 'suites',
  })
  const soak = (verdict: FuzzRunClass['verdict']) => ({ verdict, failedNames: [], detail: 'soak' })
  assert.equal(foldSoak(suites('pass'), soak('pass')).verdict, 'pass')
  assert.equal(foldSoak(suites('pass'), soak('fail')).verdict, 'fail')
  assert.equal(foldSoak(suites('fail'), soak('inconclusive')).verdict, 'fail')
  assert.equal(foldSoak(suites('pass'), soak('inconclusive')).verdict, 'inconclusive')
})

const NODE = 'kovo-worker-1'
const STRIP =
  'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'

/** A landed repo whose suites and soak are stand-ins that log their cwd, its clone as the node's checkout, and shims. */
function landed(t: TestContext, o: { readonly probe: string | null; readonly soak: string }) {
  const dir = mkdtempSync(join(tmpdir(), 'kfz-e2e-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const ranLog = join(dir, 'ran.log')
  const put = (path: string, text: string, mode = 0o644): void => {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text, { mode })
  }
  const git = (cwd: string, ...args: string[]): string =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd,
      encoding: 'utf8',
    }).trim()
  const log =
    "import { appendFileSync } from 'node:fs'\n" +
    `appendFileSync(${JSON.stringify(ranLog)}, process.cwd() + ' ' + process.argv.slice(2).join(' ') + '\\n')\n`
  const suite = (name: string): string =>
    `${log}import { it } from 'node:test'\nit(${JSON.stringify(name)}, () => {})\n`
  put(join(repo, KERNEL_FP_FUZZ_SUITES[0]), suite('oracle_a: 3 clean twins x 20 seeds'))
  put(join(repo, KERNEL_FP_FUZZ_SUITES[1]), suite('parity pin'))
  put(join(repo, KERNEL_FP_FUZZ_SOAK[0]), `${log}${o.soak}`)
  git(dir, 'init', '-q', '-b', 'main', repo)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'landed')
  const home = join(dir, 'remote-home')
  mkdirSync(join(home, 'guardian-lab'), { recursive: true })
  git(dir, 'clone', '-q', repo, join(home, 'guardian-lab', 'repo'))
  const bin = join(dir, 'bin')
  put(
    join(bin, 'ssh'),
    `#!/bin/sh\nset -eu\n${STRIP}\nshift\nHOME='${home}' exec /bin/sh -c "$*"\n`,
    0o755,
  )
  put(
    join(bin, 'scp'),
    `#!/usr/bin/env bash\nset -eu\n${STRIP}\ncp "\${1#*:}" "\${2#*:}"\n`,
    0o755,
  )
  const state = join(dir, 'state')
  const receipt = join(dir, 'receipt.json')
  const {
    NODE_TEST_CONTEXT: _context,
    CI: _ci,
    KOVO_POOL_OFF: _off,
    GIT_DIR: _gitDir,
    GIT_WORK_TREE: _tree,
    GIT_INDEX_FILE: _index,
    ...base
  } = process.env
  const env = {
    ...base,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: o.probe }),
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, { name: NODE }]),
    KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    PATH: `${bin}:${process.env.PATH}`,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  return {
    repo,
    run: async () => {
      const args = ['--repo-dir', repo, '--state-dir', state, '--receipt', receipt, '--json']
      const r = await spawnAsync(t, process.execPath, [CLI, ...args], {
        cwd: repo,
        env,
        timeout: 60_000,
      })
      return { r, out: JSON.parse(r.stdout.trim().split('\n').at(-1)!) as FuzzOutcome }
    },
    receipt: () => JSON.parse(readFileSync(receipt, 'utf8')) as FuzzReceipt,
    rows: () => readBacklog(join(state, 'coord-backlog.jsonl')),
    ran: () => (existsSync(ranLog) ? readFileSync(ranLog, 'utf8').trim().split('\n') : []),
  }
}

describe('real process over loopback ssh / scp shims', { concurrency: true }, () => {
  test('green: the suites and the soak run on the node at the landed commit', async t => {
    const s = landed(t, { probe: IDLE_PROBE, soak: '' })
    const { r } = await s.run()
    assert.equal(r.status, 0, r.stderr)
    assert.equal(s.receipt().ok, true, r.stderr)
    assert.equal(s.receipt().seedCases, 60)
    const ran = s.ran()
    assert.equal(ran.length, 3, r.stderr)
    assert.equal(ran.at(-1)!.split(' ').slice(1).join(' '), KERNEL_FP_FUZZ_SOAK.slice(1).join(' '))
    for (const cwd of ran) assert.ok(!cwd.startsWith(`${s.repo} `), 'ran in the host checkout')
  })

  test('a soak breach alone fails the receipt and files one row', async t => {
    const soak = `process.stderr.write(${JSON.stringify(`${FP}\n`)})\nprocess.exitCode = 1\n`
    const s = landed(t, { probe: IDLE_PROBE, soak })
    const { r } = await s.run()
    assert.equal(r.status, 1, r.stderr)
    assert.deepEqual([s.receipt().verdict, s.receipt().failedNames], ['fail', [FP]])
    const rows = s.rows()
    assert.deepEqual(
      rows.map(x => x.priority),
      ['p0'],
    )
    assert.ok(rows[0]!.files.includes(KERNEL_FP_FUZZ_SOAK[0]))
  })

  test('no admissible node: deferred, nothing ran anywhere', async t => {
    const s = landed(t, { probe: null, soak: '' })
    const { r, out } = await s.run()
    assert.equal(r.status, 0, r.stderr)
    assert.equal(out.action, 'deferred')
    assert.deepEqual(s.ran(), [])
  })
})
