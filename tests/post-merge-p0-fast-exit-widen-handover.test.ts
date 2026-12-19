/**
 * P0-LEASE-WIDEN handover: a first attempt that prints the `[kovo-dispatch] start` marker and exits 1 right away (no
 * commits, `LEASE_WIDEN:` lines) exits before `dispatchOne`'s next start-marker poll. The attempt started: the parent
 * re-reads the marker on exit and hands the claim to the supervisor (`p0_dispatched`, never released), and the
 * supervisor treats the claim still held by its dispatching parent as in transit, so the single widened `-w` retry
 * runs. No `p0_dispatch_error` / POST_MERGE_P0_UNOWNED is written.
 * Real process end to end: the actual supervisor CLI spawned by `dispatchOpenP0s`, against a repo-local stub
 * dispatcher in a temp git repo. The poll interval is longer than the run, so only the exit path can see the marker.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { readPidLockHolder } from '../scripts/lib/pid-claim.mts'
import { p0WidenedStream } from '../scripts/lib/post-merge-p0-superseded.mts'

const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }

const ID = 'pmr-fa57e1a0beef'
const GIT_ENV: NodeJS.ProcessEnv = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
  GIT_AUTHOR_NAME: 'p0-test',
  GIT_AUTHOR_EMAIL: 'p0@test.local',
  GIT_COMMITTER_NAME: 'p0-test',
  GIT_COMMITTER_EMAIL: 'p0@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** Stub kovo-dispatch: start marker, then attempt 1 asks to widen; the -w retry commits. Both exit 1 at once. */
const STUB = [
  "import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'",
  "import { spawnSync } from 'node:child_process'",
  "const dag = process.argv[process.argv.indexOf('--dag') + 1]",
  "const [node] = JSON.parse(readFileSync(dag, 'utf8'))",
  `process.stdout.write(${JSON.stringify(`${p0.START_MARKER}jobs=1 pool=auto\n`)})`,
  "appendFileSync(process.env.FAKE_CALLS, node.stream + '\\n')",
  "const git = (...a) => spawnSync('git', a, { encoding: 'utf8' }).stdout.trim()",
  "if (node.stream.endsWith('-w')) {",
  "  const sha = git('commit-tree', 'HEAD^{tree}', '-p', 'refs/heads/main', '-m', 'fix')",
  "  git('update-ref', 'refs/heads/agents/' + node.stream, sha)",
  '} else {',
  "  const jobLog = process.env.FAKE_CALLS + '.job.log'",
  `  const relay = ${JSON.stringify(RESULT_MARKER)} + Buffer.from('LEASE_WIDEN: src/other.ts').toString('base64')`,
  "  writeFileSync(jobLog, '--- result ---\\n' + relay + '\\n')",
  "  process.stdout.write(node.stream + ' | implement | opus | local | 1 | no-commits | ' + jobLog + '\\n')",
  '}',
  'process.exit(1)',
].join('\n')

test('a started attempt that exits 1 before the next poll keeps its claim and gets its widened retry', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-handover-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-handover-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  mkdirSync(join(repo, 'scripts'))
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), STUB)
  for (const f of ['src/feature.ts', 'src/other.ts']) writeFileSync(join(repo, f), '')
  const git = (...args: string[]) =>
    spawnSync('git', args, { cwd: repo, env: GIT_ENV, encoding: 'utf8' }).stdout.trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const head = git('rev-parse', 'HEAD')
  const finding: ledger.FindingRecord = {
    kind: 'finding',
    id: ID,
    reviewId: 'r1',
    severity: 'P0',
    ruleId: 'R6',
    file: 'src/feature.ts',
    line: 1,
    edge: null,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: head,
    head,
    status: 'open',
    ts: new Date().toISOString(),
  }
  ledger.appendLedger(ledger.ledgerPath(stateDir), [finding])
  const calls = join(stateDir, 'calls.txt')
  writeFileSync(calls, '')

  const out = await p0.dispatchOpenP0s(
    { repo, stateDir, findings: [finding] },
    {
      env: { ...GIT_ENV, [p0.AUTODISPATCH_ENV]: '1', FAKE_CALLS: calls },
      spawn,
      isAlive: () => false,
      startTimeoutMs: 20_000,
      pollMs: 60_000, // longer than the whole run: only the exit-time marker re-read can see the start
      say: () => {},
    },
  )

  const dispatchLog = readFileSync(p0.p0DispatchLogPath(stateDir, ID), 'utf8')
  assert.deepEqual(
    out.map(o => o.status),
    ['dispatched'],
    dispatchLog,
  )
  const widened = p0WidenedStream(ID)
  assert.deepEqual(readFileSync(calls, 'utf8').trim().split('\n'), [p0.p0Stream(ID), widened])
  const kinds = ledger
    .readLedger(ledger.ledgerPath(stateDir))
    .records.filter(r => r.kind.startsWith('p0_'))
    .map(r => r.kind)
  assert.ok(!kinds.includes('p0_dispatch_error'), kinds.join(','))
  assert.ok(kinds.includes('p0_dispatched'), kinds.join(','))
  const p0Log = readFileSync(ledger.p0LogPath(stateDir), 'utf8')
  assert.ok(!p0Log.includes('POST_MERGE_P0_UNOWNED'), p0Log)
  assert.ok(!p0Log.includes('POST_MERGE_P0_LEASE_WIDEN_SKIPPED'), p0Log)
  assert.ok(p0Log.includes(`POST_MERGE_P0_LEASE_WIDENED id=${ID}`), p0Log)
  const pid = out[0]!.status === 'dispatched' ? out[0]!.pid : -1
  assert.equal(readPidLockHolder(p0.p0ClaimPaths(stateDir, ID).pidFile), pid, 'claim kept')
})
