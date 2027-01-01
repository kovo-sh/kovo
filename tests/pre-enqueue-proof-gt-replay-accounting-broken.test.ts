/**
 * QA shift-left 9bbe1d4c0: the pre-enqueue Proof-GT guard ran main's replay with `--fail-on-fp` only, and the replay
 * printed `ACCOUNTING_BROKEN` (zero_twin_key_overlap: decoys and a confirmed finding, yet no finding joins any decoy)
 * and exited 0, so the guard passed although it promises to refuse broken accounting. Broken accounting is now the
 * replay's declared exit-1 verdict with no opt-in flag, so no caller can forget it.
 *
 * Real path: the base-pinned grader materializes this checkout's HEAD `scripts/proof-gt-replay.mts` (the merged tree
 * at the merge gate) and replays a gzipped bundle through the untouched kernel.
 * The clean twin (the decoy joins the finding) still passes.
 *
 * The same real path for a lost real finding: a kernel change that stops confirming the recorded case is refused by name.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { cassette, MEMBER_FP, OWNER_FP } from './helpers/proof-gt-rbac-cassette.ts'
import {
  proofGtReplayFailure,
  proofGtTreeReplayFailure,
} from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const root = mkdtempSync(join(tmpdir(), 'kovo-pgt-acct-'))
after(() => rmSync(root, { recursive: true, force: true }))

const git = (...args: string[]): string => gitIn(REPO_ROOT, ...args)
function gitIn(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** The grader commit: this checkout's HEAD (the guard always grades with a committed replay). */
const BASE = git('rev-parse', 'HEAD')

const TP = cassette('alpha-tp', false, OWNER_FP)
/** A clean-twin decoy that rejects; `findingId` decides whether it joins the TP finding. */
const decoy = (findingId: string) => ({ ...cassette('alpha-decoy', true, MEMBER_FP), findingId })

type Guard = typeof proofGtTreeReplayFailure
function replay(
  name: string,
  rows: readonly object[],
  guard: Guard = proofGtTreeReplayFailure,
  tree = REPO_ROOT,
) {
  const dir = join(root, name)
  mkdirSync(dir, { recursive: true })
  writeFileSync(
    join(dir, 'latest.jsonl.gz'),
    gzipSync(`${rows.map(r => JSON.stringify(r)).join('\n')}\n`),
  )
  const lines: string[] = []
  const env = { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir, KOVO_TMPDIR: root }
  const verdict = guard(tree, BASE, { env, log: l => lines.push(l) })
  return { verdict, lines }
}

test('the pre-enqueue guard refuses a bundle whose replay reports ACCOUNTING_BROKEN', () => {
  const r = replay('broken', [TP, decoy('finding-unjoined')])
  assert.equal(r.verdict.kind, 'conclusive', JSON.stringify(r))
  assert.ok(
    r.verdict.kind === 'conclusive' && r.verdict.value,
    `ACCOUNTING_BROKEN replay graded as a pass: ${r.lines.join(' | ')}`,
  )
  assert.equal(r.verdict.value.reason, 'proof-gt-replay')
  assert.match(r.verdict.value.detail, /ACCOUNTING_BROKEN/)
  assert.match(r.lines[0]!, /status=fail exit_1$/)
})

test('clean twin: a decoy that joins its finding replays with ok accounting and passes', () => {
  const r = replay('clean-twin', [TP, decoy(TP.findingId)])
  assert.deepEqual(r.verdict, { kind: 'conclusive', value: null }, JSON.stringify(r))
  assert.match(r.lines[0]!, /status=pass$/)
})

const KERNEL_LANE_FILE = 'src/server/kernel/index.ts'
const EVALUATE = 'src/server/verify/replay/kis-evaluate-snapshot.ts'
const kernelGuard: Guard = (wt, main, deps) =>
  proofGtReplayFailure(wt, { main, changedFiles: [KERNEL_LANE_FILE] }, deps)

test('the real replay: a kernel that stops confirming a recorded real case is refused by name', () => {
  const wt = join(root, 'candidate')
  gitIn(root, 'clone', '-q', '--shared', '--no-checkout', REPO_ROOT, wt)
  gitIn(wt, 'checkout', '-q', BASE, '--', 'src', 'scripts/kernel-manifest.json')
  gitIn(wt, 'update-ref', '--no-deref', 'HEAD', BASE)
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(wt, 'node_modules'))
  const rows = [TP, decoy(TP.findingId)]
  const source = readFileSync(join(wt, EVALUATE), 'utf8')
  const renamed = source.replace('export function evaluateSnapshot(', 'function strictEvaluate(')
  assert.notEqual(renamed, source)
  writeFileSync(
    join(wt, EVALUATE),
    `${renamed}
export function evaluateSnapshot(s: KernelInputSnapshotV1) {
  const r = strictEvaluate(s)
  return r && { ...r, confirmed: false, rejectedBy: 'new_veto' }
}
`,
  )
  const lost = replay('loss', rows, kernelGuard, wt)
  assert.ok(lost.verdict.kind === 'conclusive' && lost.verdict.value, JSON.stringify(lost))
  assert.match(lost.verdict.value.firstError, /no longer confirmed: alpha-tp$/)
  assert.match(lost.lines[0]!, /status=fail lost=1 declared=0$/)
})
