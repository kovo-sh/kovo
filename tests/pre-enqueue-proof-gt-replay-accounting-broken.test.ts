/**
 * QA shift-left 9bbe1d4c0: the pre-enqueue Proof-GT guard ran main's replay with `--fail-on-fp` only, and the replay
 * printed `ACCOUNTING_BROKEN` (zero_twin_key_overlap: decoys and a confirmed finding, yet no finding joins any decoy)
 * and exited 0, so the guard passed although it promises to refuse broken accounting. Broken accounting is now the
 * replay's declared exit-1 verdict with no opt-in flag, so no caller can forget it.
 *
 * Real path: the base-pinned grader materializes this checkout's HEAD `scripts/proof-gt-replay.mts` (the merged tree
 * at the merge gate) and replays a gzipped bundle through the untouched kernel.
 * The clean twin (the decoy joins the finding) still passes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { cassette, MEMBER_FP, OWNER_FP } from './helpers/proof-gt-rbac-cassette.ts'
import { proofGtTreeReplayFailure } from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'
import { PROOF_GT_REPLAY_EXITS } from '../scripts/lib/proof-gt-replay-exits.mts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const root = mkdtempSync(join(tmpdir(), 'kovo-pgt-acct-'))
after(() => rmSync(root, { recursive: true, force: true }))

function git(...args: string[]): string {
  const r = spawnSync('git', ['-C', REPO_ROOT, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** The grader commit: this checkout's HEAD (the guard always grades with a committed replay). */
const BASE = git('rev-parse', 'HEAD')

const TP = cassette('alpha-tp', false, OWNER_FP)
/** A clean-twin decoy that rejects; `findingId` decides whether it joins the TP finding. */
const decoy = (findingId: string) => ({ ...cassette('alpha-decoy', true, MEMBER_FP), findingId })

function replay(name: string, rows: readonly object[]) {
  const dir = join(root, name)
  mkdirSync(dir, { recursive: true })
  writeFileSync(
    join(dir, 'latest.jsonl.gz'),
    gzipSync(`${rows.map(r => JSON.stringify(r)).join('\n')}\n`),
  )
  const lines: string[] = []
  const env = { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir, KOVO_TMPDIR: root }
  const verdict = proofGtTreeReplayFailure(REPO_ROOT, BASE, { env, log: l => lines.push(l) })
  return { verdict, lines }
}

test('broken pair accounting (no finding joins any decoy) is a declared verdict exit, not a pass', () => {
  assert.equal(PROOF_GT_REPLAY_EXITS.verdicts[1], 'fail')
})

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
