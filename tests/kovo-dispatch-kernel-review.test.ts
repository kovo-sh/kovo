/**
 * R3-05 reviewer router defaults to Opus. Explicit `--review-model auto` uses summed Gemini quota from the AgY
 * registry to select the reviewer. The session test runs the real `dispatch-agy.mts review` CLI against a stub AgY.
 * Commit attestation accepts both reviewer models and rejects mixed, foreign, and off-chain models.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

type Fn = (...a: any[]) => any // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const kr = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as Record<
  string,
  any // eslint-disable-line @typescript-eslint/no-explicit-any
>
const selectKernelReviewer = kr.selectKernelReviewer as Fn
const attested = kr.attestedReviewerModel as Fn
const { parseDispatchArgs } = await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)
const OPUS = 'claude-opus-5-5'
const NEON = 'gemini-4-neon-high'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kernel-review-model-')))
  roots.push(d)
  return d
}

const rec = (
  node: string,
  account: string,
  pct: number | null,
  extra: Record<string, unknown> = {},
) => ({
  node,
  online: true,
  agyVersion: '1.0.0',
  signedIn: true,
  account,
  accountMasked: null,
  geminiRemainingPct: pct,
  updatedAt: '2026-12-11T00:00:00.000Z',
  ...extra,
})
/** A KOVO_STATE_DIR holding `agy-nodes.json` (raw text: a corrupt registry is a string). */
function stateWith(doc: unknown): Record<string, string> {
  const state = tmp()
  writeFileSync(join(state, 'agy-nodes.json'), typeof doc === 'string' ? doc : JSON.stringify(doc))
  return { KOVO_STATE_DIR: state }
}

describe('selectKernelReviewer (--review-model auto|opus|neon)', () => {
  it('CLI selects Opus by default at 105% quota and Neon with explicit auto or neon', () => {
    const env = stateWith({
      nodes: [
        rec('kw-a', 'acct-a', 60),
        rec('kw-b', 'acct-b', 45),
        // An older snapshot of acct-a's shared pool: the freshest reading (kw-a's 60%) is the group quota.
        rec('kw-c', 'acct-a', 20, { updatedAt: '2026-12-10T00:00:00.000Z' }),
      ],
    })
    const reviewerFromCli = (...flags: string[]) => {
      const opts = parseDispatchArgs(['--stream', 's1', '--prompt-file', 'brief.md', ...flags])
      return selectKernelReviewer(opts.reviewModel, { env })
    }
    assert.deepEqual(reviewerFromCli(), {
      kind: 'opus',
      model: OPUS,
      reason: 'default_opus',
      sumPct: null,
      node: null,
    })
    const r = reviewerFromCli('--review-model', 'auto')
    assert.deepEqual(r, {
      kind: 'neon',
      model: NEON,
      reason: 'summed_gemini_quota_spillover',
      sumPct: 105,
      node: 'kw-a',
    })
    assert.deepEqual(reviewerFromCli('--review-model', 'neon'), { ...r, reason: 'explicit_neon' })
    assert.equal(
      kr.kernelReviewerLine('s1', r),
      '[kovo-dispatch] KERNEL_REVIEW_MODEL_SELECTED model=gemini-4-neon-high reason=summed_gemini_quota_spillover sum_pct=105 node=kw-a job=s1',
    )
  })

  it('auto: below 100% (one subscription counted once, unqualified nodes ignored) conserves Gemini on Opus', () => {
    const nodes = [
      rec('kw-a', 'acct-a', 70),
      rec('kw-b', 'acct-a', 70),
      rec('kw-c', 'acct-c', 90, { signedIn: false }),
    ]
    const r = selectKernelReviewer('auto', { env: stateWith({ nodes }) })
    assert.deepEqual(r, {
      kind: 'opus',
      model: OPUS,
      reason: 'conserve_gemini_below_100pct',
      sumPct: 70,
      node: null,
    })
    assert.match(
      kr.kernelReviewerLine('s2', r),
      / model=claude-opus-5-5 reason=conserve_gemini_below_100pct sum_pct=70 /,
    )
  })

  it('auto: a missing or unreadable registry fails closed onto Opus', () => {
    const missing = selectKernelReviewer('auto', { env: { KOVO_STATE_DIR: tmp() } })
    assert.equal(missing.model, OPUS)
    assert.equal(missing.reason, 'conserve_gemini_below_100pct')
    const hermetic = selectKernelReviewer('auto', { env: { NODE_TEST_CONTEXT: 'child' } })
    assert.equal(
      hermetic.model,
      OPUS,
      'a test runner without KOVO_STATE_DIR never reads the host registry',
    )
    const corrupt = selectKernelReviewer('auto', { env: stateWith('{not json') })
    assert.equal(corrupt.model, OPUS)
    assert.match(
      corrupt.reason,
      /^conserve_gemini_registry_unreadable \(agy-node-registry: .* is not valid JSON/,
    )
  })

  it('explicit opus / neon win over the quota; an unknown choice throws', () => {
    const env = stateWith({ nodes: [rec('kw-a', 'acct-a', 100), rec('kw-b', 'acct-b', 100)] })
    assert.deepEqual(selectKernelReviewer('opus', { env }), {
      kind: 'opus',
      model: OPUS,
      reason: 'explicit_opus',
      sumPct: null,
      node: null,
    })
    const low = stateWith({ nodes: [rec('kw-a', 'acct-a', 5)] })
    assert.deepEqual(selectKernelReviewer('neon', { env: low }), {
      kind: 'neon',
      model: NEON,
      reason: 'explicit_neon',
      sumPct: 5,
      node: null,
    })
    assert.throws(() => selectKernelReviewer('fable', { env }), /invalid review model "fable"/)
    assert.deepEqual([...kr.REVIEW_MODEL_CHOICES], ['auto', 'opus', 'neon'])
  })
})

describe('reviewer commit attestation (Author-model)', () => {
  it('gemini-4-neon-high attests exactly like claude-opus-5-5; mixed, foreign and off-chain models never do', () => {
    assert.deepEqual([...kr.KERNEL_REVIEWER_MODELS], [OPUS, NEON])
    for (const m of [OPUS, NEON]) {
      assert.equal(attested([m]), m)
      assert.equal(attested([m, m]), m)
      assert.equal(attested([m], m), m, 'the chain attests its active reviewer')
    }
    assert.equal(attested([NEON], OPUS), null, 'an Opus chain rejects a Neon commit')
    assert.equal(attested([OPUS], NEON), null, 'a Neon chain rejects an Opus commit')
    assert.equal(attested([NEON, OPUS]), null, 'one reviewer per commit')
    assert.equal(attested(['gemini-4-neon']), null, 'the unversioned agy id is not a reviewer ID')
    assert.equal(attested(['gemini-4-carbon-high']), null)
    assert.equal(attested(['gpt-6.2-sol']), null)
    assert.equal(attested([]), null)
  })
})

describe('reviewer session argv follows the selected model', () => {
  it('opus keeps the pinned dispatch-worker argv; neon runs the agy review CLI pinned to gemini-4-neon-high', () => {
    const at = { worktree: '/wt', promptFile: '/p.md' }
    const opus = kr.buildReviewerArgv({ ...at, reviewer: selectKernelReviewer('opus') }) as string[]
    assert.equal(opus[0], 'scripts/dispatch-worker.mjs')
    assert.equal(opus[opus.indexOf('--expected-model') + 1], OPUS)
    assert.deepEqual(
      kr.buildReviewerArgv(at),
      opus,
      'the author revision session stays on the Opus argv',
    )
    const neon = kr.buildReviewerArgv({
      ...at,
      effort: 'max',
      reviewer: { kind: 'neon', model: NEON },
    })
    assert.deepEqual(neon, [
      'scripts/lib/dispatch-agy.mts',
      'review',
      '--model',
      'neon',
      '--expected-model',
      NEON,
      '--worktree',
      '/wt',
      '--prompt-file',
      '/p.md',
    ])
  })

  it('real process: the neon reviewer argv runs agy --mode auto in the worktree and relays the verdict on stdout', () => {
    const root = tmp()
    const wt = join(root, 'wt')
    mkdirSync(wt)
    const log = join(root, 'agy.log')
    const stub = join(root, 'agy')
    const verdict =
      'KERNEL_REVIEW_VERDICT {"verdict":"pass","bypassCaseId":"r305-x","summary":"ok"}'
    writeFileSync(
      stub,
      `#!/usr/bin/env node
require('node:fs').appendFileSync(${JSON.stringify(log)}, JSON.stringify({ cwd: process.cwd(), argv: process.argv.slice(2) }) + '\\n')
process.stdout.write(JSON.stringify({ type: 'result', is_error: false, result: ${JSON.stringify(verdict)} }))
`,
    )
    chmodSync(stub, 0o755)
    const promptFile = join(root, 'prompt.md')
    writeFileSync(promptFile, 'Independent R3-05 kernel review brief.\n')
    const argv = kr.buildReviewerArgv({
      worktree: wt,
      promptFile,
      reviewer: { kind: 'neon', model: NEON },
    })
    const env = {
      ...process.env,
      KOVO_DISPATCH_AGY_BIN: stub,
      KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
    }
    const r = spawnSync(process.execPath, argv, {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: 15_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), verdict)
    assert.match(
      r.stderr,
      /mode=review model=gemini-4-neon effort=high .*reviewer=gemini-4-neon-high/,
    )
    const [call] = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.equal(call.cwd, wt)
    assert.equal(call.argv[call.argv.indexOf('--mode') + 1], 'auto')
    assert.ok(call.argv.includes('--dangerously-skip-permissions'))
  })
})
