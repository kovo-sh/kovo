/**
 * R3-05 reviewer token / cache waste (CUT-TOKEN-AND-CACHE-WASTE b): the host-precomputed deterministic receipt is
 * formatted and attached to the reviewer's initial prompt before the session starts, the brief forbids multi-minute
 * `sleep` polling while keeping targeted test execution, and Claude reviewer sessions run with the installed CLI's
 * 1h prompt-cache TTL (`dispatch-worker.mjs --prompt-cache-ttl 1h` -> `ENABLE_PROMPT_CACHING_1H=1`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'

import { CLEAN_TWIN_FUZZER_REL } from '../scripts/lib/kernel-clean-twin-precheck.mts'
import { KERNEL_GUARD_SUITES } from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import {
  cleanTwinFuzzCheck,
  formatPrecomputedReceipt,
  kernelFastGuardCheck,
  preReviewReceiptLines,
  R305_PROMPT_CACHE_TTL,
  redblueReceiptLines,
  reviewerTurnHygieneLines,
} from '../scripts/lib/r305-review-receipt.mts'

const ROOT = resolve(import.meta.dirname, '..')
const HEAD = 'c'.repeat(40)
const BYPASS = 'r305-receipt-bypass-case'

type RedBlue = {
  buildReviewerPrompt(i: Record<string, unknown>): string
  parseArgs(argv: string[]): Record<string, unknown>
  buildPlan(
    o: Record<string, unknown>,
    d: { worktree: string; env: NodeJS.ProcessEnv; logDir: string },
  ): { reviewer: { args: string[] }; author: { args: string[] } }
}
type KernelReview = { buildReviewerArgv(o: Record<string, unknown>): string[] }
type DispatchWorker = {
  buildClaudeInvocation(o: Record<string, unknown>): {
    env: Record<string, string>
    envOverrides: Record<string, string>
  }
}
const redblue = (await import(
  pathToFileURL(join(ROOT, 'scripts/kernel-redblue-loop.mjs')).href
)) as RedBlue
const kernelReview = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as KernelReview
const worker = (await import(
  pathToFileURL(join(ROOT, 'scripts/dispatch-worker.mjs')).href
)) as DispatchWorker

function tempDir(): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'r305-receipt-'))
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) }
}

describe('host-precomputed receipt formatting', () => {
  it('lists every check with its verdict, exact command and placement, then the turn-hygiene rules', () => {
    const lines = formatPrecomputedReceipt(HEAD, [
      kernelFastGuardCheck({ kind: 'pass', checks: 4, suites: 4 }),
      kernelFastGuardCheck({ kind: 'fault', detail: 'suite timed\n out' }),
      {
        label: 'probe',
        command: 'node x',
        where: 'pool node',
        outcome: { kind: 'fail', detail: 'case-a red' },
      },
    ])
    const text = lines.join('\n')
    assert.match(lines[0]!, new RegExp(`receipt at \`${HEAD.slice(0, 12)}\``))
    assert.ok(text.includes(`- PASS \`node --test ${KERNEL_GUARD_SUITES.join(' ')}\``), text)
    assert.ok(text.includes('4 check(s) and 4 suite(s) green'))
    assert.ok(
      text.includes('- NO VERDICT') && text.includes('suite timed out'),
      'details are one line',
    )
    assert.ok(text.includes('- FAIL `node x` (probe; pool node): case-a red'))
    assert.ok(
      text.indexOf('## Turn hygiene') > text.indexOf('- FAIL'),
      'hygiene follows the receipt',
    )
    assert.throws(() => formatPrecomputedReceipt(HEAD, []), /no precomputed checks/)
  })

  it('maps a red fast guard to its first error and a bare tree to NOT RUN', () => {
    const fail = kernelFastGuardCheck({
      kind: 'fail',
      failure: {
        reason: 'fast-test',
        detail: 'x',
        failedFiles: [],
        firstError: 'parity: not ok 3',
      },
    })
    assert.deepEqual(fail.outcome, { kind: 'fail', detail: 'parity: not ok 3' })
    assert.equal(kernelFastGuardCheck({ kind: 'not-applicable' }).outcome.kind, 'not-applicable')
  })

  it('pre-merge lane: the clean-twin entry follows the branch fuzzer and the guard runs before any session', () => {
    const t = tempDir()
    try {
      assert.equal(cleanTwinFuzzCheck(t.dir).outcome.kind, 'not-applicable')
      mkdirSync(join(t.dir, 'scripts'), { recursive: true })
      writeFileSync(join(t.dir, CLEAN_TWIN_FUZZER_REL), '')
      assert.equal(cleanTwinFuzzCheck(t.dir).outcome.kind, 'pass')
      const text = preReviewReceiptLines({
        worktree: t.dir,
        base: 'main',
        head: HEAD,
        env: process.env,
        spawnSync,
      }).join('\n')
      assert.ok(text.includes(`- PASS \`node ${CLEAN_TWIN_FUZZER_REL}\``), text)
      assert.ok(
        text.includes('- NOT RUN `node --test'),
        'a fixture tree without the gate registry is NOT RUN',
      )
    } finally {
      t.cleanup()
    }
  })
})

describe('reviewer brief: no multi-minute polling, testing unrestricted', () => {
  it('forbids sleep > 15s / polling loops but keeps targeted node --test pins', () => {
    const text = reviewerTurnHygieneLines().join('\n')
    assert.match(text, /NEVER run `sleep` longer than 15s/)
    assert.match(text, /polling/)
    assert.match(text, /--test-name-pattern/)
    assert.match(text, /Testing stays unrestricted/)
  })

  it('red-blue reviewer prompt carries the receipt before the approval steps and drops the full-suite instruction', () => {
    const receipt = redblueReceiptLines(HEAD, {
      fuzzTest: 'tests/kernel-property-fn-fp-fuzzer.test.ts',
      fuzzAttested: HEAD,
    })
    const prompt = redblue.buildReviewerPrompt({
      base: 'main',
      bypassId: BYPASS,
      round: 1,
      maxRounds: 1,
      verdictFile: '/v.json',
      reviewerModel: 'claude-opus-5-5',
      receipt,
    })
    const at = prompt.indexOf('## Host-precomputed deterministic checks')
    assert.ok(at > 0 && at < prompt.indexOf('## If the diff holds (APPROVED)'), prompt)
    assert.ok(prompt.includes('- PASS `node --test tests/kernel-property-fn-fp-fuzzer.test.ts`'))
    assert.ok(prompt.includes('pool-attested'))
    assert.ok(
      !prompt.includes('Fast suites'),
      'no instruction to re-run the full fuzzer + parity suites',
    )
    assert.match(prompt, /longer than 15s/)
    assert.match(prompt, /--test-name-pattern/)
  })
})

describe('1h prompt-cache TTL for Claude reviewer sessions', () => {
  it('dispatch-worker maps --prompt-cache-ttl 1h to the CLI env and leaves auto untouched', () => {
    const at = { worktree: ROOT, prompt: 'x', baseEnv: {}, gateEnv: {} }
    const hour = worker.buildClaudeInvocation({ ...at, promptCacheTtl: '1h' })
    assert.equal(hour.env.ENABLE_PROMPT_CACHING_1H, '1')
    assert.equal(hour.envOverrides.ENABLE_PROMPT_CACHING_1H, '1')
    const auto = worker.buildClaudeInvocation(at)
    assert.equal(auto.env.ENABLE_PROMPT_CACHING_1H, undefined)
    assert.throws(
      () => worker.buildClaudeInvocation({ ...at, promptCacheTtl: '2h' }),
      /prompt-cache-ttl/,
    )
  })

  it('both R3-05 lanes pass the TTL flag to the reviewer session only', () => {
    assert.equal(R305_PROMPT_CACHE_TTL, '1h')
    const opus = kernelReview.buildReviewerArgv({ worktree: '/wt', promptFile: '/p.md' })
    assert.equal(opus[opus.indexOf('--prompt-cache-ttl') + 1], '1h')
    const neon = kernelReview.buildReviewerArgv({
      worktree: '/wt',
      promptFile: '/p.md',
      reviewer: { kind: 'neon', model: 'gemini-4-neon-high' },
    })
    assert.ok(!neon.includes('--prompt-cache-ttl'), 'the agy CLI has no such flag')
    const t = tempDir()
    try {
      const opts = redblue.parseArgs(['--worktree', t.dir, '--base', 'main', '--bypass-id', BYPASS])
      const plan = redblue.buildPlan(opts, { worktree: t.dir, env: process.env, logDir: t.dir })
      const r = plan.reviewer.args
      assert.equal(r[r.indexOf('--prompt-cache-ttl') + 1], '1h')
      assert.ok(!plan.author.args.includes('--prompt-cache-ttl'))
    } finally {
      t.cleanup()
    }
  })

  it('real process: dispatch-worker --dry-run plans ENABLE_PROMPT_CACHING_1H and rejects an unknown TTL', () => {
    const t = tempDir()
    try {
      const repo = join(t.dir, 'repo')
      mkdirSync(repo)
      spawnSync('git', ['init', '-q', repo])
      const { NODE_TEST_CONTEXT: _parent, ...parentEnv } = process.env
      const env = { ...parentEnv, KOVO_STATE_DIR: join(t.dir, 'state'), KOVO_WORKER_REGISTRY: '0' }
      const run = (ttl: string) =>
        spawnSync(
          process.execPath,
          [
            'scripts/dispatch-worker.mjs',
            '--dry-run',
            '--no-preamble',
            '--prompt-cache-ttl',
            ttl,
            '--worktree',
            repo,
            '--prompt',
            'x',
          ],
          { cwd: ROOT, env, encoding: 'utf8', timeout: 20_000 },
        )
      const ok = run('1h')
      assert.equal(ok.status, 0, ok.stderr)
      const plan = JSON.parse(ok.stdout) as { envOverrides: Record<string, string> }
      assert.equal(plan.envOverrides.ENABLE_PROMPT_CACHING_1H, '1')
      const bad = run('2h')
      assert.equal(bad.status, 2)
      assert.match(bad.stderr, /invalid --prompt-cache-ttl "2h"/)
    } finally {
      t.cleanup()
    }
  })
})
