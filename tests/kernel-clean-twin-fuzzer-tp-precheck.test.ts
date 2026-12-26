/**
 * The dispatcher pre-check's TP-invariance lane, real processes (split from
 * `tests/kernel-clean-twin-fuzzer.test.ts`): a forged baseline (a dropped TP) through the real CLI
 * rejects; a TP-invariance fuzzer that reaches no verdict fails closed. The clean-twin-confirming evaluators are in
 * `tests/kernel-clean-twin-fuzzer-tp-precheck-{mirror-decoy,identity-miss}.test.ts`, one fuzzer run per file.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { REPO } from './helpers/clean-twin-precheck-harness.ts'
import { REAL_TP_FUZZER, tpPrecheckHarness } from './helpers/tp-invariance-precheck.ts'

describe('cleanTwinFuzzPrecheck TP-invariance lane (dispatcher pre-R3-05 hook, real spawn)', () => {
  const { scratch, tpWorktree, run } = tpPrecheckHarness()
  test('a TP cell the baseline records as surviving that drops rejects (real TP-invariance fuzzer)', () => {
    // Every recorded FN re-recorded as surviving: to the real fuzzer each one is a TP this kernel now drops.
    const real = JSON.parse(
      readFileSync(join(REPO, 'scripts/tp-invariance-baseline.json'), 'utf8'),
    ) as { fn: string[]; ok: string[] }
    const forged = join(scratch, 'forged-baseline.json')
    writeFileSync(forged, JSON.stringify({ ...real, fn: [], ok: [...real.ok, ...real.fn] }))
    const wt = tpWorktree(
      'wt-tp-drop',
      `process.argv.push('--baseline', ${JSON.stringify(forged)})\nawait import(${JSON.stringify(REAL_TP_FUZZER)})\n`,
    )
    const state = join(scratch, 'state-tp-drop')
    const { out, lines } = run(wt, state)
    assert.ok(out?.rejection, JSON.stringify(out))
    assert.match(out.rejection, /^KERNEL_REVIEW_REJECT pre-R3-05 TP-invariance fuzzer: [1-9]\d* /)
    assert.match(out.detail, /TP-invariance fuzzer rejected: TP_INVARIANCE_REGRESSION \{/)
    assert.ok(lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_PASS job=fuzz-stream')))
    const count = lines
      .map(l => /KERNEL_TP_INVARIANCE_FUZZ_REJECT job=fuzz-stream counterexamples=(\d+)/.exec(l))
      .find(m => m !== null)?.[1]
    // The artifact holds every counterexample; the author brief's excerpt is bounded, and says so.
    const [file] = readdirSync(join(state, 'review-rejects'))
    const artifact = readFileSync(join(state, 'review-rejects', file!), 'utf8')
    assert.equal(String(artifact.match(/^TP_INVARIANCE_REGRESSION /gm)?.length), count)
    assert.ok(lines.some(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_EXCERPT_TRUNCATED ')))
  })
  test('a TP-invariance fuzzer that reaches no verdict fails closed without a rejection', () => {
    for (const [name, body, why] of [
      [
        'wt-tp-usage',
        `process.argv.push('--bogus')\nawait import(${JSON.stringify(REAL_TP_FUZZER)})\n`,
        /exit=2/,
      ],
      ['wt-tp-throw', "throw new TypeError('boom')\n", /exit=1 without MIRROR_DECOY_FP/],
    ] as const) {
      const { out } = run(tpWorktree(name, body), join(scratch, `state-${name}`))
      assert.equal(out?.rejection, null, JSON.stringify(out))
      assert.match(out?.detail ?? '', /TP-invariance fuzzer failed closed/)
      assert.match(out?.detail ?? '', why)
    }
  })
})
