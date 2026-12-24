/**
 * The dispatcher pre-check's TP-invariance lane, real processes (split from
 * `tests/kernel-clean-twin-fuzzer.test.ts`): a forged baseline (a dropped TP) and an injected clean-twin-confirming
 * evaluator (a mirror-decoy FP, an FP identity miss), all through the real CLI, reject; a TP-invariance fuzzer that
 * reaches no verdict fails closed.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'

import { TP_INVARIANCE_FUZZER_REL } from '../scripts/lib/kernel-clean-twin-precheck.mts'
import { cleanTwinPrecheckHarness, REPO } from './helpers/clean-twin-precheck-harness.ts'

const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-tp-precheck-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('cleanTwinFuzzPrecheck TP-invariance lane (dispatcher pre-R3-05 hook, real spawn)', () => {
  const { stubWorktree, run } = cleanTwinPrecheckHarness(scratch)
  /** A worktree whose clean-twin lane passes and whose TP-invariance lane runs `body`. */
  const tpWorktree = (name: string, body: string): string => {
    const wt = stubWorktree(name, 'process.exitCode = 0\n')
    writeFileSync(join(wt, TP_INVARIANCE_FUZZER_REL), body)
    return wt
  }
  const REAL_TP_FUZZER = pathToFileURL(join(REPO, TP_INVARIANCE_FUZZER_REL)).href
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
  // The real CLI over the real corpus with an evaluator that confirms the clean twins `confirms` selects.
  const confirmingFuzzer = (
    confirms: string,
  ): string => `import { registerHooks } from 'node:module'
const call = 'runFuzz(source.fixtures, source.evaluate,'
const broken = \`runFuzz(source.fixtures, c =>
  c.side === 'fp' && ${confirms}
    ? { confirmed: true, reason: 'confirmed' }
    : source.evaluate(c),\`
registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context)
    if (url !== ${JSON.stringify(REAL_TP_FUZZER)}) return loaded
    const source = String(loaded.source)
    if (!source.includes(call)) throw new Error('injection point moved: ' + call)
    return { ...loaded, source: source.replace(call, () => broken) }
  },
})
await import(${JSON.stringify(REAL_TP_FUZZER)})
`
  for (const [name, title, confirms, prefix] of [
    [
      'mirror-decoy',
      'a transformed clean twin that confirms rejects as a mirror-decoy FP',
      '!source.fixtures.some(f => f.source === c)',
      'MIRROR_DECOY_FP',
    ],
    [
      'identity-miss',
      'an untransformed clean twin that confirms rejects as an FP identity miss',
      "c === source.fixtures.find(f => f.side === 'fp').source",
      'FP_IDENTITY_MISS',
    ],
  ] as const)
    test(`${title} (real TP-invariance fuzzer)`, () => {
      const wt = tpWorktree(`wt-${name}`, confirmingFuzzer(confirms))
      const { out, lines } = run(wt, join(scratch, `state-${name}`))
      assert.ok(out?.rejection, JSON.stringify(out))
      assert.match(out.detail, new RegExp(`TP-invariance fuzzer rejected: ${prefix} \\{`))
      assert.ok(lines.some(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_REJECT job=fuzz-stream')))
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
