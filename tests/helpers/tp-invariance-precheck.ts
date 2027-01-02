/**
 * Shared kit of the pre-check's TP-invariance lane suites (`tests/kernel-clean-twin-fuzzer-tp-precheck*.test.ts`):
 * worktrees whose clean-twin lane passes and whose TP-invariance lane runs a given script, and the real fuzzer CLI
 * with an evaluator that confirms chosen clean twins. Every lane reads a small corpus (`smallTpCorpusFiles`): the suites
 * prove how the pre-check reads a fuzzer's result.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after } from 'node:test'
import { pathToFileURL } from 'node:url'

import { TP_INVARIANCE_FUZZER_REL } from '../../scripts/lib/kernel-clean-twin-precheck.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../../scripts/lib/merge-train-kernel-review.mts'
import { cleanTwinPrecheckHarness, REPO } from './clean-twin-precheck-harness.ts'
import { corpusDirOf, smallRunEnv, smallTpCorpusFiles } from './small-fuzz-run.ts'

const REAL_TP_FUZZER = pathToFileURL(join(REPO, TP_INVARIANCE_FUZZER_REL)).href
const WORKER_POOL = pathToFileURL(join(REPO, 'scripts/lib/clean-twin-worker-pool.mts')).href

/**
 * Script text that runs the real CLI on its own argv plus `flags`. Importing the CLI starts nothing (its start line runs only
 * in the started program), so the text makes the pool, calls `main` and closes the pool, as that line does.
 */
export const realTpFuzzer = (...flags: readonly string[]): string => `
const { main } = await import(${JSON.stringify(REAL_TP_FUZZER)})
const { createCleanTwinPool } = await import(${JSON.stringify(WORKER_POOL)})
const pool = createCleanTwinPool(4)
try {
  process.exitCode = await main([...process.argv.slice(2), ...${JSON.stringify(flags)}], pool)
} finally {
  await pool.close()
}
`

export function tpPrecheckHarness() {
  const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-tp-precheck-'))
  after(() => rmSync(scratch, { recursive: true, force: true }))
  const harness = cleanTwinPrecheckHarness(scratch)
  const { stubWorktree } = harness
  const env = smallRunEnv(process.env, corpusDirOf(join(scratch, 'corpus'), smallTpCorpusFiles()))
  const run = (wt: string, stateDir: string) =>
    harness.run(wt, stateDir, spawnSync, KERNEL_REVIEW_CHILD_TIMEOUT_MS, env)
  /** A worktree whose clean-twin lane passes and whose TP-invariance lane runs `body`. */
  const tpWorktree = (name: string, body: string): string => {
    const wt = stubWorktree(name, 'process.exitCode = 0\n')
    writeFileSync(join(wt, TP_INVARIANCE_FUZZER_REL), body)
    return wt
  }
  /** The pre-check rejects with `prefix` when the evaluator confirms the clean twins `confirms` selects. */
  const rejectsConfirming = (name: string, confirms: string, prefix: string) => {
    const wt = tpWorktree(`wt-${name}`, confirmingFuzzer(confirms))
    const { out, lines } = run(wt, join(scratch, `state-${name}`))
    assert.ok(out?.rejection, JSON.stringify(out))
    assert.match(out.detail, new RegExp(`TP-invariance fuzzer rejected: ${prefix} \\{`))
    assert.ok(lines.some(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_REJECT job=fuzz-stream')))
  }
  return { scratch, tpWorktree, run, rejectsConfirming }
}

/**
 * The real CLI with an evaluator that confirms the clean twins `confirms` selects. Its callers assert
 * on untransformed and singly transformed twins, so it skips the cross-axis pairs. `confirms` reads the case `c` and the
 * untransformed `fixtures`; the wire fixtures replay on the CLI's own thread, where the evaluator is replaced.
 */
const confirmingFuzzer = (confirms: string): string => `import { registerHooks } from 'node:module'
const call = 'source.fuzz(opts)'
const broken = \`(fixtures => runFuzz(fixtures, c =>
  c.side === 'fp' && ${confirms}
    ? { confirmed: true, reason: 'confirmed' }
    : kernelEvaluate(c), opts))(discoverFixtures(loadCorpus(ROOT)))\`
const evaluator = "\\nimport { kernelEvaluate } from './lib/tp-invariance-engine.mts'\\n"
registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context)
    if (url !== ${JSON.stringify(REAL_TP_FUZZER)}) return loaded
    const source = String(loaded.source)
    if (!source.includes(call)) throw new Error('injection point moved: ' + call)
    return { ...loaded, source: source.replace(call, () => broken) + evaluator }
  },
})
${realTpFuzzer('--no-combos')}`
