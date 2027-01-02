#!/usr/bin/env node
/**
 * Runs the test selection of `scripts/worker-self-check.sh` (`worker-self-check-select.mts`) and holds its budget by
 * the clock. The selector only estimates: one wrong estimate, or a class of tests it does not budget, and a self-check
 * runs for minutes. The budget is the selection's own `budgetMs`; there is no second one.
 *
 *   - `must-run` tests start first and always run, whatever the clock says.
 *   - `budgeted` tests follow in the selector's order. None is started once the time spent since the first test started
 *     reaches the budget; running ones finish. The rest is listed as deferred to the pre-enqueue check: never reported
 *     as passed, and no failure by itself.
 *
 * The files run through `runTestFiles` (session-tests-run.mts), which offers the budgeted ones to a free tests-only machine.
 * How its work and the budget meet: must-run tests always run here. A file the machine holds is not deferred while anything
 * runs or may still start here, also past the budget, and counts as run once the machine proved it. Meanwhile this node goes
 * through the same list from the other end, so it does all it would do without a machine, less what is proven. When nothing
 * runs here and nothing may start, the check would be over without a machine, so it ends: the request is withdrawn, and only
 * then is a file without a verdict deferred. A file that is red there runs here if the budget still allows a start; only a
 * red run here fails the check.
 *
 * A selection that quietly does nothing fails here: a selector error, a test without a class, or no affected test at
 * all for a change some fast test reaches. That last check walks the import graph forward from the tests, so it does
 * not rest on the selector's own ranking. Files seen only by directory walkers do not count (the selection line reports
 * those observers); affected tests that are all estimated past the budget are a deferral, and are reported as one.
 *
 * Each test file here is one `node --test` process, so only exit codes decide failure. A passing file's output is printed
 * when it ends; failing files' output comes last, where the self-check's failure summary tails it.
 *
 * CLI (exit 0: every started test passed; 1: a test or the selection failed):
 *   node scripts/lib/worker-self-check-run.mts --selection <json file> --changed-from <file> --result <file>
 * `--result` gets `<chosen> <run> <deferred>` on line 1, then one failing test file per line. It is not written when
 * the selection itself fails. `deferred` also counts affected tests the selector left out by estimate.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import type { PreflightTestSelection } from './preflight-test-select.ts'
import { ranWhere, runTestFiles } from './session-tests-run.mts'
import { buildImportGraph, isCodeFile, listFastTests } from './test-impact.ts'
import { readChangedList } from './worker-self-check-select.mts'

type Selection = Pick<
  PreflightTestSelection,
  'reason' | 'selectedTests' | 'deferredTests' | 'classByTest' | 'budgetMs' | 'jobs'
>

const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(s => typeof s === 'string' && s !== '')

/** The selector's JSON; throws on its `error` mode and on any shape that would run fewer tests than it chose. */
function parseSelection(text: string): Selection {
  const s = JSON.parse(text) as Partial<PreflightTestSelection>
  if (s.mode === 'error') throw new Error(`selection error: ${s.reason}`)
  if (s.mode !== 'scoped' && s.mode !== 'skip') throw new Error(`unknown selection mode ${s.mode}`)
  const { reason, selectedTests, deferredTests, classByTest, budgetMs, jobs } = s
  if (typeof reason !== 'string' || !isStrings(selectedTests) || !isStrings(deferredTests))
    throw new Error('malformed selection: reason, selectedTests and deferredTests are required')
  if (!(Number(budgetMs) > 0) || !(Number(jobs) >= 1) || !classByTest)
    throw new Error('malformed selection: budgetMs, jobs and classByTest are required')
  for (const t of selectedTests)
    if (classByTest[t] !== 'must-run' && classByTest[t] !== 'budgeted')
      throw new Error(`malformed selection: ${t} has no class (must-run or budgeted)`)
  return { reason, selectedTests, deferredTests, classByTest, budgetMs: budgetMs!, jobs: jobs! }
}

/** Changed files some fast test reaches through imports or path references. */
function reachedByFastTests(root: string, changed: readonly string[]): string[] {
  const { universe } = listFastTests(root)
  if (universe.length === 0 && changed.some(isCodeFile))
    throw new Error('no fast test found in this checkout, but the change touches code')
  const deleted = new Set(changed.filter(f => !existsSync(resolve(root, f))))
  const { forward } = buildImportGraph(root, universe, deleted)
  const targets = new Set(changed)
  const seen = new Set(universe)
  // A Set iterates over entries added while it is walked: this is the breadth-first queue.
  for (const file of seen)
    for (const [to, kind] of forward.get(file) ?? [])
      if (kind === 'import' || isCodeFile(to) || targets.has(to)) seen.add(to)
  return changed.filter(f => seen.has(f))
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      selection: { type: 'string' },
      'changed-from': { type: 'string' },
      result: { type: 'string' },
    },
  })
  const changed = readChangedList(values['changed-from'])
  if (!values.selection || changed.length === 0 || !values.result)
    throw new Error('--selection, a non-empty --changed-from and --result are required')
  const s = parseSelection(readFileSync(values.selection, 'utf8'))
  console.log(`selection: ${s.reason}`)
  const chosen = s.selectedTests.length
  if (chosen + s.deferredTests.length === 0) {
    const reached = reachedByFastTests(process.cwd(), changed)
    if (reached.length > 0)
      throw new Error(
        `the selector returned no tests, but fast tests reach ${reached.length} changed file(s): ` +
          `${reached.join(', ')}. This is a selector defect, not a pass`,
      )
  }
  if (chosen > 0) console.log(`running ${chosen} impacted fast test file(s)`)
  else if (s.deferredTests.length > 0)
    console.log(
      `no test started: all ${s.deferredTests.length} affected test(s) are estimated past the ` +
        `${s.budgetMs}ms budget and deferred to the pre-enqueue check`,
    )
  else console.log('no impacted fast tests')

  const budgeted = s.selectedTests.filter(t => s.classByTest[t] === 'budgeted')
  const mustRun = s.selectedTests.filter(t => s.classByTest[t] === 'must-run')
  const ran = await runTestFiles([...mustRun, ...budgeted], {
    ...{ root: process.cwd(), env: process.env, jobs: s.jobs, showPassed: true, fault: null },
    budget: { files: new Set(budgeted), ms: s.budgetMs },
    out: line => process.stdout.write(`${line}\n`),
  })
  const { here, notRun, elapsedMs } = ran
  if (chosen > 0) console.log(`\n${ranWhere(ran)}`)
  if (notRun.length > 0) {
    console.log(
      `\nDEFERRED ${notRun.length} test file(s) to the pre-enqueue check: NOT run, no verdict ` +
        `(${(elapsedMs / 1000).toFixed(1)}s spent, budget ${s.budgetMs / 1000}s)`,
    )
    for (const t of notRun) console.log(`   - ${t}`)
  }
  const failedFiles = [...here].flatMap(([t, r]) => (r.ok ? [] : [t])).sort()
  for (const t of failedFiles) process.stdout.write(`\n-- ${t}\n${here.get(t)?.output}`)
  const deferred = notRun.length + s.deferredTests.length
  const counts = `${chosen} ${chosen - notRun.length} ${deferred}`
  writeFileSync(values.result, [counts, ...failedFiles, ''].join('\n'))
  return failedFiles.length > 0 ? 1 : 0
}

try {
  process.exitCode = await main()
} catch (err) {
  console.error(`worker-self-check-run: ${err instanceof Error ? err.message : err}`)
  process.exitCode = 1
}
