#!/usr/bin/env node
import { once } from 'node:events'
import { rmSync } from 'node:fs'
import { run } from 'node:test'
import { spec } from 'node:test/reporters'
import {
  loadParityCaseIndex,
  selectOracleGate,
  type OracleGateTarget,
} from './lib/parity-case-index.ts'
import { resolveFastTestJobs } from './lib/preflight-test-select.ts'
import {
  buildHermeticTestEnv,
  prepareHermeticTestDir,
  PRODUCTION_NODE_FLAGS,
} from './runtime-profile.ts'

const USAGE =
  'Usage: node scripts/run-oracle-gate.mts (--oracle <id> | --changed <files...>) [--json]'
// These runners own the replay and signature assertions. Their corpus loops are batched.
const PARITY_SUITES = ['tests/kernel-parity-pin.test.ts', 'tests/path-parity.test.ts']

function parseTarget(args: string[]): OracleGateTarget {
  const [flag, ...values] = args
  if (values.length === 0 || values.some(value => !value || value.startsWith('-'))) {
    throw new Error('Specify one oracle ID or a list of changed worktree files')
  }
  if (flag === '--oracle' && values.length === 1) return { mode: 'oracle', oracleId: values[0]! }
  if (flag === '--changed') return { mode: 'changed', changedFiles: values }
  throw new Error('Specify exactly one of --oracle or --changed')
}

async function runTests(root: string, files: readonly string[], output: NodeJS.WriteStream) {
  const concurrency = resolveFastTestJobs(root)
  const scratch = prepareHermeticTestDir(undefined, 'ko-')
  const controller = new AbortController()
  const terminate = () => controller.abort()
  process.once('SIGTERM', terminate)
  try {
    let success: boolean | undefined
    const stream = run({
      cwd: root,
      files,
      concurrency,
      env: buildHermeticTestEnv(scratch),
      execArgv: PRODUCTION_NODE_FLAGS,
      signal: controller.signal,
    })
    stream.on('test:summary', summary => {
      if (summary.file === undefined) success = summary.success
    })
    for await (const chunk of stream.compose(spec)) {
      if (!output.write(chunk)) await once(output, 'drain')
    }
    const interrupted = controller.signal.aborted
    if (success === undefined && !interrupted) throw new Error('Node did not report a test result')
    return { ok: success === true && !interrupted, signal: interrupted ? 'SIGTERM' : null }
  } finally {
    process.off('SIGTERM', terminate)
    rmSync(scratch, { recursive: true, force: true })
  }
}

async function main(args: string[]): Promise<void> {
  const json = args.includes('--json')
  let target: OracleGateTarget
  try {
    target = parseTarget(args.filter(arg => arg !== '--json'))
  } catch (error) {
    const message = (error as Error).message
    if (json) console.log(JSON.stringify({ ok: false, error: message, usage: USAGE }))
    else console.error(`run-oracle-gate: ${message}\n${USAGE}`)
    process.exitCode = 2
    return
  }

  let report: Record<string, unknown> = { ...target, landingRequiresFullParity: true }
  try {
    const root = process.cwd()
    const index = loadParityCaseIndex(root)
    report = { ...report, filenameDrift: index.filenameDrift }
    const selection = selectOracleGate(root, index, target)
    const testFiles = new Set(selection.testFiles)
    if (selection.cases.length) for (const suite of PARITY_SUITES) testFiles.add(suite)
    const files = [...testFiles].sort()
    const selectedAt = performance.now()
    const sideCounts = { tp: 0, fp: 0, retest: 0 }
    for (const entry of selection.cases) sideCounts[entry.side]++
    report = {
      ...report,
      ...(target.mode === 'changed' ? { changedFiles: selection.changedFiles } : {}),
      caseIds: selection.cases.map(entry => entry.id),
      sideCounts,
      testFiles: files,
      parityReplay: PARITY_SUITES.some(suite => testFiles.has(suite)) ? 'corpus-batches' : 'none',
      selectionMs: Math.round(selectedAt),
    }
    if (!files.length) throw new Error('No parity cases or fast tests matched the changed files')
    if (!json) {
      console.log(
        `run-oracle-gate: ${selection.cases.length} selected case IDs, ${files.length} test files`,
      )
      for (const drift of index.filenameDrift) {
        console.log(`run-oracle-gate: ${drift.file} embeds case ID ${drift.caseId}`)
      }
      if (report.parityReplay === 'corpus-batches')
        console.log('run-oracle-gate: running existing corpus batches')
    }
    const result = await runTests(root, files, json ? process.stderr : process.stdout)
    report = { ...report, ...result, testMs: Math.round(performance.now() - selectedAt) }
    process.exitCode = result.signal ? 143 : result.ok ? 0 : 1
  } catch (error) {
    report = { ...report, ok: false, error: (error as Error).message }
    process.exitCode = 1
  }
  report.elapsedMs = Math.round(performance.now())
  if (json) console.log(JSON.stringify(report))
  else {
    if (report.error) console.error(`run-oracle-gate: ${report.error}`)
    console.log(`run-oracle-gate: ${report.ok ? 'PASS' : 'FAIL'} (${report.elapsedMs} ms)`)
    console.log('Full merged-tree parity is required for landing.')
  }
}

await main(process.argv.slice(2))
