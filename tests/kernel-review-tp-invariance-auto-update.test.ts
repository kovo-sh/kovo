/**
 * The kernel review loop refreshes the TP-invariance baseline before the approval preflight
 * (`scripts/kernel-review-loop.mjs` `refreshTpBaseline`): a branch that adds a `side: "tp"` parity corpus case is
 * preflighted at a host commit holding only `scripts/tp-invariance-baseline.json`.
 *
 * `runRedBlueLoop` runs over a real git worktree with real child processes; the reviewer session (an LLM) and the pool
 * preflight are injected, and the worktree's own fuzzer / review-gate scripts are small stand-ins.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'

import {
  runProcess,
  type RunProcessOptions,
} from '../scripts/lib/kernel-review-dispatch-process.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'

const { runRedBlueLoop } = (await import('../scripts/kernel-review-loop.mjs' as string)) as {
  runRedBlueLoop: (
    argv: readonly string[],
    deps: Readonly<Record<string, unknown>>,
  ) => Promise<{ readonly status: string; readonly exitCode: number }>
}

const BYPASS = 'k1-tp-baseline-refresh-fp'
const BASELINE = 'scripts/tp-invariance-baseline.json'
const REVIEWED = `test(parity): pin ${BYPASS}\n\nReviewed-by: claude-opus-5-6 ${BYPASS}\n`
/** Exit $TP_RC; a green run records `$TP_WRITES`. */
const FUZZER = `
import { writeFileSync } from 'node:fs'
const rc = Number(process.env.TP_RC)
if (rc === 0) writeFileSync('${BASELINE}', process.env.TP_WRITES)
else console.error('kernel-tp-invariance-fuzzer: baseline not written: stub refusal')
process.exit(rc)
`

interface Scenario {
  /** The side of the corpus case the author's commit adds. */
  readonly side: 'tp' | 'fp'
  readonly fuzzerExit?: number
  readonly writes?: string
  /** A non-parity file the reviewer commits (an independence breach). */
  readonly foreign?: boolean
}

async function review(t: TestContext, s: Scenario) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tp-baseline-loop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
    TP_RC: String(s.fuzzerExit ?? 0),
    TP_WRITES: s.writes ?? 'refreshed\n',
  }
  const wt = join(dir, 'wt')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: wt, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(join(wt, rel, '..'), { recursive: true })
      writeFileSync(join(wt, rel), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(wt)
  git('init', '-q', '-b', 'main')
  const base = commit(
    {
      'scripts/check-kernel-review.ts': '',
      'scripts/kernel-tp-invariance-fuzzer.mts': FUZZER,
      [BASELINE]: 'recorded\n',
      'tests/kernel-property-fn-fp-fuzzer.test.ts': '',
      'tests/parity/corpus/old-tp.json': JSON.stringify({ id: 'old-tp', side: 'tp' }),
    },
    'base',
  )
  git('checkout', '-q', '-b', 'agents/k')
  const authored = commit(
    { 'tests/parity/corpus/new-case.json': JSON.stringify({ id: 'new-case', side: s.side }) },
    'kernel change',
  )

  /** The gate steps in the order the loop started them. */
  const steps: string[] = []
  let reviewed = ''
  let preflightHead: string | null = null
  const out: string[] = []
  const sink = { write: (text: string) => out.push(text) }
  const argv = ['--worktree', wt, '--base', base, '--bypass-id', BYPASS, '--max-rounds', '1']
  argv.push('--max-fuzz-fixes', '0', '--fuzz-attested', authored, '--log-dir', join(dir, 'logs'))
  const result = await runRedBlueLoop(argv, {
    env,
    stdout: sink,
    stderr: sink,
    run: (command: string, args: readonly string[], opts: RunProcessOptions) => {
      if (command === process.execPath) steps.push(args.join(' '))
      else if (args[0] === 'diff' && args.includes(`${authored}..HEAD`)) steps.push('independence')
      return runProcess(command, args, opts)
    },
    dispatch: async ({ doneFile }: { readonly doneFile: { readonly path: string } }) => {
      const pin = { id: BYPASS, side: 'fp', expected: { confirmed: false } }
      reviewed = commit(
        {
          [`tests/parity/corpus/${BYPASS}.json`]: JSON.stringify(pin),
          [`tests/parity/pin-signatures/${BYPASS}.json`]: `{"id":"${BYPASS}","signature":"sig"}`,
          ...(s.foreign ? { [BASELINE]: 'reviewer edit\n' } : {}),
        },
        REVIEWED,
      )
      writeFileSync(doneFile.path, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
      return { code: 0, output: '', timedOut: false }
    },
    preflight: async ({ head }: { readonly head: string }) => {
      steps.push('preflight')
      preflightHead = head
      return { verdict: conclusive(0), node: 'node-a', output: '' }
    },
  })
  return {
    result,
    steps,
    reviewed,
    preflightHead,
    git,
    baseline: readFileSync(join(wt, BASELINE), 'utf8'),
    out: out.join(''),
  }
}

const UPDATE = 'scripts/kernel-tp-invariance-fuzzer.mts --update-baseline'

test('a new TP corpus case: the baseline is refreshed after the independence check and preflighted at its commit', async t => {
  const r = await review(t, { side: 'tp' })
  assert.equal(r.result.status, 'approved', r.out)
  const at = ['independence', UPDATE, 'preflight'].map(s => r.steps.indexOf(s))
  assert.ok(at[0]! >= 0 && at[0]! < at[1]! && at[1]! < at[2]!, r.steps.join('\n'))
  assert.equal(r.preflightHead, r.git('rev-parse', 'HEAD'))
  assert.equal(r.git('rev-parse', 'HEAD^'), r.reviewed)
  assert.equal(r.git('diff', '--name-only', 'HEAD^', 'HEAD'), BASELINE)
  assert.equal(r.baseline, 'refreshed\n')
  assert.equal(r.git('status', '--porcelain'), '')
})

test('a no-op refresh makes no commit', async t => {
  const r = await review(t, { side: 'tp', writes: 'recorded\n' })
  assert.equal(r.result.status, 'approved', r.out)
  assert.ok(r.steps.includes(UPDATE))
  assert.equal(r.preflightHead, r.reviewed)
  assert.equal(r.git('rev-parse', 'HEAD'), r.reviewed)
})

test('a refused refresh fails the approval closed: no preflight, no commit, a clean tree', async t => {
  for (const [fuzzerExit, status] of [
    [1, 'exhausted'],
    [2, 'inconclusive'],
  ] as const) {
    const r = await review(t, { side: 'tp', fuzzerExit })
    assert.equal(r.result.status, status, r.out)
    assert.notEqual(r.result.exitCode, 0)
    assert.match(r.out, /kernel-tp-invariance-fuzzer\.mts --update-baseline/)
    assert.ok(r.steps.includes(UPDATE))
    assert.equal(r.preflightHead, null)
    assert.equal(r.git('rev-parse', 'HEAD'), r.reviewed)
    assert.equal(r.git('status', '--porcelain'), '')
  }
})

test('without a new TP corpus case the fuzzer never runs', async t => {
  const r = await review(t, { side: 'fp' })
  assert.equal(r.result.status, 'approved', r.out)
  assert.ok(!r.steps.includes(UPDATE), r.steps.join('\n'))
  assert.equal(r.preflightHead, r.reviewed)
})

test('a reviewer that edits the baseline itself is still an independence breach, and the host adds no commit', async t => {
  const r = await review(t, { side: 'tp', foreign: true })
  assert.notEqual(r.result.exitCode, 0)
  assert.match(r.out, /independence breach/)
  assert.ok(!r.steps.includes(UPDATE), r.steps.join('\n'))
  assert.equal(r.git('rev-parse', 'HEAD'), r.reviewed)
})
