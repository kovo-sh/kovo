/**
 * The redblue loop's gate-failure contract with the async post-merge lane (kernel-post-merge-review.mts):
 *   - a red approval gate's failures are written into the loop's own `approval_gates` event, which the kernel child
 *     reads back (post-merge-review-redblue-log.mts `readRedblueAttemptLog`) onto its `review_error` row;
 *   - `--prior-gate-failures <json>` renders a previous attempt's failures into the round-1 reviewer prompt.
 * In-process loop with a scripted runner (no git / claude children), plus the real CLI for flag validation.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { readRedblueAttemptLog } from '../scripts/lib/post-merge-review-redblue-log.mts'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'kernel-redblue-loop.mjs',
)
const BYPASS = 'k1-gate-pin-fp'
const FAKE_BIN = '/fake/dispatch-worker.mjs'
type Run = (
  cmd: string,
  args: string[],
  opts: { env?: Record<string, string> },
) => Promise<{ code: number; output: string }>
interface LoopModule {
  runRedBlueLoop(
    options: Record<string, unknown>,
    deps: Record<string, unknown>,
  ): Promise<{ status: string }>
  parseArgs(argv: string[]): { priorGateFailures: string[] }
}
const mod = (await import(pathToFileURL(SCRIPT).href)) as LoopModule
class Sink {
  text = ''
  write(s: string) {
    this.text += s
    return true
  }
}

/** One round: the reviewer writes APPROVED but never commits its pin; every check script is green. */
async function approvedWithoutPin(t: TestContext, priorGateFailures: string[]) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-redblue-gates-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const worktree = join(root, 'wt')
  mkdirSync(join(worktree, 'tests'), { recursive: true })
  writeFileSync(join(worktree, 'tests', 'kernel-property-fn-fp-fuzzer.test.ts'), '// stub\n')
  const prompts: string[] = []
  const run: Run = async (cmd, args, opts) => {
    if (cmd === 'git') return { code: 0, output: args[0] === 'rev-parse' ? 'abc0000000' : '' }
    if (args[0] === FAKE_BIN) {
      prompts.push(readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8'))
      const verdictFile = opts.env?.KOVO_REDBLUE_VERDICT_FILE
      if (verdictFile)
        writeFileSync(verdictFile, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
      return { code: 0, output: '[dispatch-worker] DONE status=clean exit=0 mode=implement' }
    }
    return { code: 0, output: '' } // fuzz + check-kernel-review: green
  }
  const preflight = async () => ({
    verdict: { kind: 'conclusive', value: 0 },
    node: 'fake-node',
    output: '',
  })
  const logDir = join(root, 'logs')
  const res = await mod.runRedBlueLoop(
    { worktree, base: 'main', bypassId: BYPASS, logDir, maxRounds: 1, priorGateFailures },
    {
      ...{ run, preflight, stdout: new Sink(), stderr: new Sink() },
      readFile: (p: string) => readFileSync(p, 'utf8'),
      env: { ...process.env, KOVO_REDBLUE_DISPATCH_BIN: FAKE_BIN },
    },
  )
  return { res, prompts, logDir }
}

test('a red approval gate lands its failures in approval_gates; the next attempt renders them to the reviewer', async t => {
  const first = await approvedWithoutPin(t, [])
  assert.equal(first.res.status, 'exhausted')
  assert.doesNotMatch(first.prompts[0]!, /Previous approval failed/)
  const { gateFailures, authMissing } = readRedblueAttemptLog(first.logDir)
  assert.equal(authMissing, false)
  assert.ok(
    gateFailures.some(g => g.includes(`tests/parity/corpus/${BYPASS}.json`)),
    gateFailures.join('\n'),
  )
  assert.ok(
    gateFailures.some(g => g.includes(`Reviewed-by: claude-opus-5-5 ${BYPASS}`)),
    gateFailures.join('\n'),
  )
  assert.ok(
    gateFailures.some(g => g.includes(`tests/parity/pin-signatures/${BYPASS}.json missing`)),
    gateFailures.join('\n'),
  )
  const second = await approvedWithoutPin(t, [...gateFailures])
  const prompt = second.prompts[0]!
  assert.match(prompt, /## Previous approval failed the loop's independent gate/)
  for (const g of gateFailures) assert.ok(prompt.includes(`- ${g}`), g)
})

test('a missing loop log is no evidence: no auth outage, no gate failures', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-redblue-gates-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.deepEqual(readRedblueAttemptLog(dir), { authMissing: false, gateFailures: [] })
})

test('real CLI: --prior-gate-failures takes a JSON array of strings, anything else is a usage error', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-redblue-gates-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const base = ['--worktree', dir, '--base', 'main', '--bypass-id', BYPASS, '--dry-run']
  const cli = (extra: string[]) =>
    spawnSync(process.execPath, [SCRIPT, ...base, ...extra], {
      encoding: 'utf8',
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: undefined,
        KOVO_REDBLUE_LOG_DIR: join(dir, '..', 'logs'),
      },
    })
  assert.equal(cli(['--prior-gate-failures', JSON.stringify(['a gate'])]).status, 0)
  for (const bad of ['not json', '{"a":1}', '[1]']) {
    const r = cli(['--prior-gate-failures', bad])
    assert.equal(r.status, 2, bad)
    assert.match(r.stderr, /--prior-gate-failures must be a JSON array of strings/)
  }
  assert.deepEqual(mod.parseArgs([...base, '--prior-gate-failures', '["x"]']).priorGateFailures, [
    'x',
  ])
})
