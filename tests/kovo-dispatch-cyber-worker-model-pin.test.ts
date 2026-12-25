/**
 * QA bug hunt 9f06c670e (P2): kovo-dispatch `buildWorkerArgv` sent a cyber tier (`opus-cyber` / `fable-cyber`, the
 * exit-42 auto-escalation hop included) as `--model <tier>` ALONE, so dispatch-worker never set `requiredModel` and a
 * custody file pinning another model ran the coding worker on it. Every hop now carries MODEL_MAP's
 * `--expected-model` through the one shared pin (dispatch-cyber-env.mts `workerModelPinArgv`, the R3-05 reviewer
 * hop's builder too), and the real dispatch-worker refuses `proxy-model-mismatch` before any claude session starts;
 * the escalation walker reads that typed DONE reason as a fall-forward, never a pass. Clean twin: a custody pin
 * matching the expected model runs the worker on it.
 *
 * Real chain: the shipped buildWorkerArgv -> the real scripts/dispatch-worker.mjs -> a `claude` shim boundary
 * (KOVO_DISPATCH_CLAUDE_BIN) that logs its argv.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, type TestContext, test } from 'node:test'
import { PROXY_MODEL_MISMATCH_REASON } from '../scripts/lib/dispatch-cyber-env.mts'
import { classifyEscalationTrigger } from '../scripts/lib/kovo-dispatch-escalation.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')

const { DONE_PREFIX } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { DONE_PREFIX: string }

const { buildWorkerArgv, MODEL_MAP } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as {
  buildWorkerArgv: (o: {
    mode: string
    model: string
    worktree: string
    promptFile: string
    labels: Record<string, string>
  }) => string[]
  MODEL_MAP: Record<string, { expectedModel: string; workerModel?: string }>
}

const CUSTODY_KEY: Record<string, string> = {
  'opus-cyber': 'KOVO_CYBER_OPUS56_MODEL',
  'fable-cyber': 'KOVO_CYBER_FABLE_MODEL',
}

/** The `claude` boundary: logs its argv, prints a clean stream-json session on the pinned model. */
const CLAUDE_SHIM = `#!/usr/bin/env node
const fs = require('node:fs')
const a = process.argv.slice(2)
fs.appendFileSync(process.env.STUB_LOG, JSON.stringify({ args: a }) + '\\n')
const model = a[a.indexOf('--model') + 1]
const out = (v) => process.stdout.write(JSON.stringify(v) + '\\n')
out({ type: 'system', subtype: 'init', model, session_id: 's1' })
out({ type: 'assistant', message: { model, content: [{ type: 'text', text: 'done' }] } })
out({ type: 'result', subtype: 'success', is_error: false, result: 'done' })
`

async function cyberWorker(t: TestContext, tier: string, custodyModel: string) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-cyber-worker-pin-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  mkdirSync(wt)
  const gitEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{
      GIT_COMMITTER_EMAIL: 't@example.invalid',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    },
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: wt, encoding: 'utf8', env: gitEnv })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(wt, 'a.txt'), 'v1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const shim = join(dir, 'claude')
  writeFileSync(shim, CLAUDE_SHIM)
  chmodSync(shim, 0o755)
  const custody = join(dir, 'cyber.env')
  writeFileSync(
    custody,
    `ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_API_KEY=test-only\n${CUSTODY_KEY[tier]}=${custodyModel}\n`,
    { mode: 0o600 },
  )
  const promptFile = join(dir, 'prompt.md')
  writeFileSync(promptFile, 'Implement the change.\n')
  const stubLog = join(dir, 'claude-calls.jsonl')
  const argv = buildWorkerArgv({
    mode: 'implement',
    model: tier,
    worktree: wt,
    promptFile,
    labels: {},
  })
  // Async (spawnSync would block the event loop) so the concurrent describe below overlaps the real spawns.
  const r = await spawnAsync(t, process.execPath, ['scripts/dispatch-worker.mjs', ...argv], {
    cwd: ROOT,
    signal: t.signal,
    env: {
      ...gitEnv,
      HOME: dir,
      NODE_TEST_CONTEXT: '',
      KOVO_CYBER_ENV_FILE: custody,
      KOVO_DISPATCH_CLAUDE_BIN: shim,
      KOVO_STATE_DIR: join(dir, 'state'),
      KOVO_TMP_DIR: join(dir, 'tmp'),
      STUB_LOG: stubLog,
      KOVO_SYNC_PRIORITIES_REPO: wt,
    },
  })
  const calls = existsSync(stubLog)
    ? readFileSync(stubLog, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as { args: string[] })
    : []
  return { r, calls }
}

for (const tier of ['opus-cyber', 'fable-cyber']) {
  const expected = MODEL_MAP[tier].expectedModel

  test(`${tier} worker argv carries the MODEL_MAP expected-model pin`, () => {
    const argv = buildWorkerArgv({
      mode: 'implement',
      model: tier,
      worktree: '/w',
      promptFile: '/p',
      labels: {},
    })
    // An opus-cyber job's worker runs on the version-named tier of its claude-opus-5-6 pin.
    const workerTier = tier === 'opus-cyber' ? 'opus-cyber-56' : tier
    assert.equal(argv[argv.indexOf('--model') + 1], workerTier)
    assert.equal(argv[argv.indexOf('--expected-model') + 1], expected)
  })
}

// Each dispatch-worker run owns its tmp dir, state dir and HOME, so the four real spawns overlap.
describe('cyber custody pin through the real dispatch-worker', { concurrency: true }, () => {
  for (const tier of ['opus-cyber', 'fable-cyber']) {
    const expected = MODEL_MAP[tier].expectedModel

    test(`${tier}: a custody file naming another model is refused (proxy-model-mismatch), no session runs`, async t => {
      const { r, calls } = await cyberWorker(t, tier, 'claude-sonnet-5-5')
      assert.equal(r.status, 1, r.stderr)
      assert.match(
        r.stderr,
        new RegExp(
          `proxy-model-mismatch: proxy pins "claude-sonnet-5-5", expected model is ${expected}`,
        ),
      )
      assert.equal(calls.length, 0, 'no claude session ran on the mismatched model')
    })

    test(`${tier} clean twin: a custody pin matching the expected model runs the worker`, async t => {
      const { r, calls } = await cyberWorker(t, tier, expected)
      assert.doesNotMatch(r.stderr, /proxy-model-mismatch/)
      assert.ok(calls.length >= 1, r.stderr)
      for (const { args } of calls) assert.equal(args[args.indexOf('--model') + 1], expected)
    })
  }
})

test('plain tiers keep the single expected-model pin and no --model', () => {
  const argv = buildWorkerArgv({
    mode: 'implement',
    model: 'opus',
    worktree: '/w',
    promptFile: '/p',
    labels: {},
  })
  assert.equal(argv.includes('--model'), false)
  assert.equal(argv[argv.indexOf('--expected-model') + 1], MODEL_MAP.opus.expectedModel)
})

test('the escalation walker reads a cyber proxy-model-mismatch DONE line as a fall-forward, never a pass', () => {
  const done = `${DONE_PREFIX} status=failed exit=1 local reason=${PROXY_MODEL_MISMATCH_REASON}`
  const deps = { handoffVerdict: () => 'none', logText: () => `noise\n${done}\n` }
  assert.deepEqual(classifyEscalationTrigger({ stream: 's', model: 'opus-cyber', exit: 1 }, deps), {
    kind: 'fall-forward',
    reason: PROXY_MODEL_MISMATCH_REASON,
  })
})
