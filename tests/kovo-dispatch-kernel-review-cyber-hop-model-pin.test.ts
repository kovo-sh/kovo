/**
 * QA bug hunt 518c92719 (P1): the in-dispatch R3-05 reviewer's exit-42 Opus Cyber hop
 * (scripts/lib/kovo-dispatch-kernel-review.mjs `buildReviewerArgv({ model: 'opus-cyber' })`) sent only
 * `--model opus-cyber`, so dispatch-worker never set `requiredModel` and a cyber custody pin naming another model ran
 * the review anyway while the chain attested `Reviewed-by: claude-opus-5-6`. The hop now carries
 * `--expected-model claude-opus-5-6`, and the real dispatch-worker refuses `proxy-model-mismatch` (a typed outage,
 * never a verdict) before any claude session starts. Clean twin: a custody pin matching the reviewer model still runs
 * the review session on that model. Sibling of the pool-node pin (tests/kernel-review-cyber-node-custody-model.test.ts).
 *
 * Real chain: the shipped buildReviewerArgv -> the real scripts/dispatch-worker.mjs -> a `claude` shim boundary
 * (KOVO_DISPATCH_CLAUDE_BIN) that logs its argv.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  cpSync,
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
import { after, type TestContext, test } from 'node:test'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(import.meta.dirname, '..')

const { AUTHOR_SESSION_PIN, buildReviewerArgv, KERNEL_REVIEW_MODEL } = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as {
  buildReviewerArgv: (o: {
    worktree: string
    promptFile: string
    model?: string | null
    effort?: string | null
    expectedModel?: string
  }) => string[]
  AUTHOR_SESSION_PIN: { readonly expectedModel: string }
  KERNEL_REVIEW_MODEL: string
}

/** The `claude` boundary: logs its argv, prints a clean stream-json session on the pinned model. */
const CLAUDE_SHIM = `#!/usr/bin/env node
const fs = require('node:fs')
const a = process.argv.slice(2)
fs.appendFileSync(process.env.STUB_LOG, JSON.stringify({ args: a }) + '\\n')
const model = a[a.indexOf('--model') + 1]
const out = (v) => process.stdout.write(JSON.stringify(v) + '\\n')
out({ type: 'system', subtype: 'init', model, session_id: 's1' })
out({ type: 'assistant', message: { model, content: [{ type: 'text', text: 'VERDICT: APPROVED' }] } })
out({ type: 'result', subtype: 'success', is_error: false, result: 'VERDICT: APPROVED' })
`

const tempDir = () => realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kr-cyber-hop-pin-')))

/** The one-commit reviewed repo, built once; every case dispatches on its own copy. */
const TEMPLATE = tempDir()
after(() => rmSync(TEMPLATE, { recursive: true, force: true }))
const TEMPLATE_WT = join(TEMPLATE, 'wt')
{
  mkdirSync(TEMPLATE_WT)
  const env = hermeticHostEnv(TEMPLATE)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: TEMPLATE_WT, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main', '--template=')
  writeFileSync(join(TEMPLATE_WT, 'kernel.txt'), 'v1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'kernel change')
}

function cyberHop(t: TestContext, custodyModel: string, key = 'KOVO_CYBER_OPUS56_MODEL') {
  const dir = tempDir()
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  cpSync(TEMPLATE_WT, wt, { recursive: true })
  const shim = join(dir, 'claude')
  writeFileSync(shim, CLAUDE_SHIM)
  chmodSync(shim, 0o755)
  const custody = join(dir, 'cyber.env')
  writeFileSync(
    custody,
    `ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_API_KEY=test-only\n${key}=${custodyModel}\n`,
    { mode: 0o600 },
  )
  const promptFile = join(dir, 'prompt.md')
  writeFileSync(promptFile, 'Review the kernel diff.\n')
  const stubLog = join(dir, 'claude-calls.jsonl')
  const argv = buildReviewerArgv({ worktree: wt, promptFile, model: 'opus-cyber' })
  const r = spawnSync(process.execPath, argv, {
    cwd: ROOT,
    encoding: 'utf8',
    // Hermetic: no sync-priorities `git status` fan-out over the host's real worktrees, no real systemd scope.
    env: hermeticHostEnv(dir, {
      KOVO_CYBER_ENV_FILE: custody,
      KOVO_DISPATCH_CLAUDE_BIN: shim,
      STUB_LOG: stubLog,
    }),
  })
  const calls = existsSync(stubLog)
    ? readFileSync(stubLog, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as { args: string[] })
    : []
  return { argv, r, calls }
}

test('the cyber hop argv pins the expected reviewer model', () => {
  const argv = buildReviewerArgv({ worktree: '/w', promptFile: '/p', model: 'opus-cyber' })
  assert.equal(argv[argv.indexOf('--model') + 1], 'opus-cyber-56')
  assert.equal(argv[argv.indexOf('--expected-model') + 1], KERNEL_REVIEW_MODEL)
  assert.equal(KERNEL_REVIEW_MODEL, 'claude-opus-5-6')
  // Regular Opus keeps the same pin.
  const plain = buildReviewerArgv({ worktree: '/w', promptFile: '/p' })
  assert.equal(plain.includes('--model'), false)
  assert.equal(plain[plain.indexOf('--expected-model') + 1], KERNEL_REVIEW_MODEL)
  // The author revision / preflight self-repair reuse the builder on dispatch-worker's coding default.
  const author = buildReviewerArgv({ worktree: '/w', promptFile: '/p', ...AUTHOR_SESSION_PIN })
  assert.equal(author.includes('--model'), false)
  assert.equal(author[author.indexOf('--expected-model') + 1], 'claude-opus-5-6')
})

test('a cyber custody pin naming another model refuses the hop (proxy-model-mismatch), no session runs', t => {
  const { r, calls } = cyberHop(t, 'claude-sonnet-5-5')
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    /proxy-model-mismatch: proxy pins "claude-sonnet-5-5", expected model is claude-opus-5-6/,
  )
  assert.equal(calls.length, 0, 'no claude session ran on the mismatched model')
})

test('clean twin: a cyber custody pin matching the reviewer model runs the review session', t => {
  const { r, calls } = cyberHop(t, 'claude-opus-5-6')
  assert.doesNotMatch(r.stderr, /proxy-model-mismatch/)
  assert.ok(calls.length >= 1, r.stderr)
  for (const { args } of calls) assert.equal(args[args.indexOf('--model') + 1], 'claude-opus-5-6')
})

test('clean twin: custody still carrying only the retired KOVO_CYBER_OPUS_MODEL key runs the reviewer model', t => {
  const { r, calls } = cyberHop(t, 'claude-opus-5-5', 'KOVO_CYBER_OPUS_MODEL')
  assert.doesNotMatch(r.stderr, /proxy-model-mismatch/)
  assert.ok(calls.length >= 1, r.stderr)
  for (const { args } of calls) assert.equal(args[args.indexOf('--model') + 1], 'claude-opus-5-6')
})
