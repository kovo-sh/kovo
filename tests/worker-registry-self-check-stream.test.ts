/**
 * The logical dispatch stream reaches the worker child under a name OUTSIDE the stripped `KOVO_JOB_*` prefix
 * (`WORKER_SELF_CHECK_STREAM_ENV`), so scripts/worker-self-check.sh can pass it to check-cutover-manifest.mts and a
 * cutover-shaped stream with no `## Deliverable Check` block fails closed (exit 1) instead of `OK no ... block`.
 * Regression (pmr-11f27dd60326): the KOVO_JOB_* strip left the self-check reading an env var nobody set.
 */
import { strict as assert } from 'node:assert'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { JOB_ENV_PREFIX } from '../scripts/lib/dispatch-job-env.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPTS = join(REPO_ROOT, 'scripts')
const MODEL = 'claude-opus-5-5'
const STREAM = 'app-a-cutover-env'
const { WORKER_SELF_CHECK_STREAM_ENV } = (await import(
  join(SCRIPTS, 'lib', 'worker-registry.mjs')
)) as {
  WORKER_SELF_CHECK_STREAM_ENV: string
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (tag: string) => {
  const d = mkdtempSync(join(tmpdir(), `kovo-selfcheck-stream-${tag}-`))
  roots.push(d)
  return d
}

describe('worker-exec hands the stream to worker-self-check outside KOVO_JOB_*', () => {
  it('worker-self-check.sh passes this exact env var as --stream', () => {
    assert.ok(
      !WORKER_SELF_CHECK_STREAM_ENV.startsWith(JOB_ENV_PREFIX),
      'the job-env strip would drop it',
    )
    const sh = readFileSync(join(SCRIPTS, 'worker-self-check.sh'), 'utf8')
    assert.ok(
      sh.includes(`--stream "\${${WORKER_SELF_CHECK_STREAM_ENV}:-}"`),
      'self-check reads a different var',
    )
  })

  it('end-to-end: a cutover stream without a Deliverable Check block fails the worker manifest check', () => {
    const dir = tmp('bin')
    const wt = tmp('wt')
    const logPath = join(dir, 'call.json')
    const claudeBin = join(dir, 'mock-claude.mjs')
    const brief = '# Cutover brief\n\nNo deliverable manifest here.\n'
    const frames = [
      { type: 'system', subtype: 'init', model: MODEL, session_id: 's' },
      {
        type: 'assistant',
        message: { model: MODEL, role: 'assistant', content: [{ type: 'text', text: 'ok' }] },
      },
      {
        type: 'result',
        subtype: 'success',
        is_error: false,
        safety_stops: 0,
        result: 'ok',
        usage: { input_tokens: 1, output_tokens: 1, fallback_credit: null },
        modelUsage: { [MODEL]: { inputTokens: 1, outputTokens: 1 } },
      },
    ]
    // The mock worker runs the same check-cutover-manifest call worker-self-check.sh step 6 makes.
    writeFileSync(
      claudeBin,
      `#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
const stream = process.env[${JSON.stringify(WORKER_SELF_CHECK_STREAM_ENV)}] ?? ''
const r = spawnSync(process.execPath, [${JSON.stringify(join(SCRIPTS, 'check-cutover-manifest.mts'))},
  '--brief', process.env.KOVO_WORKER_BRIEF ?? '', '--repo', process.cwd(), '--stream', stream], { encoding: 'utf8' })
writeFileSync(process.env.MOCK_LOG, JSON.stringify({ stream, status: r.status }))
for (const f of ${JSON.stringify(frames)}) process.stdout.write(JSON.stringify(f) + '\\n')
`,
    )
    chmodSync(claudeBin, 0o755)
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('CLAUDE_CODE_') && k !== WORKER_SELF_CHECK_STREAM_ENV)
        env[k] = v
    Object.assign(env, {
      KOVO_DISPATCH_CLAUDE_BIN: claudeBin,
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      KOVO_TMPDIR: dir,
      MOCK_LOG: logPath,
      ANTHROPIC_API_KEY: 'test-placeholder',
    })
    const r = spawnSync(
      process.execPath,
      [
        join(SCRIPTS, 'kovo-dispatch.mjs'),
        'worker-exec',
        '--stream',
        STREAM,
        '--mode',
        'research',
        '--model',
        'opus',
        '--base',
        '0'.repeat(40),
        '--prompt-b64',
        Buffer.from(brief).toString('base64'),
      ],
      { cwd: wt, env, encoding: 'utf8', timeout: 20_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    const call = JSON.parse(readFileSync(logPath, 'utf8')) as {
      stream: string
      status: number | null
    }
    assert.equal(call.stream, STREAM, 'the worker never saw its own stream')
    assert.equal(call.status, 1, 'a cutover brief with no Deliverable Check block must fail closed')
  })
})
