/**
 * Per-job dispatch env never leaks into nested dispatches (scripts/lib/dispatch-job-env.mts). Every per-job variable
 * is named `KOVO_JOB_*`; each worker child spawn path (claude via dispatch-worker, agy, codex) drops the prefix.
 * Regressions this guards: `KOVO_WORKER_SESSION` gave nested jobs a stale `--resume`, and the deadline env gave a
 * nested job the outer job's deadline. The variable set is discovered from the rule (source scan), never copied.
 * Assertions compare variable NAMES only: env values are never printed.
 */
import { strict as assert } from 'node:assert'
import { spawnSync } from 'node:child_process'
import type { ChildProcessByStdio } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { PassThrough } from 'node:stream'
import type { Readable } from 'node:stream'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import * as agy from '../scripts/lib/dispatch-agy.mts'
import { JOB_ENV_PREFIX, withoutJobEnv } from '../scripts/lib/dispatch-job-env.mts'
import { DEADLINE_ENV } from '../scripts/lib/dispatch-safeguards.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPTS = join(REPO_ROOT, 'scripts')
const MODEL = 'claude-opus-5-5'
const codex = (await import(join(SCRIPTS, 'lib', 'dispatch-codex.mjs'))) as {
  codexLocalEnv(env: Record<string, string | undefined>): Record<string, string | undefined>
}
const { WORKER_TITLE_ENV, WORKER_WHY_ENV } = (await import(
  join(SCRIPTS, 'lib', 'dispatch-title-why.mjs')
)) as { WORKER_TITLE_ENV: string; WORKER_WHY_ENV: string }
const { WORKER_STREAM_ENV } = (await import(join(SCRIPTS, 'lib', 'worker-registry.mjs'))) as {
  WORKER_STREAM_ENV: string
}

/** Every `KOVO_JOB_*` name any dispatcher source mentions: the rule is the registry. */
function discoverJobVars(): string[] {
  const names = new Set<string>()
  const re = new RegExp(`\\b${JOB_ENV_PREFIX}[A-Z0-9_]+\\b`, 'g')
  for (const rel of readdirSync(SCRIPTS, { recursive: true, encoding: 'utf8' })) {
    if (rel.includes('node_modules') || !/\.(mjs|mts|ts|js|sh)$/.test(rel)) continue
    for (const m of readFileSync(join(SCRIPTS, rel), 'utf8').matchAll(re)) names.add(m[0])
  }
  return [...names].sort()
}

const JOB_VARS = discoverJobVars()
// One value valid for every reader: an integer epoch (deadline), a stream name, and a display label at once.
const JOB_VALUE = String(Math.floor(Date.now() / 1000) + 3600)
const jobEnv = (): Record<string, string> =>
  Object.fromEntries(JOB_VARS.map(k => [k, JOB_VALUE] as const))
const leaked = (env: Record<string, unknown>) =>
  Object.keys(env).filter(k => k.startsWith(JOB_ENV_PREFIX))

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (tag: string) => {
  const d = mkdtempSync(join(tmpdir(), `kovo-job-env-${tag}-`))
  roots.push(d)
  return d
}

describe('per-job KOVO_JOB_* env never reaches a worker child', () => {
  it('the rule covers every exported per-job constant (discovered by scan, not a copy)', () => {
    for (const name of [DEADLINE_ENV, WORKER_STREAM_ENV, WORKER_TITLE_ENV, WORKER_WHY_ENV]) {
      assert.ok(name.startsWith(JOB_ENV_PREFIX), `${name} must carry the ${JOB_ENV_PREFIX} prefix`)
      assert.ok(JOB_VARS.includes(name), `${name} missing from the discovered set`)
    }
  })

  it('withoutJobEnv drops the prefix and keeps every other var (PATH)', () => {
    const out = withoutJobEnv({ ...jobEnv(), PATH: '/usr/bin', KOVO_POOL_NODE: 'n1' })
    assert.deepEqual(leaked(out), [])
    assert.equal(out.PATH, '/usr/bin')
    assert.equal(out.KOVO_POOL_NODE, 'n1')
  })

  it('codex child env drops every per-job var', () => {
    const out = codex.codexLocalEnv({ ...jobEnv(), PATH: '/usr/bin' })
    assert.deepEqual(leaked(out), [])
    assert.equal(out.PATH, '/usr/bin')
  })

  it('agy spawn env drops every per-job var while the deadline still bounds --print-timeout', async () => {
    const root = tmp('agy')
    mkdirSync(join(root, 'wt'))
    let seen: Record<string, string | undefined> = {}
    let argv: string[] = []
    const spawnImpl = (_bin: string, a: string[], o: { env?: NodeJS.ProcessEnv }) => {
      seen = o.env ?? {}
      argv = a
      const c = Object.assign(new EventEmitter(), {
        stdout: new PassThrough(),
        stderr: new PassThrough(),
        kill: () => true,
      })
      setImmediate(() => {
        c.stdout.end(JSON.stringify({ status: 'SUCCESS', response: 'OK', denied_actions: [] }))
        setImmediate(() => c.emit('close', 0))
      })
      return c as unknown as ChildProcessByStdio<null, Readable, Readable>
    }
    const res = await agy.runAgyWorker({
      mode: 'review',
      model: 'neon',
      worktree: join(root, 'wt'),
      prompt: 'review it',
      stream: 'env-strip',
      env: {
        ...process.env,
        ...jobEnv(),
        KOVO_POOL_NODE: '',
        KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
      },
      localLease: null,
      spawnImpl,
    })
    assert.equal(res.exitCode, 0, String(res.reason))
    assert.deepEqual(leaked(seen), [])
    assert.ok(seen.PATH, 'PATH survives')
    const t = Number.parseInt(argv[argv.indexOf('--print-timeout') + 1] ?? '', 10)
    assert.ok(t > 0 && t <= 3600, 'the job deadline was read in-process before the strip')
  })

  it('end-to-end: worker-exec passes the current brief and strips dispatcher-only vars', () => {
    const dir = tmp('bin')
    const wt = tmp('wt')
    const logPath = join(dir, 'call.json')
    const claudeBin = join(dir, 'mock-claude.mjs')
    const brief =
      '## Deliverable Check\n```json\n{"must_exist":[{"kind":"file","path":"README.md"}]}\n```\n'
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
    // The mock records env NAMES only (never values).
    writeFileSync(
      claudeBin,
      `#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs'
const names = Object.keys(process.env)
writeFileSync(process.env.MOCK_LOG, JSON.stringify({
  job: names.filter(k => k.startsWith(${JSON.stringify(JOB_ENV_PREFIX)})),
  path: names.includes('PATH'),
  brief: Boolean(process.env.KOVO_WORKER_BRIEF) &&
    readFileSync(process.env.KOVO_WORKER_BRIEF, 'utf8') === ${JSON.stringify(brief)},
}))
for (const f of ${JSON.stringify(frames)}) process.stdout.write(JSON.stringify(f) + '\\n')
`,
    )
    chmodSync(claudeBin, 0o755)
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('CLAUDE_CODE_')) env[k] = v
    Object.assign(env, jobEnv(), {
      KOVO_DISPATCH_CLAUDE_BIN: claudeBin,
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      KOVO_TMPDIR: dir,
      KOVO_WORKER_BRIEF: join(dir, 'parent-brief.md'),
      MOCK_LOG: logPath,
      ANTHROPIC_API_KEY: 'test-placeholder',
    })
    const r = spawnSync(
      process.execPath,
      [
        join(SCRIPTS, 'kovo-dispatch.mjs'),
        'worker-exec',
        '--stream',
        'env-strip',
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
      job: string[]
      path: boolean
      brief: boolean
    }
    assert.deepEqual(call.job, [], 'a nested dispatch would inherit the outer job facts')
    assert.equal(call.path, true, 'non-job vars still reach the worker')
    assert.equal(call.brief, true, 'the worker can read its own Deliverable Check brief')
  })
})
