import { strict as assert } from 'node:assert'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  HEADLESS_CLAUDE_ARGS,
  HEADLESS_CLAUDE_ENV,
} from '../scripts/lib/dispatch-headless-claude.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const MODEL = 'claude-opus-5-5'

type Invocation = {
  args: string[]
  env: Record<string, string | undefined>
  envOverrides: Record<string, string>
}
const dispatch = (await import(SCRIPT)) as {
  buildClaudeInvocation: (o: {
    mode: string
    worktree: string
    prompt: string
    baseEnv: Record<string, string>
  }) => Invocation
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (tag: string) => {
  const d = mkdtempSync(join(tmpdir(), `kovo-headless-${tag}-`))
  roots.push(d)
  return d
}

describe('dispatch-worker headless Claude context hygiene', () => {
  it('every worker mode disables auto-memory and loads project settings only', () => {
    const wt = tmp('wt')
    // A hostile host env cannot re-enable auto-memory for the worker child.
    const baseEnv = { PATH: '/bin', CLAUDE_CODE_DISABLE_AUTO_MEMORY: '0' }
    for (const mode of ['implement', 'research', 'review', 'ops']) {
      const inv = dispatch.buildClaudeInvocation({ mode, worktree: wt, prompt: 'p', baseEnv })
      assert.equal(inv.env.CLAUDE_CODE_DISABLE_AUTO_MEMORY, '1', mode)
      assert.equal(inv.envOverrides.CLAUDE_CODE_DISABLE_AUTO_MEMORY, '1', mode)
      const i = inv.args.indexOf('--setting-sources')
      assert.ok(i > 0, `${mode}: ${inv.args.join(' ')}`)
      assert.equal(
        inv.args[i + 1],
        'project',
        'project settings keep the tracked repo hooks + AGENTS.md',
      )
      assert.equal(inv.args.filter(a => a === '--setting-sources').length, 1)
      assert.ok(!inv.args.includes('--bare') && !inv.args.includes('--disable-slash-commands'))
    }
    assert.deepEqual(HEADLESS_CLAUDE_ENV, { CLAUDE_CODE_DISABLE_AUTO_MEMORY: '1' })
    assert.deepEqual([...HEADLESS_CLAUDE_ARGS], ['--setting-sources', 'project'])
  })

  it('end-to-end: the spawned claude child receives the headless env and setting sources', () => {
    const dir = tmp('bin')
    const wt = tmp('wt')
    writeFileSync(join(wt, 'wip.ts'), 'export const wip = 1\n')
    const logPath = join(dir, 'call.json')
    const claudeBin = join(dir, 'mock-claude.mjs')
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
    writeFileSync(
      claudeBin,
      `#!/usr/bin/env node
import { writeFileSync } from 'node:fs'
writeFileSync(process.env.MOCK_LOG, JSON.stringify({ argv: process.argv.slice(2), mem: process.env.CLAUDE_CODE_DISABLE_AUTO_MEMORY ?? null }))
for (const f of ${JSON.stringify(frames)}) process.stdout.write(JSON.stringify(f) + '\\n')
`,
    )
    chmodSync(claudeBin, 0o755)
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('CLAUDE_CODE_')) env[k] = v
    Object.assign(env, {
      KOVO_DISPATCH_CLAUDE_BIN: claudeBin,
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      MOCK_LOG: logPath,
      CLAUDE_CODE_DISABLE_AUTO_MEMORY: '0',
      ANTHROPIC_API_KEY: 'test-placeholder',
    })
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--worktree', wt, '--prompt', 'Task.', '--no-preamble'],
      {
        env,
        encoding: 'utf8',
        timeout: 20_000,
      },
    )
    const call = JSON.parse(readFileSync(logPath, 'utf8')) as { argv: string[]; mem: string | null }
    assert.equal(call.mem, '1', r.stderr)
    const i = call.argv.indexOf('--setting-sources')
    assert.ok(i > 0 && call.argv[i + 1] === 'project', call.argv.join(' '))
    assert.ok(call.argv.includes('-p'))
  })
})
