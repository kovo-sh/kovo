/**
 * `kovo setup --key-prompt` (the one line a remote user types in their own terminal), hermetic:
 * - the hidden prompt turns echo off through raw mode, never writes the typed key, and validates it with KEY_RE;
 * - no TTY (an agent ran it) is refused with a `needs_human` envelope that tells the user to run the line themselves;
 * - a typed key continues exactly like `--key-stdin`; the remote envelope leads with the line (Windows variant too).
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const auth = await load('src/openrouter-auth.mjs')
const recovery = await load('src/setup-recovery.mjs')
const util = await load('src/util.mjs')
const KEY = 'sk-or-v1-typed-at-the-hidden-prompt'

/** A fake TTY stdin that records raw-mode calls and delivers `chunks` once the reader is listening. */
function fakeTty(chunks: (string | Buffer)[], isTTY = true) {
  class FakeStdin extends EventEmitter {
    isTTY = isTTY
    rawCalls: boolean[] = []
    setRawMode(on: boolean) {
      this.rawCalls.push(on)
      return this
    }
    resume() {
      queueMicrotask(() => {
        for (const chunk of chunks) this.emit('data', chunk)
      })
      return this
    }
    pause() {
      return this
    }
  }
  const input = new FakeStdin()
  let written = ''
  const output = { write: (text: string) => ((written += text), true) }
  return { input, output, written: () => written }
}

test('the hidden prompt turns echo off with raw mode, restores it, and never writes the key', async () => {
  const io = fakeTty([Buffer.from(`${KEY.slice(0, 10)}`), Buffer.from(`${KEY.slice(10)}\r`)])
  const got = await auth.promptOpenRouterKey(io)
  assert.deepEqual(got, { kind: 'key', key: KEY })
  assert.deepEqual(io.input.rawCalls, [true, false])
  assert.equal(io.written(), 'OpenRouter key: \n')
  assert.equal(io.input.listenerCount('data'), 0)
})

test('backspace edits the hidden line, and Ctrl-C cancels without a key', async () => {
  const edited = fakeTty([`${KEY}x\x7f\n`])
  assert.deepEqual(await auth.promptOpenRouterKey(edited), { kind: 'key', key: KEY })
  const cancelled = fakeTty(['sk-or\x03'])
  assert.deepEqual(await auth.promptOpenRouterKey(cancelled), { kind: 'cancelled' })
  assert.deepEqual(cancelled.input.rawCalls, [true, false])
})

test('the typed key is validated with the KEY_RE shape: too short, spaces and overlong input are invalid', async () => {
  assert.deepEqual(await auth.promptOpenRouterKey(fakeTty(['short\r'])), { kind: 'invalid' })
  assert.deepEqual(await auth.promptOpenRouterKey(fakeTty(['sk-or v1 with spaces\r'])), {
    kind: 'invalid',
  })
  assert.deepEqual(await auth.promptOpenRouterKey(fakeTty([`${'k'.repeat(600)}\r`])), {
    kind: 'invalid',
  })
  assert.deepEqual(await auth.promptOpenRouterKey(fakeTty([`${'k'.repeat(512)}\r`])), {
    kind: 'key',
    key: 'k'.repeat(512),
  })
})

test('no TTY never reads stdin or enables raw mode', async () => {
  const io = fakeTty([`${KEY}\r`], false)
  assert.deepEqual(await auth.promptOpenRouterKey(io), { kind: 'no_tty' })
  assert.deepEqual(io.input.rawCalls, [])
  assert.equal(io.written(), '')
})

test('setup --key-prompt without a TTY returns needs_human telling the user to run the line in their terminal', async t => {
  const { cli, calls } = harness(t)
  const result = await cli(['setup', '--json', '--key-prompt'], {
    setup: { promptKey: async () => ({ kind: 'no_tty' }) },
  })
  assert.equal(result.code, 0)
  assert.equal(result.envelope?.status, 'needs_human')
  assert.match(
    result.data.message,
    /the user must run it in their own terminal\. Agents: relay the line below/,
  )
  // The command is the last thing in the message: no sentence runs on after it.
  assert.ok(
    result.data.message.endsWith('The line: ~/.kovo/bin/kovo setup --key-prompt'),
    result.data.message,
  )
  assert.match(
    result.data.message,
    /never run it yourself, ask for the key in chat, or pipe a pasted key/,
  )
  assert.equal(result.envelope?.remediation[0].command, '~/.kovo/bin/kovo setup --key-prompt')
  assert.match(result.envelope?.remediation[0].message ?? '', /The user \(not the agent\)/)
  assert.deepEqual(calls, [])
})

test('setup --key-prompt with an invalid key stops before any setup step', async t => {
  const { cli, calls } = harness(t)
  const result = await cli(['setup', '--json', '--key-prompt'], {
    setup: { promptKey: async () => ({ kind: 'invalid' }) },
  })
  assert.deepEqual([result.envelope?.status, result.code], ['needs_human', 0])
  assert.match(result.data.message, /not an OpenRouter key/)
  assert.deepEqual(calls, [])
})

test('setup --key-prompt saves the typed key through the --key-stdin path and never prints it', async t => {
  const { cli, calls } = harness(t)
  let received: string | null = null
  const prepareOpenRouter = async (_ctx: unknown, options: Record<string, any>) => {
    assert.equal(options.keyStdin, true)
    const key = await options.readStdin()
    return { kind: 'prepared', key, source: 'stdin', credit: { kind: 'ok', balanceUsd: 2 } }
  }
  const saveOpenRouter = async (_ctx: unknown, _conn: unknown, prepared: Record<string, any>) => {
    calls.push('model_key_direct')
    received = prepared.key
    return {
      kind: 'ready',
      source: 'stdin',
      profileId: 'p',
      profileName: 'OpenRouter',
      model: 'm',
      credit: { kind: 'ok', balanceUsd: 2 },
    }
  }
  const result = await cli(['setup', '--json', '--key-prompt', '--app-current'], {
    setup: {
      promptKey: async () => ({ kind: 'key', key: KEY }),
      prepareOpenRouter,
      saveOpenRouter,
    },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(received, KEY)
  assert.ok(calls.includes('model_key_direct'))
  assert.ok(!JSON.stringify(result.envelope).includes(KEY) && !result.stderr.includes(KEY))
})

test('--key-prompt is refused together with --key-stdin or --skip-model-key', async t => {
  const { cli } = harness(t)
  const both = await cli(['setup', '--json', '--key-prompt', '--key-stdin'])
  assert.equal(both.envelope?.status, 'usage')
  const skip = await cli(['setup', '--json', '--key-prompt', '--skip-model-key'])
  assert.equal(skip.envelope?.status, 'usage')
})

test('the remote envelope leads with the keys page and the key-prompt line, with the Windows path on win32', () => {
  for (const [platform, command] of [
    ['linux', '~/.kovo/bin/kovo setup --key-prompt'],
    ['win32', '& "$HOME\\.kovo\\bin\\kovo.cmd" setup --key-prompt'],
  ]) {
    const steps = auth.remoteKeySteps(
      util.createContext({ env: {}, homedir: '/nonexistent', platform }),
    )
    assert.ok(
      steps.startsWith(
        `Create a key at ${auth.OPENROUTER_KEYS_URL}, then run this in your own terminal`,
      ),
    )
    assert.ok(steps.split('\n').includes(`  ${command}`), steps)
    assert.match(steps, /Tell the agent when it is done\. Fallback: .*OPENROUTER_API_KEY/)
    const outcome = recovery.modelOutcome(
      { kind: 'remote', reason: steps, action: steps, command },
      null,
    )
    assert.equal(outcome.fixes[0].command, command)
  }
})

test('a rejected OPENROUTER_API_KEY over SSH on Windows names the PowerShell key-prompt line', async () => {
  const ctx = util.createContext({
    env: { SSH_TTY: '/dev/pts/1', OPENROUTER_API_KEY: 'sk-or-v1-rejected-key' },
    homedir: '/nonexistent',
    platform: 'win32',
    request: async () => ({ status: 401, headers: {}, text: '{}' }),
  })
  const result = await auth.prepareOpenRouter(ctx, {})
  assert.equal(result.kind, 'remote')
  assert.equal(result.command, '& "$HOME\\.kovo\\bin\\kovo.cmd" setup --key-prompt')
  assert.match(result.reason, /set an OPENROUTER_API_KEY user environment variable/)
})
