/**
 * `KOVO_OFFLINE` and `KOVO_ZDR_MODE` are privacy switches: every usual spelling of "on" turns them on, only an empty value or a
 * usual spelling of "off" leaves them off, and compose hands both to the server container.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { normalizeContext } from '@earendil-works/pi-ai'
// @ts-expect-error untyped zero-dependency CLI module
import { installUpdate } from '../packages/cli/src/install-update.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { isPrivacySwitchOn as cliReadsOn } from '../packages/cli/src/privacy-switch.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { STACK_SETTINGS } from '../packages/cli/src/stack-compose-words.mjs'
import { isLocalModelEnvEnabled } from '../src/domain/provider.ts'
import { checkForKovoUpdate } from '../src/server/app/update-check.ts'
import { isZdrModeEnabled } from '../src/server/redact.ts'
import { readOpenRouterHostChoices } from '../src/server/runtime/llm/openrouter-host-choices.ts'
import { openProfileStream } from '../src/server/runtime/llm/provider-core-stream.ts'
import { withEnv } from './helpers/with-env.ts'
import { granted } from './helpers/unlimited-spend.ts'

/** The last one is no known word: a mistyped privacy switch must not be off without a word. */
const ON = ['1', 'true', 'TRUE', 'yes', 'on', 'On', ' true ', 'enabled']
const OFF = [undefined, '', '  ', '0', 'false', 'no', 'OFF']

/** How many requests one model call puts on the wire, and the text of its error. */
async function modelCall(offline: string | undefined): Promise<{ sent: number; error: string }> {
  using _env = withEnv({ KOVO_OFFLINE: offline })
  let sent = 0
  const refuse: typeof fetch = async () => {
    sent += 1
    return new Response('{"error":{"message":"stop"}}', {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })
  }
  const opened = await openProfileStream(
    {
      endpoint: 'https://openrouter.ai/api/v1',
      protocol: 'responses',
      model: 'vendor/model',
      key: 'sk-test',
    },
    'test',
    { timeouts: { kind: 'policy' } },
    { fetch: refuse },
    {
      method: 'stream',
      transcript: normalizeContext({ messages: [{ role: 'user', content: 'hi', timestamp: 0 }] }),
      streamOptions: {},
    },
  )
  const { stream, release } = granted(opened)
  let error = ''
  for await (const event of stream) {
    if (event.type === 'error') error = event.error.errorMessage ?? ''
  }
  release()
  return { sent, error }
}

for (const value of ON) {
  test(`KOVO_OFFLINE=${JSON.stringify(value)} keeps every model request in the process`, async () => {
    const { sent, error } = await modelCall(value)
    assert.equal(sent, 0)
    assert.notEqual(error, '')
  })

  test(`KOVO_OFFLINE=${JSON.stringify(value)} is the same switch for the lookups around a model call`, async () => {
    using _env = withEnv({ KOVO_OFFLINE: value, KOVO_ALLOW_LOCAL_MODEL: undefined })
    const never = async (): Promise<never> => assert.fail('offline mode must not look anything up')
    assert.deepEqual(await readOpenRouterHostChoices('vendor/model', null, never), {
      kind: 'unreadable',
      why: 'offline',
    })
    assert.equal(
      isLocalModelEnvEnabled(),
      true,
      'the loopback model offline mode asks for is allowed',
    )
    const update = await checkForKovoUpdate({ env: { KOVO_OFFLINE: value }, fetchImpl: never })
    assert.equal(update.error, 'offline_mode')
    const installed = await installUpdate(
      {
        env: { KOVO_OFFLINE: value },
        platform: 'linux',
        installSource: () => ({ kind: 'package' }),
        request: never,
      },
      'patient',
    )
    assert.equal(installed.kind, 'unknown')
  })

  test(`KOVO_ZDR_MODE=${JSON.stringify(value)} turns ZDR redaction on`, () => {
    assert.equal(isZdrModeEnabled({ KOVO_ZDR_MODE: value }), true)
  })
}

for (const value of OFF) {
  test(`${JSON.stringify(value) ?? 'unset'} leaves both switches off`, async () => {
    assert.equal(isZdrModeEnabled({ KOVO_ZDR_MODE: value }), false)
    assert.equal(cliReadsOn(value), false, 'the CLI reads it the same way')
    assert.equal((await modelCall(value)).sent, 1)
  })
}

test('compose hands both switches to the server, and the CLI ships the same file', () => {
  const compose = readFileSync(new URL('../docker-compose.yml', import.meta.url), 'utf8')
  const server = compose.slice(compose.indexOf('\n  kovo:\n'), compose.indexOf('\nvolumes:\n'))
  for (const name of ['KOVO_OFFLINE', 'KOVO_ZDR_MODE']) {
    assert.ok(server.includes(`\n      ${name}: "\${${name}:-}"\n`), `${name} pass-through`)
    assert.ok(STACK_SETTINGS.includes(name), `${name} is a setting, not a secret`)
  }
  assert.equal(
    readFileSync(new URL('../packages/cli/assets/docker-compose.yml', import.meta.url), 'utf8'),
    compose,
  )
})
