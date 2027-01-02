/**
 * Two properties of the live Flash evals, at $0: a prover prompt says its source is inline (so no turn is spent listing
 * `/repos`), and the lookup of who served a reply outlives the 3 s limit of a production turn.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { boundaryHoldsDecision, proveDecision } from '../scripts/lib/flash-decision-eval/prover.mts'
import { openLiveEvalProvider } from '../scripts/lib/open-live-eval-provider.mts'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_CREDENTIALS_DIR: undefined,
})
after(() => env[Symbol.dispose]())
const dataDir = mkdtempSync(join(tmpdir(), 'kovo-eval-lookup-'))
after(() => rmSync(dataDir, { recursive: true, force: true }))

test('broken and clean prover prompts carry the same inline-source framing, after the story', () => {
  const story = ['src/app.ts:1: STORY_SOURCE']
  const app = () => () => [200, {}] as [number, object]
  const prompts = [
    proveDecision({ id: 'broken', story, sound: 'confirmed', app }).prompt,
    boundaryHoldsDecision({ id: 'clean', story, app }).prompt,
  ]
  for (const prompt of prompts) {
    const task = prompt.slice(prompt.indexOf('STORY_SOURCE'))
    assert.match(
      task,
      /complete route and handler source for this decision is already inline above/,
    )
    assert.match(task, /nothing to look up in\s+\/repos: do not list or search it/)
    assert.match(task, /Make the deciding tool call immediately\./)
  }
  assert.equal(prompts[0], prompts[1])
})

async function saveLockedProfile(): Promise<void> {
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const { endpoint, model } = DEFAULT_PROVIDER
    const key = 'sk-or-fixture-eval-lookup-0001'
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint, protocol: 'responses', key },
      store,
    )
    const rates = { inputCostPerMtok: 0.15, cachedInputCostPerMtok: 0.003, outputCostPerMtok: 0.6 }
    await saveModelProfile(
      { providerId, name: 'm', model, contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
}

const item = {
  ...{ type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'bash' },
  ...{ arguments: '{"command":"ls"}', status: 'completed' },
}
const usage = { input_tokens: 100, output_tokens: 20, cost: 0.0000123 }
const REPLY = [
  { type: 'response.created', response: { id: 'gen-1', status: 'in_progress' } },
  { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: '' } },
  { type: 'response.output_item.done', output_index: 0, item },
  {
    type: 'response.completed',
    response: { id: 'gen-1', status: 'completed', output: [item], usage },
  },
]
  .map(frame => `data: ${JSON.stringify(frame)}\n\n`)
  .join('')

test('a generation record slower than the production limit still names the host, within 25 s', async t => {
  // Deadlines run ten times faster: production's 3 s ends after 300 ms, before the record arrives at 600 ms.
  const limitOf = new WeakMap<AbortSignal, number>()
  const realTimeout = AbortSignal.timeout.bind(AbortSignal)
  t.mock.method(AbortSignal, 'timeout', (ms: number) => {
    const signal = realTimeout(Math.ceil(ms / 10))
    limitOf.set(signal, ms)
    return signal
  })
  await saveLockedProfile()

  const server = createServer((req, res) => {
    const json = (data: object) =>
      res.setHeader('content-type', 'application/json').end(JSON.stringify({ data }))
    if (req.url?.endsWith('/endpoints')) {
      const pricing = { prompt: '0.00000015', completion: '0.0000006' }
      json({ endpoints: [{ tag: 'hosta', pricing }] })
    } else if (req.method === 'GET') setTimeout(() => json({ provider_name: 'HostA' }), 600)
    else req.resume().on('end', () => res.setHeader('content-type', 'text/event-stream').end(REPLY))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const loopback = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const lookupLimits: (number | undefined)[] = []
  const wire: typeof fetch = (input, init) => {
    const { pathname, search } = new URL(String(input))
    if (pathname.endsWith('/generation'))
      lookupLimits.push(init?.signal ? limitOf.get(init.signal) : undefined)
    return fetch(`${loopback}${pathname}${search}`, init)
  }

  const gateway = await openLiveEvalProvider(
    {
      mode: {
        ...{ kind: 'production_locked_flash', dataDir, budgetUsd: 1 },
        routing: { only: ['hosta'] },
      },
      ...{ trigger: { kind: 'always' }, env: {}, print: () => undefined },
    },
    { fetch: wire },
  )
  assert.equal(gateway.kind, 'open')
  const done = await gateway.complete({
    scenario: 'lookup-timeout',
    signal: new AbortController().signal,
    contextOf: () => ({ messages: [{ role: 'user', content: 'List the files.', timestamp: 0 }] }),
  })
  assert.equal(done.kind, 'reply')
  assert.equal(done.servingProvider, 'HostA')
  // The provider's own background lookup keeps the production limit; the eval's lookup has its own.
  assert.deepEqual(lookupLimits, [3_000, 25_000])
})
