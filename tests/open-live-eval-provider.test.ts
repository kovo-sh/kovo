/**
 * `scripts/lib/open-live-eval-provider.mts` at $0: the real gateway, operator store, key custody and production provider,
 * whose OpenRouter wire is answered by a 127.0.0.1 server (any other origin throws, so no test can reach the network).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { obj, str } from '@earendil-works/pi-schema'
import {
  type EvalCompletion,
  type EvalProviderMode,
  type EvalRequest,
  type EvalTrigger,
  LiveProviderRefusedError,
  openLiveEvalProvider,
} from '../scripts/lib/open-live-eval-provider.mts'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_CREDENTIALS_DIR: undefined,
})
after(() => env[Symbol.dispose]())
const dir = mkdtempSync(join(tmpdir(), 'kovo-live-eval-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const KEY = 'sk-or-fixture-live-eval-0001'
const OPENROUTER = 'https://openrouter.ai'
const ALWAYS: EvalTrigger = { kind: 'always' }

/** An operator data dir with one profile of `model`. */
async function operatorDataDir(model: string = DEFAULT_PROVIDER.model): Promise<string> {
  const dataDir = mkdtempSync(join(dir, 'data-'))
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint: DEFAULT_PROVIDER.endpoint, protocol: 'responses', key: KEY },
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
  return dataDir
}

/** The operator data dir every test reads; the gateway only ever copies it. */
const lockedDataDir = operatorDataDir()

/** A Responses stream of one native tool call; `usage` may carry OpenRouter's exact `cost`. */
function toolCallStream(usage: object): string {
  const item = {
    ...{ type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'bash' },
    ...{ arguments: '{"command":"ls"}', status: 'completed' },
  }
  const frames = [
    { type: 'response.created', response: { id: 'gen-1', status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: '' } },
    {
      ...{ type: 'response.function_call_arguments.delta', output_index: 0, item_id: 'fc_1' },
      delta: item.arguments,
    },
    { type: 'response.output_item.done', output_index: 0, item },
    {
      type: 'response.completed',
      response: { id: 'gen-1', status: 'completed', output: [item], usage },
    },
  ]
  return frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join('')
}

const TOKENS = { input_tokens: 100, output_tokens: 20 }
type Answer = (res: ServerResponse, nth: number) => void
const reply =
  (usage: object = { ...TOKENS, cost: 0.0000123 }): Answer =>
  res =>
    void res.setHeader('content-type', 'text/event-stream').end(toolCallStream(usage))
const json = (res: ServerResponse, status: number, body: object): void =>
  void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
const servedBy =
  (provider_name: string): Answer =>
  res =>
    json(res, 200, { data: { provider_name } })

/** OpenRouter on loopback: `answer` takes the model calls, `generation` the lookups of who served one. */
async function openRouter(t: TestContext, answer: Answer, generation: Answer = servedBy('HostA')) {
  const posts: { body: Record<string, unknown>; authorization: string | undefined }[] = []
  let lookups = 0
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.url?.endsWith('/endpoints')) {
      const pricing = { prompt: '0.00000015', completion: '0.0000006' }
      return json(res, 200, { data: { endpoints: [{ tag: 'hosta', pricing }] } })
    }
    if (req.method === 'GET') return generation(res, ++lookups)
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    posts.push({
      body: JSON.parse(raw) as Record<string, unknown>,
      authorization: req.headers.authorization,
    })
    answer(res, posts.length)
  }
  const server = createServer((req, res) => void handle(req, res))
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const loopback = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const seam: typeof fetch = (input, init) => {
    const url = new URL(String(input))
    assert.equal(url.origin, OPENROUTER)
    return fetch(`${loopback}${url.pathname}${url.search}`, init)
  }
  return { posts, lookups: () => lookups, seams: { fetch: seam } }
}

const request = (): EvalRequest => ({
  scenario: 'gateway-test',
  signal: new AbortController().signal,
  contextOf: () => ({
    systemPrompt: 'You are terse.',
    messages: [{ role: 'user', content: 'List the files.', timestamp: 0 }],
    tools: [{ name: 'bash', description: 'Run a command.', parameters: obj({ command: str() }) }],
  }),
})

type LockedMode = Extract<EvalProviderMode, { kind: 'production_locked_flash' }>

/** Run `calls` concurrent calls through an opened gateway; `line` is what it printed when disposed. */
async function run(
  wire: Awaited<ReturnType<typeof openRouter>>,
  { calls = 1, ...mode }: Partial<LockedMode> & { calls?: number } = {},
) {
  const lines: string[] = []
  const dataDir = mode.dataDir ?? (await lockedDataDir)
  const opened = await openLiveEvalProvider(
    {
      mode: { kind: 'production_locked_flash', budgetUsd: 1, routing: null, ...mode, dataDir },
      trigger: ALWAYS,
      env: {},
      print: line => void lines.push(line),
    },
    wire.seams,
  )
  assert.equal(opened.kind, 'open')
  const completions: EvalCompletion[] = []
  {
    using gateway = opened
    completions.push(
      ...(await Promise.all(Array.from({ length: calls }, () => gateway.complete(request())))),
    )
  }
  assert.equal(lines.length, 1)
  const [line] = lines
  assert.doesNotMatch(line + JSON.stringify(completions), new RegExp(KEY))
  return { completions, line, report: opened.report() }
}

describe('open-live-eval-provider', { concurrency: true }, () => {
  describe('merge-gate refusal', { concurrency: true }, () => {
    test('a real process under KOVO_MERGE_GATE=1 is refused before the data dir is read', async t => {
      const gateway = new URL('../scripts/lib/open-live-eval-provider.mts', import.meta.url).href
      const script = `
      const { openLiveEvalProvider } = await import(${JSON.stringify(gateway)})
      await openLiveEvalProvider({
        mode: { kind: 'production_locked_flash', dataDir: '/nonexistent', budgetUsd: 1, routing: null },
        trigger: { kind: 'always' }, env: process.env, print: console.log,
      })`
      const res = await spawnAsync(t, process.execPath, ['--input-type=module', '-e', script], {
        cwd: dir,
        env: { ...process.env, KOVO_MERGE_GATE: '1' },
        signal: t.signal,
      })
      assert.equal(res.status, 1)
      assert.match(res.stderr, /live_provider_refused/)
      assert.equal(res.stdout, '')
    })

    test('a usable operator profile changes nothing: no request leaves', async t => {
      const wire = await openRouter(t, reply())
      const mode: EvalProviderMode = {
        ...{ kind: 'production_locked_flash', dataDir: await lockedDataDir },
        ...{ budgetUsd: 1, routing: null },
      }
      const opts = { mode, trigger: ALWAYS, env: { KOVO_MERGE_GATE: '1' }, print: () => undefined }
      await assert.rejects(openLiveEvalProvider(opts, wire.seams), LiveProviderRefusedError)
      assert.equal(wire.posts.length, 0)
    })

    test('injected replies need no provider, so they run in a merge gate', async () => {
      const lines: string[] = []
      const spend = {
        ...{ retries: 0, http429: 0, retryWaitMs: 0 },
        ...{ exactUsd: 0, unpricedAttempts: 0, unpricedMaxUsd: 0 },
      }
      const gateway = await openLiveEvalProvider({
        mode: {
          kind: 'injected',
          complete: async () => ({ kind: 'failed', failure: 'server', detail: 'scripted', spend }),
        },
        trigger: ALWAYS,
        env: { KOVO_MERGE_GATE: '1' },
        print: line => void lines.push(line),
      })
      assert.equal(gateway.kind, 'open')
      await gateway.complete(request())
      gateway[Symbol.dispose]()
      assert.match(lines[0], /calls=1 retries=0 .*spent=\$0\.0000 .*failed=1/)
    })
  })

  describe('locked model, retries and exact dollars', { concurrency: true }, () => {
    test('a native tool call comes back with its exact cost and the host that served it', async t => {
      // OpenRouter writes the generation record a moment after the reply.
      const late: Answer = (res, nth) =>
        nth < 3 ? json(res, 404, {}) : servedBy('HostA')(res, nth)
      const wire = await openRouter(t, reply(), late)
      const { completions, line, report } = await run(wire)
      const [done] = completions
      assert.equal(done.kind, 'reply')
      assert.equal(done.servingProvider, 'HostA')
      assert.deepEqual(
        done.message.content.flatMap(c => (c.type === 'toolCall' ? [[c.name, c.arguments]] : [])),
        [['bash', { command: 'ls' }]],
      )
      assert.equal(wire.posts.length, 1)
      assert.equal(wire.posts[0].body.model, DEFAULT_PROVIDER.model)
      assert.equal(wire.posts[0].authorization, `Bearer ${KEY}`)
      assert.equal(report.exactUsd, 0.0000123)
      assert.match(line, /calls=1 retries=0 .* spent=\$0\.0000123 budget=\$1\.0000 /)
      assert.match(line, /served_by=\[HostA 1\]$/)
    })

    test('a retried attempt is counted, and dollars add up over calls', async t => {
      const wire = await openRouter(t, (res, nth) =>
        nth === 1 ? json(res, 500, { error: { message: 'busy' } }) : reply()(res, nth),
      )
      const { report, line } = await run(wire, { calls: 2 })
      assert.equal(wire.posts.length, 3)
      assert.equal(report.retries, 1)
      assert.ok(report.retryWaitMs > 0)
      assert.equal(report.unpricedAttempts, 0)
      assert.match(line, /calls=2 retries=1 .* spent=\$0\.0000246 budget/)
    })

    test('a reply without a reported cost is never passed off as exact', async t => {
      const { report, line } = await run(await openRouter(t, reply(TOKENS)))
      assert.equal(report.exactUsd, 0)
      assert.equal(report.unpricedAttempts, 1)
      assert.ok(report.unpricedMaxUsd > 0)
      assert.match(line, /spent=\$0\.0000 unpriced_attempts=1 \(<= \$0\.0\d+ more\)/)
    })

    test('a data dir without the locked model fails closed', async t => {
      const wire = await openRouter(t, reply())
      const dataDir = await operatorDataDir('vendor/other-model')
      await assert.rejects(run(wire, { dataDir }), /no usable OpenRouter profile of deepseek/)
      assert.equal(wire.posts.length, 0)
    })
  })

  describe('spend ceiling', { concurrency: true }, () => {
    test('a call whose worst case does not fit is never sent', async t => {
      const wire = await openRouter(t, reply())
      const { completions, line } = await run(wire, { budgetUsd: 0.0001 })
      assert.equal(completions[0].kind, 'over_budget')
      assert.equal(wire.posts.length, 0)
      assert.match(line, /spent=\$0\.0000 budget=\$0\.0001 over_budget=1 /)
    })

    test('concurrent calls share the ceiling: one waits until the other gives its hold back', async t => {
      let open = 0
      let mostOpen = 0
      const wire = await openRouter(t, (res, nth) => {
        mostOpen = Math.max(mostOpen, ++open)
        setTimeout(() => {
          open--
          reply()(res, nth)
        }, 50)
      })
      // The output ceiling alone is worth about $0.02: two worst cases never fit, one always does.
      const worstUsd = (DEFAULT_PROVIDER.maxTokens * DEFAULT_PROVIDER.outputCostPerMtok) / 1e6
      const { completions } = await run(wire, { calls: 3, budgetUsd: worstUsd * 1.5 })
      assert.deepEqual(
        completions.map(c => c.kind),
        ['reply', 'reply', 'reply'],
      )
      assert.equal(mostOpen, 1)
    })

    test('a budget that is no positive number is refused', async t => {
      const wire = await openRouter(t, reply())
      for (const budgetUsd of [0, -1, Number.NaN, Number.POSITIVE_INFINITY])
        await assert.rejects(run(wire, { budgetUsd }), /positive USD budget/)
    })
  })

  describe('serving-provider attestation', { concurrency: true }, () => {
    test('the pinned routing is on the wire and the host it allows is attested', async t => {
      const wire = await openRouter(t, reply())
      const { completions } = await run(wire, { routing: { only: ['hosta'] } })
      assert.equal(completions[0].kind, 'reply')
      assert.deepEqual((wire.posts[0].body.provider as { only?: unknown }).only, ['hosta'])
    })

    const refused: readonly [string, Answer, string | null][] = [
      ['another host', servedBy('HostB'), 'HostB'],
      ['a host OpenRouter never names', res => json(res, 404, {}), null],
    ]
    for (const [what, generation, servingProvider] of refused)
      test(`${what} is refused under a pin and keeps its cost`, async t => {
        const wire = await openRouter(t, reply(), generation)
        const { completions, report, line } = await run(wire, { routing: { only: ['hosta'] } })
        assert.equal(completions[0].kind, 'provider_not_attested')
        assert.equal(completions[0].servingProvider, servingProvider)
        assert.equal(report.exactUsd, 0.0000123)
        assert.match(line, /not_attested=1/)
      })
  })

  describe('if_changed', { concurrency: true }, () => {
    test('only a change in the import closure opens the provider', async () => {
      const root = mkdtempSync(join(dir, 'repo-'))
      const git = (...args: string[]): string =>
        execFileSync(
          'git',
          [
            '-c',
            'user.name=t',
            '-c',
            'user.email=t@example.test',
            '-c',
            'commit.gpgsign=false',
            ...args,
          ],
          { cwd: root, encoding: 'utf8' },
        ).trim()
      const commit = (file: string, text: string): string => {
        writeFileSync(join(root, file), text)
        git('add', '.')
        git('commit', '-qm', file)
        return git('rev-parse', 'HEAD')
      }
      git('init', '-q')
      mkdirSync(join(root, 'lib'))
      writeFileSync(join(root, 'lib/prompt.ts'), 'export const prompt = 1\n')
      const base = commit('eval.ts', "import './lib/prompt.ts'\n")
      const lines: string[] = []
      const open = (from: string) =>
        openLiveEvalProvider({
          mode: { kind: 'injected', complete: () => Promise.reject(new Error('never called')) },
          trigger: {
            ...{ kind: 'if_changed', base: from, root },
            ...{ entries: [join(root, 'eval.ts')], dirs: [] },
          },
          env: process.env,
          print: line => void lines.push(line),
        })
      commit('notes.md', 'unrelated\n')
      assert.equal((await open(base)).kind, 'unchanged')
      assert.deepEqual(lines, ['LIVE_EVAL_SKIPPED_UNCHANGED calls=0 retries=0 spent=$0'])
      commit('lib/prompt.ts', 'export const prompt = 2\n')
      assert.equal((await open(base)).kind, 'open')
      await assert.rejects(open('no-such-ref'), /git diff failed/)
    })
  })
})
