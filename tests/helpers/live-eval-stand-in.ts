/**
 * OpenRouter on this machine for the live eval gateway (`scripts/lib/open-live-eval-provider.mts`): an operator data dir with a
 * profile of the locked model, and a server that answers its Responses calls and says which host served them. In-process
 * callers pass `seams`; a spawned script gets there with `nodeArgs` and `env` (`openrouter-stand-in-preload.mjs`).
 */
import type { IncomingMessage, ServerResponse } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { DEFAULT_PROVIDER } from '../../src/domain.ts'
import { saveModelProvider } from '../../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type { ProviderTestSeams } from '../../src/server/runtime/llm/provider-core-options.ts'
import { Store } from '../../src/server/store.ts'
import { listenDisposable } from './disposable.ts'

export const STAND_IN_KEY = 'zq-loopback-provider-key-0001'
const PRELOAD = new URL('./openrouter-stand-in-preload.mjs', import.meta.url).href

/** One model call as it reached the wire. */
export interface AskedCall {
  readonly system: string
  readonly user: string
  readonly tools: readonly string[]
  readonly body: Readonly<Record<string, unknown>>
}

export interface StandInReply {
  readonly text?: string
  readonly reasoning?: string
  readonly toolCalls?: readonly { readonly name: string; readonly arguments: string }[]
  /** The reply was cut off at the output limit. */
  readonly truncated?: boolean
}

export interface StandInOptions {
  readonly answer: (call: AskedCall) => StandInReply
  readonly costUsd?: number
  /** The host that served every reply (`null`: OpenRouter never names one). */
  readonly host?: string | null
}

/** A Responses stream of `reply`. */
function streamOf(id: string, reply: StandInReply, costUsd: number): string {
  const { text = '', reasoning = '', toolCalls = [], truncated = false } = reply
  const items = [
    ...(reasoning === ''
      ? []
      : [
          {
            type: 'reasoning',
            id: `rs_${id}`,
            summary: [{ type: 'summary_text', text: reasoning }],
          },
        ]),
    ...(text === ''
      ? []
      : [
          {
            ...{ type: 'message', id: `msg_${id}`, role: 'assistant', status: 'completed' },
            content: [{ type: 'output_text', text, annotations: [] }],
          },
        ]),
    ...toolCalls.map((call, i) => ({
      ...{ type: 'function_call', id: `fc_${id}_${i}`, call_id: `call_${id}_${i}` },
      ...{ ...call, status: 'completed' },
    })),
  ]
  const usage = {
    ...{ input_tokens: 10, output_tokens: 50, total_tokens: 60, cost: costUsd },
    output_tokens_details: { reasoning_tokens: 40 },
  }
  const status = truncated ? 'incomplete' : 'completed'
  const why = truncated ? { incomplete_details: { reason: 'max_output_tokens' } } : {}
  const events = [
    { type: 'response.created', response: { id, status: 'in_progress' } },
    ...items.flatMap((item, output_index) => [
      { type: 'response.output_item.added', output_index, item },
      { type: 'response.output_item.done', output_index, item },
    ]),
    { type: `response.${status}`, response: { id, status, ...why, output: items, usage } },
  ]
  return events.map(event => `data: ${JSON.stringify(event)}\n\n`).join('')
}

/** The text of an input message, whose content is a string or a list of parts. */
function textOf(content: unknown): string {
  if (typeof content === 'string') return content
  const parts = content as readonly { readonly text?: string }[]
  return parts.map(part => part.text ?? '').join('')
}

function askedOf(body: Readonly<Record<string, unknown>>): AskedCall {
  const input = body.input as readonly { readonly role?: string; readonly content: unknown }[]
  const said = (...roles: string[]): string =>
    input.flatMap(m => (roles.includes(m.role ?? '') ? [textOf(m.content)] : [])).join('\n\n')
  const tools = (body.tools ?? []) as readonly { readonly name: string }[]
  const instructions = typeof body.instructions === 'string' ? body.instructions : ''
  return {
    system: instructions + said('system', 'developer'),
    ...{ user: said('user'), tools: tools.map(t => t.name), body },
  }
}

async function operatorDataDir(dataDir: string): Promise<void> {
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const { endpoint, model } = DEFAULT_PROVIDER
    const at = { name: 'stand-in', endpoint, protocol: 'responses' as const, key: STAND_IN_KEY }
    const { providerId } = saveModelProvider(at, store)
    const rates = { inputCostPerMtok: 0.15, cachedInputCostPerMtok: 0.003, outputCostPerMtok: 0.6 }
    await saveModelProfile(
      { providerId, name: `OpenRouter ${model}`, model, contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
}

export async function startLiveEvalStandIn(t: TestContext, options: StandInOptions) {
  const { answer, costUsd = 0.0001, host = 'HostA' } = options
  const dir = mkdtempSync(join(tmpdir(), 'kovo-live-eval-stand-in-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const dataDir = join(dir, 'data')
  await operatorDataDir(dataDir)
  const calls: AskedCall[] = []
  const json = (res: ServerResponse, status: number, body: object): void =>
    void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.url?.endsWith('/endpoints')) {
      const pricing = { prompt: '0.00000015', completion: '0.0000006' }
      return json(res, 200, { data: { endpoints: [{ tag: 'hosta', pricing }] } })
    }
    if (req.method === 'GET')
      return host === null ? json(res, 404, {}) : json(res, 200, { data: { provider_name: host } })
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const call = askedOf(JSON.parse(raw) as Record<string, unknown>)
    calls.push(call)
    res.setHeader('content-type', 'text/event-stream')
    res.end(streamOf(`gen-${calls.length}`, answer(call), costUsd))
  }
  const { origin } = await listenDisposable(t, (req, res) => void handle(req, res))
  const fetchStandIn: typeof fetch = (input, init) => {
    const { pathname, search } = new URL(String(input))
    return fetch(`${origin}${pathname}${search}`, init)
  }
  const seams: ProviderTestSeams = { fetch: fetchStandIn }
  // A merge gate runs these tests, and the gateway refuses to open inside one.
  const { KOVO_MERGE_GATE: _gate, KOVO_OFFLINE: _offline, ...inherited } = process.env
  const env: NodeJS.ProcessEnv = {
    ...inherited,
    KOVO_DATA_DIR: dataDir,
    KOVO_TEST_OPENROUTER_PORT: new URL(origin).port,
  }
  delete env.KOVO_CREDENTIALS_DIR
  return { dir, dataDir, calls, seams, env, nodeArgs: ['--import', PRELOAD] }
}

/** A `bash` call as a model makes it. */
export const bashCall = (command: string) => ({
  name: 'bash',
  arguments: JSON.stringify({ command }),
})

/** A `kovo-run --prove` call of `script`; `args`: the words after `--prove`. */
export const proveCall = (script: string, args = '') =>
  bashCall(`kovo-run --prove ${args}<<'EOF'\n${script}\nEOF`)

/** A sub-worker ending its session. */
export const endTask = (summary: string) => ({
  name: 'end_task',
  arguments: JSON.stringify({ summary }),
})
