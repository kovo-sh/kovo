/**
 * DeepInfra, Fireworks, Together and Parasail on this machine: their model lists and Chat Completions, with the refusals they give.
 * `openrouter-stand-in-preload.mjs` sends the requests for their hosts here.
 */
import { once } from 'node:events'
import { createServer } from 'node:http'

/** What the provider answers instead of serving: `calls` of a model, its model `list`, or both. */
export interface StandInRefusal {
  readonly status: number
  readonly body: unknown
  readonly on: 'calls' | 'list' | 'both'
}

export interface StandInCall {
  readonly host: string
  readonly route: string
  readonly headers: Readonly<Record<string, unknown>>
  readonly body: Record<string, unknown>
}

/** 1,000 prompt tokens, 400 of them from the cache, and 100 tokens out. */
const USAGE = {
  prompt_tokens: 1_000,
  completion_tokens: 100,
  total_tokens: 1_100,
  prompt_tokens_details: { cached_tokens: 400 },
}

/** A stream that thinks, says a word and calls the first tool offered; its arguments come in two pieces. */
function toolCallStream(tool: string): string {
  const chunk = (delta: unknown, finish_reason: string | null = null) => ({
    id: 'chatcmpl-1',
    object: 'chat.completion.chunk',
    choices: [{ index: 0, delta, finish_reason }],
  })
  const call = (part: unknown) => ({ tool_calls: [{ index: 0, ...(part as object) }] })
  const frames = [
    chunk({ role: 'assistant', reasoning_content: 'I will call the tool.' }),
    chunk({ content: 'Calling.' }),
    chunk(call({ id: 'call_1', type: 'function', function: { name: tool, arguments: '{"stat' } })),
    chunk(call({ function: { arguments: 'us":"ready"}' } })),
    chunk({}, 'tool_calls'),
    { ...chunk({}), choices: [], usage: USAGE },
  ]
  return `${frames.map(frame => `data: ${JSON.stringify(frame)}\n\n`).join('')}data: [DONE]\n\n`
}

export async function startNamedProviderStandIn(
  refusals: Readonly<Record<string, StandInRefusal>>,
) {
  const calls: StandInCall[] = []
  const server = createServer(async (req, res) => {
    let text = ''
    for await (const chunk of req) text += String(chunk)
    const body = (text ? JSON.parse(text) : {}) as Record<string, unknown>
    const route = `${req.method} ${req.url}`
    calls.push({ host: String(req.headers.host), route, headers: req.headers, body })
    const refusal = refusals[String(req.headers.authorization).replace('Bearer ', '')]
    const lists = req.method === 'GET'
    if (refusal && (refusal.on === 'both' || (refusal.on === 'list') === lists))
      return res
        .writeHead(refusal.status, { 'content-type': 'application/json' })
        .end(JSON.stringify(refusal.body))
    if (lists) return res.writeHead(200, { 'content-type': 'application/json' }).end('{"data":[]}')
    const [tool] = body.tools as Array<{ function: { name: string } }>
    res
      .writeHead(200, { 'content-type': 'text/event-stream' })
      .end(toolCallStream(tool!.function.name))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Could not bind the stand-in.')
  return {
    port: address.port,
    calls,
    async close() {
      server.closeAllConnections()
      await new Promise<void>(done => server.close(() => done()))
    },
  }
}
