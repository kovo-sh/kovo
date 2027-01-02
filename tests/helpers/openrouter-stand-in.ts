/** OpenRouter on this machine: its sign-in (PKCE with S256, codes that work once), host lists, and model calls. */
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type ServerResponse } from 'node:http'

export interface StandInHost {
  readonly tag: string
  readonly name: string
  readonly storesPrompts: boolean
  /** USD per token, as OpenRouter lists them. */
  readonly prompt: string
  readonly completion: string
}

export interface OpenRouterStandIn {
  readonly origin: string
  readonly port: number
  /** HTTP status of every code exchange, in order. */
  readonly exchanges: number[]
  /** Where the browser is sent after the user says yes on the page at `authUrl`. */
  approve(authUrl: string): string
  /** Where it is sent after a no: OpenRouter then leaves `state` out. */
  refuse(authUrl: string): string
  close(): Promise<void>
}

const listed = ({ tag, name, prompt, completion }: StandInHost) => ({
  tag,
  provider_name: name,
  pricing: { prompt, completion },
})

export async function startOpenRouterStandIn(options: {
  /** The key every sign-in makes. */
  key: string
  model: string
  hosts: readonly StandInHost[]
  /** Event stream that answers a model call with `key`. */
  modelReply?: string
}): Promise<OpenRouterStandIn> {
  const { key, model, hosts, modelReply = '' } = options
  const codes = new Map<string, string>()
  const exchanges: number[] = []

  const json = (res: ServerResponse, status: number, body: unknown) =>
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))

  function exchange(res: ServerResponse, body: string): void {
    const { code, code_verifier, code_challenge_method } = JSON.parse(body) as Record<
      string,
      string
    >
    const challenge = codes.get(code ?? '')
    codes.delete(code ?? '')
    const made = createHash('sha256')
      .update(code_verifier ?? '')
      .digest('base64url')
    const status = code_challenge_method !== 'S256' ? 400 : challenge === made ? 200 : 403
    exchanges.push(status)
    json(res, status, status === 200 ? { key } : { error: { message: 'Invalid code' } })
  }

  const server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const route = `${req.method} ${req.url}`
    if (route === 'POST /api/v1/auth/keys') return exchange(res, body)
    if (route === 'GET /api/v1/models') return json(res, 200, { data: [] })
    if (route === `GET /api/v1/models/${model}/endpoints`)
      return json(res, 200, { data: { endpoints: hosts.map(listed) } })
    if (route === 'GET /api/v1/endpoints/zdr') {
      const none = hosts.filter(host => !host.storesPrompts)
      return json(res, 200, { data: none.map(host => ({ ...listed(host), model_id: model })) })
    }
    if (route === 'POST /api/v1/responses' && req.headers.authorization === `Bearer ${key}`)
      return res.writeHead(200, { 'content-type': 'text/event-stream' }).end(modelReply)
    json(res, 404, { error: { message: 'Not found' } })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string')
    throw new Error('Could not bind the OpenRouter stand-in.')
  const { port } = address

  return {
    origin: `http://127.0.0.1:${port}`,
    port,
    exchanges,
    approve(authUrl) {
      const asked = new URL(authUrl).searchParams
      const code = randomUUID()
      codes.set(code, asked.get('code_challenge') ?? '')
      const back = new URL(asked.get('callback_url') ?? '')
      back.search = new URLSearchParams({ code, state: asked.get('state') ?? '' }).toString()
      return back.href
    },
    refuse: authUrl => new URL(authUrl).searchParams.get('callback_url') ?? '',
    async close() {
      server.closeAllConnections()
      await new Promise<void>(done => server.close(() => done()))
    },
  }
}
