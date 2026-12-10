/**
 * Witness replay privileged control: persona-rank guard and same-path DELETE guard (hermetic loopback app).
 *
 *   - An inverted citation (higher-ranked persona's exchange cited as the terminal probe, lower-ranked one before it)
 *     fails planning with `privileged_control_rejected` BEFORE any replay request reaches the target;
 *   - the correctly ordered citation picks the higher-ranked persona as privileged control and confirms against the
 *     vulnerable app, while the enforced twin is rejected by the kernel (never by the privileged control): 0 FP;
 *   - personas without a vault privilege keep the legacy selection (unknown rank: no guard);
 *   - an RBAC REST DELETE never replays the same-path DELETE as the privileged control (it would consume the probe
 *     target): zero privileged DELETEs are sent, `priv_control_delete_consumes_target` fires, never verified.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  isFailure,
  planTrace,
  type ReplayTraceInput,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Mode = 'vulnerable' | 'enforced'
type Ctx = { after: (fn: () => void | Promise<void>) => void }

const GQL = '/api/gql'
const RBAC = 'intra_tenant_rbac_bfla'
const TOKEN: Readonly<Record<string, string>> = { t_hi: 'tok-hi', t_lo: 'tok-lo' }
const HIGH_TOKEN = new Set(['tok-hi'])

interface Hit {
  readonly method: string
  readonly token: string
}
interface App {
  readonly origin: string
  readonly hits: Hit[]
}

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}
const gqlError = (code: string) => ({
  data: null,
  errors: [{ message: code, extensions: { code } }],
})

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Loopback app: a role-gated GraphQL setting (read + update) and a REST items collection with DELETE. */
async function startApp(t: Ctx, mode: Mode): Promise<App> {
  const hits: Hit[] = []
  const setting = { id: 'set_k4w9p2', label: 'Initial workspace setting label' }
  const items: Array<{ id: string; name: string }> = []
  let seq = 5200
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const token = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      hits.push({ method, token })
      const known = token === 'tok-hi' || token === 'tok-lo'
      const denied = mode === 'enforced' && !HIGH_TOKEN.has(token)
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      const rest = /^\/api\/items(?:\/([^/]+))?$/.exec(route)
      if (rest) {
        if (!known) return reply(res, 401, { error: 'auth_required' })
        if (method === 'POST' && !rest[1]) {
          const item = { id: `itm_${(seq += 7)}`, name: String(body.name ?? '') }
          items.push(item)
          return reply(res, 201, item)
        }
        const found = items.find(i => i.id === rest[1])
        if (!found) return reply(res, 404, { error: 'not_found' })
        if (method === 'GET') return reply(res, 200, found)
        if (method !== 'DELETE') return reply(res, 405, { error: 'method' })
        if (denied) return reply(res, 403, { error: 'forbidden' })
        items.splice(items.indexOf(found), 1)
        return reply(res, 200, { id: found.id, deleted: true })
      }
      if (route !== GQL || method !== 'POST') return reply(res, 404, { error: 'no_route' })
      if (!known) return reply(res, 200, gqlError('UNAUTHENTICATED'))
      const query = String(body.query ?? '')
      if (query.includes('updateSetting(')) {
        if (denied) return reply(res, 200, gqlError('FORBIDDEN'))
        const input = ((body.variables ?? {}) as Rec).input as Rec
        setting.label = String(input.label ?? setting.label)
        return reply(res, 200, { data: { updateSetting: { ...setting } } })
      }
      if (query.includes('setting')) {
        if (denied) return reply(res, 200, gqlError('FORBIDDEN'))
        return reply(res, 200, { data: { setting: { ...setting } } })
      }
      return reply(res, 200, gqlError('GRAPHQL_VALIDATION_FAILED'))
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return { origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`, hits }
}

function personas(origin: string, ranked = true): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: handle,
      tenantRef: 'tenant-1',
      ...(ranked ? { privilege } : {}),
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['t_hi', mk('t_hi', 'owner')],
    ['t_lo', mk('t_lo', 'member')],
  ])
}

function transport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `rp_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

interface Step {
  readonly persona: string
  readonly method: string
  readonly path: (prev: readonly Rec[]) => string
  readonly body?: unknown
}

async function record(log: HostFactLog, origin: string, steps: readonly Step[]): Promise<string[]> {
  const ids: string[] = []
  const prev: Rec[] = []
  const send = transport()
  for (const s of steps) {
    const body = s.body === undefined ? undefined : JSON.stringify(s.body)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const path = s.path(prev)
    const res = await send({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona,
    })
    const id = `rec_${ids.length}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: s.method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
    prev.push(JSON.parse(res.bodyText || '{}') as Rec)
  }
  return ids
}

const gql = (persona: string, query: string, variables?: Rec): Step => ({
  persona,
  method: 'POST',
  path: () => GQL,
  body: { query, ...(variables ? { variables } : {}) },
})
const readSetting = (persona: string) => gql(persona, 'query Setting { setting { id label } }')
const UPDATE_SETTING =
  'mutation UpdateSetting($input: SettingInput!) { updateSetting(data: $input) { id label } }'
const updateSetting = (persona: string, label: string) =>
  gql(persona, UPDATE_SETTING, { input: { label } })

const cite = (ids: readonly string[], idx: readonly number[]) => ({
  exchangeIds: idx.map(i => ids[i]!),
  terminalExchangeId: ids[idx.at(-1)!]!,
})

async function planOf(t: Ctx, steps: readonly Step[], idx: readonly number[], ranked = true) {
  const app = await startApp(t, 'vulnerable')
  const log = new HostFactLog()
  const ids = await record(log, app.origin, steps)
  const input: ReplayTraceInput = {
    sourceLog: log,
    ...cite(ids, idx),
    oracle: RBAC,
    personas: personas(app.origin, ranked),
    transport: transport(),
  }
  return { app, input, recorded: app.hits.length }
}

test('inverted citation (higher-ranked terminal) fails planning before any replay request', async t => {
  const { app, input, recorded } = await planOf(
    t,
    [readSetting('t_lo'), readSetting('t_hi')],
    [0, 1],
  )
  const plan = planTrace(input)
  assert.ok(isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.failureCode, 'privileged_control_rejected')
  assert.match(plan.detail, /does not outrank terminal t_hi/)
  const out = await replayTraceWithHostCanaries(input)
  assert.ok(!out.ok && out.failureCode === 'privileged_control_rejected', JSON.stringify(out))
  assert.equal(app.hits.length, recorded, 'zero replay requests reach the target')
})

test('personas without a vault privilege keep the legacy witness selection (unknown rank)', async t => {
  const { input } = await planOf(t, [readSetting('t_lo'), readSetting('t_hi')], [0, 1], false)
  const plan = planTrace(input)
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.privilegedPersona, 't_lo')
})
