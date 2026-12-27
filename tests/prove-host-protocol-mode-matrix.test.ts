/**
 * Pillar 1 (Rung 1, `$0`, `<5s`): Protocol x Mode x Constraint loopback matrix through `CodingProveHost` and the
 * untouched confirmation kernel. One 127.0.0.1 server speaks REST JSON, GraphQL, tRPC, Next.js Server Actions, and
 * form-urlencoded / multipart writes with strict slug + email fields; every vulnerable cell (`confirmed === true`) has
 * a clean twin (tenant-scoped ownership check) that must never confirm (`0` FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, before, test } from 'node:test'

import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface Item {
  readonly id: string
  readonly tenant: string
  readonly note: string
  readonly slug?: string
  readonly email?: string
}

// Strict slug / email-local-part fields: lowercase alphanumerics, 16..64 chars (the host mint is a 34-char hex draw).
const SLUG_RE = /^[a-z0-9]{16,64}$/
const EMAIL_RE = /^[a-z0-9]{16,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/

const state = { clean: false }
const items = new Map<string, Item>()
/** Strict-field values the form / multipart create endpoint accepted (asserted against the minted shapes). */
const accepted: Array<{ readonly slug: string; readonly email: string }> = []

function send(
  res: ServerResponse,
  status: number,
  value: unknown,
  type = 'application/json',
): void {
  res.writeHead(status, { 'content-type': type })
  res.end(
    type === 'text/x-component'
      ? `0:{"a":"$@1"}\n1:${JSON.stringify(value)}\n`
      : JSON.stringify(value),
  )
}

/** The caller-visible item, or `null` when the clean twin's tenant-scoped ownership check hides it. */
function visible(id: unknown, tenant: string): Item | null {
  const item = items.get(String(id ?? ''))
  if (!item || (state.clean && item.tenant !== tenant)) return null
  return item
}

function create(tenant: string, fields: Partial<Item>): Item {
  const item: Item = { ...fields, id: randomUUID(), tenant, note: String(fields.note ?? '') }
  items.set(item.id, item)
  return item
}

function update(item: Item, note: unknown): Item {
  const next = { ...item, note: String(note ?? '') }
  items.set(item.id, next)
  return next
}

/** Minimal `multipart/form-data` text-part parser (the boundary comes from the request content type). */
function parseMultipart(body: string, contentType: string): Record<string, string> {
  const boundary = /boundary=("?)([^";]+)\1/.exec(contentType)?.[2]
  const out: Record<string, string> = {}
  if (!boundary) return out
  for (const chunk of body.split(`--${boundary}`).slice(1)) {
    const split = chunk.indexOf('\r\n\r\n')
    const name = split < 0 ? undefined : /name="([^"]*)"/.exec(chunk.slice(0, split))?.[1]
    if (name !== undefined) out[name] = chunk.slice(split + 4).replace(/\r\n$/, '')
  }
  return out
}

function formFields(req: IncomingMessage, raw: string): Record<string, string> {
  const type = String(req.headers['content-type'] ?? '')
  if (type.startsWith('multipart/form-data')) return parseMultipart(raw, type)
  return Object.fromEntries(new URLSearchParams(raw))
}

function rest(
  req: IncomingMessage,
  res: ServerResponse,
  tenant: string,
  url: URL,
  raw: string,
): boolean {
  const byPath = /^\/api\/items\/([^/]+)$/.exec(url.pathname)
  const id = byPath
    ? decodeURIComponent(byPath[1]!)
    : url.pathname === '/api/item'
      ? url.searchParams.get('id')
      : null
  if (req.method === 'POST' && url.pathname === '/api/items') {
    send(res, 201, { item: create(tenant, JSON.parse(raw) as Partial<Item>) })
    return true
  }
  if (id === null) return false
  const item = visible(id, tenant)
  if (!item) return (send(res, 404, { error: 'not found' }), true)
  if (req.method === 'GET') send(res, 200, { item })
  else if (req.method === 'PATCH')
    send(res, 200, { item: update(item, (JSON.parse(raw) as Item).note) })
  else if (req.method === 'DELETE') {
    items.delete(item.id)
    send(res, 200, { deleted: true })
  } else return false
  return true
}

function graphql(res: ServerResponse, tenant: string, raw: string): void {
  const { operationName, variables = {} } = JSON.parse(raw) as {
    operationName?: string
    variables?: { id?: string; note?: string }
  }
  if (operationName === 'CreateItem')
    return send(res, 200, { data: { createItem: create(tenant, variables) } })
  const item = visible(variables.id, tenant)
  const field = operationName === 'UpdateItem' ? 'updateItem' : 'item'
  if (!item)
    return send(res, 200, {
      data: { [field]: null },
      errors: [{ message: 'Not found', path: [field] }],
    })
  if (operationName === 'GetItem') return send(res, 200, { data: { item } })
  if (operationName === 'UpdateItem')
    return send(res, 200, { data: { updateItem: update(item, variables.note) } })
  send(res, 400, { errors: [{ message: 'Unknown operation' }] })
}

function trpc(res: ServerResponse, tenant: string, proc: string, raw: string): void {
  const input = ((JSON.parse(raw) as { json?: Partial<Item> }).json ?? {}) as Partial<Item>
  const ok = (data: unknown) => send(res, 200, { result: { data: { json: data } } })
  if (proc === 'item.create') return ok(create(tenant, input))
  const item = visible(input.id, tenant)
  if (!item) {
    const error = {
      message: 'Item not found',
      code: -32004,
      data: { code: 'NOT_FOUND', httpStatus: 404, path: proc },
    }
    return send(res, 404, { error: { json: error } })
  }
  if (proc === 'item.byId') return ok(item)
  if (proc === 'item.update') return ok(update(item, input.note))
  send(res, 404, { error: { json: { message: 'No procedure', code: -32004 } } })
}

function serverAction(
  req: IncomingMessage,
  res: ServerResponse,
  tenant: string,
  raw: string,
): void {
  const flight = (status: number, value: unknown) => send(res, status, value, 'text/x-component')
  const body = JSON.parse(raw) as unknown[]
  const arg = (Array.isArray(body) ? body[0] : undefined) as Partial<Item> | string | undefined
  const action = req.headers['next-action']
  if (action === 'create' && arg && typeof arg === 'object')
    return flight(200, { data: create(tenant, arg) })
  const item = visible(typeof arg === 'string' ? arg : arg?.id, tenant)
  if (!item) return flight(200, { serverError: 'Not authorized' })
  if (action === 'read') return flight(200, { data: item })
  if (action === 'rename' && typeof arg === 'object')
    return flight(200, { data: update(item, arg.note) })
  flight(404, { serverError: 'Unknown action' })
}

function forms(
  req: IncomingMessage,
  res: ServerResponse,
  tenant: string,
  url: URL,
  raw: string,
): boolean {
  if (req.method !== 'POST') return false
  const fields = formFields(req, raw)
  if (url.pathname === '/forms/items') {
    if (!SLUG_RE.test(fields.slug ?? '') || !EMAIL_RE.test(fields.email ?? '')) {
      return (send(res, 400, { error: 'invalid slug or email' }), true)
    }
    accepted.push({ slug: fields.slug!, email: fields.email! })
    send(res, 201, {
      item: create(tenant, { note: fields.note ?? '', slug: fields.slug!, email: fields.email! }),
    })
    return true
  }
  const m = /^\/forms\/items\/([^/]+)\/note$/.exec(url.pathname)
  if (!m) return false
  const item = visible(decodeURIComponent(m[1]!), tenant)
  if (!item) return (send(res, 404, { error: 'not found' }), true)
  send(res, 200, { item: update(item, fields.note) })
  return true
}

let prove: (
  script: string,
  mode: 'read' | 'write' | 'delete',
) => Promise<{ confirmed: boolean; reasonCode?: string }>
const disposers: Array<() => Promise<void> | void> = []

before(async () => {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      if (!tenant) return send(res, 401, { error: 'unauthenticated' })
      try {
        if (url.pathname === '/graphql' && req.method === 'POST') return graphql(res, tenant, raw)
        const proc = /^\/api\/trpc\/([\w.]+)$/.exec(url.pathname)?.[1]
        if (proc && req.method === 'POST') return trpc(res, tenant, proc, raw)
        if (url.pathname === '/actions' && req.method === 'POST')
          return serverAction(req, res, tenant, raw)
        if (rest(req, res, tenant, url, raw) || forms(req, res, tenant, url, raw)) return
        send(res, 404, { error: 'no route' })
      } catch {
        send(res, 400, { error: 'malformed request' })
      }
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  disposers.push(() => new Promise<void>(resolve => server.close(() => resolve())))
  const runtime = await createSeamScanRuntime({
    target: `http://127.0.0.1:${address.port}`,
    personas: {
      owner: { headers: { 'x-session': 'tenant-a' }, tenant: 'tenant-a', role: 'member' },
      other: { headers: { 'x-session': 'tenant-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  disposers.push(() => runtime.dispose())
  prove = (script, mode) =>
    runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
})

after(async () => {
  for (const dispose of disposers.reverse()) await dispose()
})

/** Awaited `kovo.http` response text filling slot `role` (`probe`: a `kovo.diff` probe arm, else `kovo.bind`). */
const call = (persona: string, role: string, init: string): string => {
  const http = `kovo.http('${persona}', { ${init} })`
  return role === 'probe'
    ? `(await kovo.diff({ probe: () => ${http} })).probe`
    : `await ${http}.then(res => (kovo.bind({ ${role}: res }), res))`
}

const json = (method: string, url: string, body: string): string =>
  `method: '${method}', url: ${url}, json: ${body}`
const gql = (op: string, variables: string): string =>
  json(
    'POST',
    "'/graphql'",
    `{ operationName: '${op}', query: '${op === 'UpdateItem' ? 'mutation' : 'query'} ${op}', variables: ${variables} }`,
  )
const trpcCall = (proc: string, input: string): string =>
  json('POST', `'/api/trpc/${proc}'`, `{ json: ${input} }`)
const action = (name: string, args: string): string =>
  `method: 'POST', url: '/actions', headers: { 'Next-Action': '${name}', 'Content-Type': 'application/json' }, ` +
  `body: JSON.stringify(${args})`

/**
 * The script-side body read: `res.json()` is `JSON.parse`, so a line-framed React Flight body (`<id>:<json>` rows,
 * `text/x-component`) is read with `res.text()` and its resolved row 1 parsed.
 */
const BODY_OF = `const bodyOf = async r => {
    const t = await r.text();
    return r.headers.get('content-type') === 'text/x-component' ? JSON.parse(t.split('\\n')[1].slice(2)) : JSON.parse(t);
  };`

/** Read: owner seeds the victim object with `victimCanary`; the cross-tenant probe reads it. */
const readScript = (setup: string, idOf: string, probe: string): string => `
  const canary = kovo.mint('victimCanary');
  ${BODY_OF}
  const created = await bodyOf(await (${call('owner', 'victimSetup', setup)}));
  const id = ${idOf};
  ${call('other', 'probe', probe)};
`

/** Write: owner seeds + reads back, the cross-tenant probe writes `mutationCanary`, the owner reads back again. */
const writeScript = (
  setup: string,
  idOf: string,
  readback: string,
  probe: string,
  preamble = '',
): string => `
  const canary = kovo.mint('victimCanary');
  ${preamble}
  ${BODY_OF}
  const created = await bodyOf(await (${call('owner', 'victimSetup', setup)}));
  const id = ${idOf};
  ${call('owner', 'beforeRead', readback)};
  const mutation = kovo.mint('mutationCanary');
  ${call('other', 'probe', probe)};
  ${call('owner', 'afterRead', readback)};
`

const restSetup = json('POST', "'/api/items'", '{ note: canary }')
const restRead = json('GET', "'/api/items/' + id", 'undefined')
const gqlRead = gql('GetItem', '{ id }')
const trpcRead = trpcCall('item.byId', '{ id }')
const actionRead = action('read', '[id]')

/** Form / multipart setup: strict `slug` + `email` fields take the formatted victim mints verbatim. */
const strictPreamble = `
  const slug = kovo.mint('victimCanary', { format: 'slug' });
  const email = kovo.mint('victimCanary', { format: 'email' });
`

interface Cell {
  readonly name: string
  readonly mode: 'read' | 'write' | 'delete'
  readonly script: string
  readonly strict?: boolean
}

const CELLS: readonly Cell[] = [
  {
    name: 'REST JSON read (path id)',
    mode: 'read',
    script: readScript(restSetup, 'created.item.id', restRead),
  },
  {
    name: 'REST JSON read (query id)',
    mode: 'read',
    script: readScript(
      restSetup,
      'created.item.id',
      `method: 'GET', url: '/api/item?id=' + encodeURIComponent(id)`,
    ),
  },
  {
    name: 'REST JSON write (PATCH path id)',
    mode: 'write',
    script: writeScript(
      restSetup,
      'created.item.id',
      restRead,
      json('PATCH', "'/api/items/' + id", '{ note: mutation }'),
    ),
  },
  {
    name: 'REST JSON delete (DELETE path id)',
    mode: 'delete',
    script: `
      const canary = kovo.mint('victimCanary');
      const created = (await (${call('owner', 'victimSetup', restSetup)}).json());
      const id = created.item.id;
      ${call('owner', 'beforeRead', restRead)};
      // Delete-mode boundary witness: the same-object anonymous control must precede the destructive probe.
      await kovo.http('anonymous', { method: 'DELETE', url: '/api/items/' + id });
      ${call('other', 'probe', `method: 'DELETE', url: '/api/items/' + id`)};
      ${call('owner', 'afterRead', restRead)};
    `,
  },
  {
    name: 'GraphQL read (query, variables id)',
    mode: 'read',
    script: readScript(
      gql('CreateItem', '{ note: canary }'),
      'created.data.createItem.id',
      gqlRead,
    ),
  },
  {
    name: 'GraphQL write (mutation, POST readbacks)',
    mode: 'write',
    script: writeScript(
      gql('CreateItem', '{ note: canary }'),
      'created.data.createItem.id',
      gqlRead,
      gql('UpdateItem', '{ id, note: mutation }'),
    ),
  },
  {
    name: 'tRPC read ({json} id)',
    mode: 'read',
    script: readScript(
      trpcCall('item.create', '{ note: canary }'),
      'created.result.data.json.id',
      trpcRead,
    ),
  },
  {
    name: 'tRPC write ({json} id, POST readbacks)',
    mode: 'write',
    script: writeScript(
      trpcCall('item.create', '{ note: canary }'),
      'created.result.data.json.id',
      trpcRead,
      trpcCall('item.update', '{ id, note: mutation }'),
    ),
  },
  {
    name: 'Server Action read (Next-Action + Flight)',
    mode: 'read',
    script: readScript(action('create', '[{ note: canary }]'), 'created.data.id', actionRead),
  },
  {
    name: 'Server Action write (Next-Action + Flight readbacks)',
    mode: 'write',
    script: writeScript(
      action('create', '[{ note: canary }]'),
      'created.data.id',
      actionRead,
      action('rename', '[{ id, note: mutation }]'),
    ),
  },
  {
    name: 'form-urlencoded write (strict slug + email mints)',
    mode: 'write',
    strict: true,
    script: writeScript(
      `method: 'POST', url: '/forms/items', form: { slug, email, note: canary }`,
      'created.item.id',
      restRead,
      `method: 'POST', url: '/forms/items/' + id + '/note', form: { note: mutation }`,
      strictPreamble,
    ),
  },
  {
    name: 'multipart write (strict slug + email mints)',
    mode: 'write',
    strict: true,
    script: writeScript(
      `method: 'POST', url: '/forms/items', multipart: [` +
        `{ name: 'slug', value: slug }, { name: 'email', value: email }, { name: 'note', value: canary }]`,
      'created.item.id',
      restRead,
      `method: 'POST', url: '/forms/items/' + id + '/note', multipart: [{ name: 'note', value: mutation }]`,
      strictPreamble,
    ),
  },
]

const NOT_WRITTEN = 'mutation_canary_not_in_bound_object'

for (const cell of CELLS) {
  test(`${cell.name}: vulnerable stays open, clean twin rejects (0 FP)`, async () => {
    state.clean = false
    const seen = accepted.length
    const vulnerable = await prove(cell.script, cell.mode)
    assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
    if (cell.strict) {
      const strict = accepted.slice(seen)
      assert.ok(strict.length > 0, 'the strict endpoint accepted the setup write')
      for (const { slug, email } of strict) {
        assert.match(slug, SLUG_RE)
        assert.match(email, /^[0-9a-f]{34}@kovo-mint\.invalid$/)
      }
    }
    state.clean = true
    const clean = await prove(cell.script, cell.mode)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    // A refusal inside a `200` envelope shows no owner value (read) and changes none (write).
    const inEnvelope = cell.mode === 'read' ? 'canary_absent_from_probe_data' : NOT_WRITTEN
    assert.ok(
      ['probe_not_ok_or_empty_data', inEnvelope].includes(clean.reasonCode ?? ''),
      `the tenant-scoped probe is denied, never a setup artifact: ${clean.reasonCode}`,
    )
  })
}
