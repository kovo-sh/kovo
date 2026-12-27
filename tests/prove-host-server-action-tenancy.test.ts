/**
 * Rung-1 loopback: Next.js Server Action tenancy choreography through `CodingProveHost` and the untouched kernel.
 * A 127.0.0.1 server speaks `POST` + `Next-Action` + JSON-array bodies with `text/x-component` Flight responses
 * (plus REST record reads for slug-id baselines); each vulnerable case has a clean twin that must not confirm.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type ServerResponse } from 'node:http'
import { after, test } from 'node:test'

import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adoptedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/support/settlement-probe.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const dispose of disposers.reverse()) await dispose()
})

interface RecordValue {
  readonly id: string
  readonly tenant: string
  readonly value: string
}

function flight(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'text/x-component' })
  res.end(`0:{"a":"$@1"}\n1:${JSON.stringify(value)}\n`)
}

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

// A strict slug field: lowercase alphanumerics, 16..64 chars (the host slug mint is a 34-char hex draw).
const SLUG_RE = /^[a-z0-9]{16,64}$/

async function harness() {
  const records = new Map<string, RecordValue>()
  const state = { clean: false, slugOnly: false }
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      let body: unknown
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8') || 'null')
      } catch {
        flight(res, 400, { serverError: 'Malformed request' })
        return
      }
      const rest = req.method === 'GET' ? /^\/records(?:\/([^/?]+))?$/.exec(req.url ?? '') : null
      if (rest) {
        if (!tenant) return json(res, 401, { error: 'unauthenticated' })
        if (!rest[1])
          return json(res, 200, { records: [...records.values()].filter(r => r.tenant === tenant) })
        const record = records.get(decodeURIComponent(rest[1]))
        if (!record || (state.clean && record.tenant !== tenant))
          return json(res, 404, { error: 'not found' })
        return json(res, 200, { record })
      }
      if (!tenant) return flight(res, 401, { serverError: 'Unauthenticated' })
      if (req.method !== 'POST' || req.url !== '/actions' || !Array.isArray(body)) {
        return flight(res, 404, { serverError: 'Missing action' })
      }
      const action = req.headers['next-action']
      const arg = body[0] as { id?: string; surveyId?: string; value?: string } | string | undefined
      if (action === 'create' && arg && typeof arg === 'object') {
        const id = arg.id ?? randomUUID()
        if (state.slugOnly && !SLUG_RE.test(id))
          return flight(res, 200, { serverError: 'Invalid slug' })
        const record = { id, tenant, value: arg.value ?? 'original' }
        records.set(id, record)
        return flight(res, 200, { data: record })
      }
      const id = typeof arg === 'string' ? arg : String(arg?.surveyId ?? '')
      const record = records.get(id)
      if (!record) return flight(res, 200, { serverError: 'Missing record' })
      if (state.clean && record.tenant !== tenant)
        return flight(res, 200, { serverError: 'Not authorized' })
      if (action === 'read') return flight(res, 200, { data: record })
      if (action === 'reset' && typeof arg === 'object') {
        const updated = { ...record, value: String(arg.value ?? '') }
        records.set(id, updated)
        return flight(res, 200, { data: updated })
      }
      return flight(res, 404, { serverError: 'Unknown action' })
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
  return {
    state,
    prove: (script: string, mode: 'read' | 'write' = 'read') =>
      runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script }),
  }
}

/** One awaited Server Action response (`POST /actions` + `Next-Action` header + JSON-array body); `null`: no slot. */
const action = (name: string, args: string, role: string | null, persona: string): string => {
  const http =
    `kovo.user('${persona}').fetch('/actions', { method: 'POST', ` +
    `headers: { 'Next-Action': '${name}', 'Content-Type': 'application/json' }, body: JSON.stringify(${args}) })`
  if (role === null) return `await ${http}`
  if (role === 'probe') return `(await kovo.probe(() => ${http})).probe`
  return role === 'victimSetup'
    ? `await kovo.setup(() => ${http})`
    : `await kovo.control('${role}', () => ${http})`
}

/** `res.json()` is `JSON.parse`: a line-framed Flight body (`<id>:<json>` rows) is read via `res.text()`, row 1. */
const flightData = (call: string): string =>
  `JSON.parse((await (${call}).text()).split('\\n')[1].slice(2))`

const restGet = (url: string, role: string, persona: string): string => {
  const read = `() => kovo.user('${persona}').fetch(${url})`
  return role === 'probe' ? `await kovo.probe(${read})` : `await kovo.control('${role}', ${read})`
}

test('Server Action read: Flight-decoded owner object, cross-tenant Next-Action read stays open; clean twin rejects', async () => {
  const h = await harness()
  const script = `
    const canary = kovo.mint('victimCanary');
    const created = ${flightData(action('create', '[{ value: canary }]', 'victimSetup', 'owner'))};
    const id = created.data.id;
    ${action('read', '[id]', 'probe', 'other')};
  `
  const vulnerable = await h.prove(script)
  assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
  h.state.clean = true
  const clean = await h.prove(script)
  assert.equal(clean.confirmed, false, JSON.stringify(clean))
  assert.equal(clean.reasonCode, 'canary_absent_from_probe_data')
})

test('Server Action write: POST before/after owner readbacks bind around a request-JSON id mutation', async () => {
  const h = await harness()
  const script = `
    const canary = kovo.mint('victimCanary');
    const created = ${flightData(action('create', '[{ value: canary }]', 'victimSetup', 'owner'))};
    const id = created.data.id;
    ${action('read', '[id]', 'beforeRead', 'owner')};
    const mutation = kovo.mint('mutationCanary');
    ${action('reset', '[{ surveyId: id, value: mutation }]', 'probe', 'other')};
    ${action('read', '[id]', 'afterRead', 'owner')};
  `
  const vulnerable = await h.prove(script, 'write')
  assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
  h.state.clean = true
  const clean = await h.prove(script, 'write')
  assert.equal(clean.confirmed, false, JSON.stringify(clean))
  assert.equal(clean.reasonCode, 'mutation_canary_not_in_bound_object')
})

test('rewritten default handle fails closed with an accurate code; slug mint passes a strict slug field', async () => {
  const h = await harness()
  h.state.slugOnly = true
  const rewritten = `
    const handle = kovo.mint('victimCanary');
    const slugged = handle.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 30);
    ${action('create', '[{ id: slugged }]', 'victimSetup', 'owner')};
  `
  const rejected = await h.prove(rewritten)
  assert.equal(rejected.confirmed, false)
  assert.equal(
    rejected.reasonCode,
    'victim_canary_handle_not_transmitted',
    JSON.stringify(rejected),
  )
  assert.doesNotMatch(String(rejected.hint), /^Mint victimCanary/)

  // The slug id rides a strict field verbatim, then binds as the owner-read object id the cross-tenant probe targets.
  const slug = `
    const handle = kovo.mint('victimCanary', { format: 'slug' });
    const created = ${flightData(action('create', '[{ id: handle }]', 'victimSetup', 'owner'))};
    if (created.serverError) throw new Error('slug rejected: ' + created.serverError);
    const id = created.data.id;
    ${action('create', "[{ id: 'tenantbownrecord0001', value: 'peer' }]", null, 'other')};
    ${restGet("'/records/' + id", 'beforeRead', 'owner')};
    ${restGet("'/records'", 'attackerBaseline', 'other')};
    ${restGet("'/records/' + id", 'probe', 'other')};
  `
  const vulnerable = await h.prove(slug)
  assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
  h.state.clean = true
  const clean = await h.prove(slug)
  assert.equal(clean.confirmed, false, JSON.stringify(clean))
  assert.equal(clean.reasonCode, 'probe_not_ok_or_empty_data')
})

test('canary format is closed: an unsupported mutationCanary format fails fast as API misuse', async () => {
  const h = await harness()
  // A non-literal format reaches the host's mint parser (a literal one is refused by the kovo.d.ts preflight).
  const out = await h.prove(
    `const format = 'phone'; kovo.mint('mutationCanary', { format });`,
    'write',
  )
  assert.equal(out.confirmed, false)
  assert.match(JSON.stringify(out), /only victimCanary \/ mutationCanary accept/)
})

function recorded(
  seq: number,
  persona: 'owner' | 'other',
  req: {
    method: string
    path: string
    headers?: Record<string, string>
    json?: unknown
    roleTag?: string
  },
  responseJson: unknown,
): RecordedProveExchange {
  const requestBody = req.json === undefined ? undefined : JSON.stringify(req.json)
  const requestHeaders = { 'content-type': 'application/json', ...req.headers }
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: 'http://127.0.0.1:1',
    method: req.method,
    path: req.path,
    pathAndQuery: req.path,
    query: {},
    rawRequestUrl: req.path,
    rawRequestHeaders: requestHeaders,
    rawRequestBody: requestBody,
    requestHeaders,
    requestBody,
    requestJson: req.json,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona: persona,
    actorTenant: persona === 'owner' ? 'tenant-a' : 'tenant-b',
    actorRole: 'member',
    credentialFingerprint: `fp-${persona}`,
    ...(req.roleTag ? { roleTag: req.roleTag } : {}),
    usedHandles: [],
  }
}

test('an adopted owner id binds when the probe-tagged request carries it only in its JSON body; never observed', () => {
  const id = randomUUID()
  const ownerRead = recorded(1, 'owner', { method: 'GET', path: `/items/${id}` }, { id, name: 'a' })
  const probe = (json: unknown, roleTag?: string) =>
    recorded(
      2,
      'other',
      { method: 'POST', path: '/lookup', json, ...(roleTag ? { roleTag } : {}) },
      { id },
    )
  const adopted = [{ value: id, exchangeId: ownerRead.exchangeId }]
  const bound = adoptedOwnerBinding([ownerRead, probe([{ itemId: id }], 'probe')], adopted)
  assert.equal(bound?.canary, id)
  assert.equal(bound?.anchor.exchangeId, ownerRead.exchangeId)
  assert.equal(
    adoptedOwnerBinding([ownerRead, probe([{ itemId: randomUUID() }], 'probe')], adopted),
    null,
  )
  // The host never observes the id on its own, and never falls back to an untagged exchange as the probe.
  assert.equal(adoptedOwnerBinding([ownerRead, probe([{ itemId: id }], 'probe')], []), null)
  assert.equal(adoptedOwnerBinding([ownerRead, probe([{ itemId: id }])], adopted), null)
})

test('owner readbacks keep untagged Next-Action POSTs and drop untagged REST writes', () => {
  const probe = recorded(
    2,
    'other',
    { method: 'POST', path: '/actions', roleTag: 'probe', json: ['x'] },
    {},
  )
  const restWrite = recorded(
    3,
    'owner',
    { method: 'POST', path: '/items', json: { name: 'n' } },
    {},
  )
  const actionRead = recorded(
    4,
    'owner',
    { method: 'POST', path: '/actions', headers: { 'next-action': 'a'.repeat(40) }, json: ['x'] },
    {},
  )
  const readMode = { mode: 'read', canary: null } as const
  assert.equal(
    selectOwnerReadbacks([probe, restWrite], probe, 'tenant-a', readMode).afterRead,
    undefined,
  )
  assert.equal(
    selectOwnerReadbacks([probe, restWrite, actionRead], probe, 'tenant-a', readMode).afterRead,
    actionRead,
  )
})
