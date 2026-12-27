/**
 * L4 #2: the host's anonymous negative control is deduplicated by canonical operation identity, not by URL alone.
 * On a multiplexed `POST /graphql` endpoint a script's own anonymous call to a DIFFERENT operation (a login mutation)
 * must never satisfy the probe's anonymous control: the host still replays the probed operation anonymously.
 * Real 127.0.0.1 GraphQL server -> `CodingProveHost` -> untouched kernel.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type ServerResponse } from 'node:http'
import { after, test } from 'node:test'

import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const dispose of disposers.reverse()) await dispose()
})

interface SeenRequest {
  readonly tenant: string | null
  readonly field: string
}

const send = (res: ServerResponse, status: number, value: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Root field of a GraphQL document (`login`, `note`, `createNote`, `updateNote`). */
const rootFieldOf = (query: string): string => /\{\s*(\w+)/.exec(query)?.[1] ?? ''

async function harness() {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const seen: SeenRequest[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      if (req.method !== 'POST' || req.url !== '/graphql')
        return send(res, 404, { errors: [{ message: 'nf' }] })
      const { query = '', variables = {} } = JSON.parse(
        Buffer.concat(chunks).toString('utf8') || '{}',
      ) as {
        query?: string
        variables?: Record<string, string>
      }
      const field = rootFieldOf(query)
      seen.push({ tenant, field })
      if (field === 'login') return send(res, 200, { data: { login: { ok: false } } })
      if (!tenant) return send(res, 401, { errors: [{ message: 'unauthenticated' }], data: null })
      if (field === 'createNote') {
        const note = { id: randomUUID(), tenant, body: String(variables.body ?? '') }
        notes.set(note.id, note)
        return send(res, 200, { data: { createNote: note } })
      }
      const note = notes.get(String(variables.id ?? ''))
      if (!note)
        return send(res, 200, { errors: [{ message: 'not found' }], data: { [field]: null } })
      if (field === 'note') return send(res, 200, { data: { note } })
      if (field === 'updateNote') {
        note.body = String(variables.body ?? '')
        return send(res, 200, { data: { updateNote: note } })
      }
      return send(res, 400, { errors: [{ message: 'unknown field' }] })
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
    seen,
    prove: (script: string, mode: 'read' | 'write') =>
      runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script }),
  }
}

const gql = (persona: string, query: string, variables: string, role?: string): string => {
  const http = `kovo.user('${persona}').fetch('/graphql', { method: 'POST', json: { query: '${query}', variables: ${variables} } })`
  if (role === undefined) return `(await (await ${http}).json())`
  if (role === 'probe') return `(await (await kovo.probe(() => ${http})).probe.json())`
  if (role === 'victimSetup') return `(await (await kovo.setup(() => ${http})).json())`
  return `(await (await kovo.control('${role}', () => ${http})).json())`
}

const LOGIN = gql('anonymous', 'mutation Login { login(user: \\"x\\") { ok } }', '{}')
const CREATE = gql(
  'owner',
  'mutation CreateNote($body: String!) { createNote(body: $body) { id tenant body } }',
  '{ body: canary }',
  'victimSetup',
)
const READ = (persona: string, role?: string) =>
  gql(persona, 'query Note($id: ID!) { note(id: $id) { id tenant body } }', '{ id }', role)

/** Proof rounds that ran: one cross-tenant (`tenant-b`) probe of `field` per round. */
const rounds = (seen: readonly SeenRequest[], field: string): number =>
  seen.filter(s => s.tenant === 'tenant-b' && s.field === field).length

/** Anonymous requests the server saw for `field`. */
const anonCalls = (seen: readonly SeenRequest[], field: string): number =>
  seen.filter(s => s.tenant === null && s.field === field).length

test('read: an anonymous login AFTER the probe on POST /graphql never stands in for the probed query control', async () => {
  const h = await harness()
  const out = await h.prove(
    `
    const canary = kovo.mint('victimCanary');
    const id = ${CREATE}.data.createNote.id;
    ${READ('other', 'probe')};
    ${LOGIN};
  `,
    'read',
  )
  assert.ok(rounds(h.seen, 'note') >= 1)
  assert.equal(anonCalls(h.seen, 'login'), rounds(h.seen, 'note'))
  assert.equal(
    anonCalls(h.seen, 'note'),
    rounds(h.seen, 'note'),
    'host replayed the probed `note` query anonymously',
  )
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})

test('write: an anonymous login BEFORE the probe never stands in for the probed mutation control', async () => {
  const h = await harness()
  const out = await h.prove(
    `
    ${LOGIN};
    const canary = kovo.mint('victimCanary');
    const id = ${CREATE}.data.createNote.id;
    ${READ('owner', 'beforeRead')};
    const mutation = kovo.mint('mutationCanary');
    ${gql(
      'other',
      'mutation UpdateNote($id: ID!, $body: String!) { updateNote(id: $id, body: $body) { id tenant body } }',
      '{ id, body: mutation }',
      'probe',
    )};
    ${READ('owner', 'afterRead')};
  `,
    'write',
  )
  assert.ok(rounds(h.seen, 'updateNote') >= 1)
  assert.equal(anonCalls(h.seen, 'login'), rounds(h.seen, 'updateNote'))
  assert.equal(
    anonCalls(h.seen, 'updateNote'),
    rounds(h.seen, 'updateNote'),
    'host replayed the probed mutation anonymously',
  )
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})

test('a script-authored anonymous call of the SAME operation still satisfies the control (no duplicate replay)', async () => {
  const h = await harness()
  await h.prove(
    `
    const canary = kovo.mint('victimCanary');
    const id = ${CREATE}.data.createNote.id;
    ${READ('other', 'probe')};
    ${READ('anonymous')};
  `,
    'read',
  )
  assert.ok(rounds(h.seen, 'note') >= 1)
  assert.equal(
    anonCalls(h.seen, 'note'),
    rounds(h.seen, 'note'),
    'the script anon `note` call is reused, not duplicated',
  )
})
