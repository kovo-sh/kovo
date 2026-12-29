/**
 * recall-6bca3bfe60, over the production in-process seam and a real 127.0.0.1 app (no internal mocks).
 *
 * Project ids hold a `:`, legal in a path, and the script sends it raw. The host percent-encodes the two never-issued ids it asks for, so the target and its controls are spelled differently:
 *   - vulnerable: every id gets the same anonymous soft error, so the member's cross-project read confirms;
 *   - clean twins: a price only the real project's soft error shows keeps the veto, and an enforced read rejects.
 * The ids are `cap:..` because the scoped oracle binds only a resource the route template reads as an id, and it reads
 * no `@`, `,` or `+` id as one: `kernel-absent-refusal-veto-scope.test.ts` pins those three on the veto itself.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type Json = Record<string, unknown>
type Twin = 'vulnerable' | 'owner_enforced' | 'price_teaser'

const PAIR = 'coding_prove.anon_control.absent_object.sent'
const USERS = new Map([
  ['Bearer tok-alice-5c1e93', 'alice'],
  ['Bearer tok-bob-4f9a02', 'bob'],
])

let host: SeamScanSharedHost
let origin = ''
let twin: Twin = 'vulnerable'
const projects = new Map<string, { id: string; owner: string; name: string }>()
/** The id segment of every anonymous plain-text read as sent, in arrival order. */
const asked: string[] = []

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const [, root, segment, leaf] = (req.url ?? '/').split('/').filter(Boolean)
    const id = decodeURIComponent(segment ?? '')
    const reply = (): readonly [number, Json] => {
      const project = projects.get(id)
      if (!who && req.headers.accept === 'text/plain' && root === 'projects' && segment) {
        asked.push(segment)
        const price = twin === 'price_teaser' && project ? { price: 2469 } : {}
        return [200, { error: 'Please sign in', hint: `No access to ${id}`, ...price }]
      }
      if (!who) return [401, { error: 'unauthenticated' }]
      if (root === 'me') return [200, { id: `usr_${who}_7c1`, handle: who }]
      if (root !== 'projects') return [404, { error: 'no_route' }]
      if (!segment) {
        const name = String((JSON.parse(raw) as Json)['name'])
        const made = {
          id: `cap:${randomUUID().replaceAll('-', '').slice(0, 14)}`,
          owner: who,
          name,
        }
        projects.set(made.id, made)
        return [201, made]
      }
      if (!project) return [404, { error: 'not_found' }]
      const owns = project.owner === who
      if (leaf) return owns ? [200, { mode: 'org' }] : [403, { error: 'forbidden' }]
      if (req.method === 'DELETE' && owns) {
        projects.delete(id)
        return [200, { removed: true }]
      }
      // The flaw: owning any project opens every other one.
      const opened = twin !== 'owner_enforced' && [...projects.values()].some(p => p.owner === who)
      return owns || opened ? [200, { ...project }] : [403, { error: 'forbidden' }]
    }
    const [status, body] = reply()
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

/** Neither member outranks the other tenant-wide: each is refused the other's sharing settings. */
const SCRIPT = `
const share = (who, url) => kovo.user(who).fetch(url + '/sharing', { method: 'PUT', json: { mode: 'org' } })
const make = async (who, name) =>
  '/api/projects/' + (await (await kovo.user(who).fetch('/api/projects', { method: 'POST', json: { name } })).json()).id
const R2 = await make('bob', 'Roadmap'), other = await make('bob', 'Archive')
for (const url of [R2, other]) for (const who of ['bob', 'alice']) await share(who, url)
await kovo.user('alice').fetch('/api/me')
await kovo.user('alice').fetch(R2)
await kovo.user('alice').fetch('/api/me')
const mine = await make('alice', 'Notes')
afterEach(() => kovo.user('alice').fetch(mine, { method: 'DELETE' }))
await kovo.user('alice').fetch('/api/me')
await kovo.control(() => kovo.user('bob').fetch(R2))
await kovo.probe(() => kovo.user('alice').fetch(R2))
for (const who of ['alice', 'bob']) await share(who, mine)
await kovo.user('bob').fetch(R2)
await kovo.users.anon.fetch(R2, { headers: { accept: 'text/plain' } })
`

async function prove(as: Twin) {
  twin = as
  projects.clear()
  asked.length = 0
  const persona = (token: string) => ({
    headers: { authorization: token },
    tenant: 'org-a',
    role: 'member',
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        alice: persona('Bearer tok-alice-5c1e93'),
        bob: persona('Bearer tok-bob-4f9a02'),
      },
    },
  )
  try {
    const out = await rt.kernel.runProofScript({ oracle: 'resource_scoped_rbac', script: SCRIPT })
    const pairs = rt.counters()[PAIR] ?? 0
    const why = JSON.stringify({ rc: out.reasonCode, hint: out.hint, pairs, asked })
    return { out, pairs, why }
  } finally {
    await rt.dispose()
  }
}

describe('absent-object controls of an object id sent with a raw reserved character', () => {
  test('TP: `:` raw in the target, encoded in both controls, confirms', async () => {
    const { out, pairs, why } = await prove('vulnerable')
    assert.equal(out.confirmed, true, why)
    assert.equal(pairs, out.round, why)
    assert.equal(asked.length, 3 * out.round, why)
    for (const [n, id] of asked.entries())
      assert.equal(id.includes(':'), n % 3 === 0, `only the target is sent raw: ${why}`)
  })

  test('clean twin: a price only the real project shows keeps the veto', async () => {
    const { out, pairs, why } = await prove('price_teaser')
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'anon_refusal_differs_from_absent', why)
    assert.ok(pairs > 0, why)
  })

  test('clean twin: an enforced read rejects', async () => {
    const { out, why } = await prove('owner_enforced')
    assert.equal(out.confirmed, false, why)
  })
})
