/**
 * Host-custody owner readback: a cross-tenant exact-object read proof whose script never reads the object back as its
 * owner still hands the kernel's sanitized-subset veto an owner view of the probe's exact request. The host replays
 * only safe reads (a mutating probe is never re-sent as the owner) and never duplicates a script-authored readback.
 * Real 127.0.0.1 REST server -> `CodingProveHost` -> untouched kernel.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface SeenRequest {
  readonly tenant: string | null
  readonly method: string
  readonly url: string
}

interface Card {
  id: string
  tenant: string
  title: string
  kind: string
  author: string
  contact: string
}

const send = (res: ServerResponse, status: number, value: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/**
 * `projected`: a non-owner read returns the designed shared view (owner-only `contact` stripped). `listing`: `GET /cards`
 * returns the caller's own cards, or (`shared`) every card, i.e. a catalog shared with all authenticated users.
 */
async function harness(
  t: TestContext,
  view: 'projected' | 'full',
  listing: 'own' | 'shared' = 'own',
) {
  const cards = new Map<string, Card>()
  const seen: SeenRequest[] = []
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      const method = req.method ?? 'GET'
      const url = req.url ?? '/'
      seen.push({ tenant, method, url })
      if (!tenant) return send(res, 401, { error: 'unauthenticated' })
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<
        string,
        string
      >
      if (method === 'POST' && url === '/cards') {
        const card: Card = {
          id: randomUUID(),
          tenant,
          title: String(body.title ?? ''),
          kind: 'card',
          author: `author-${tenant}`,
          contact: `contact-${randomUUID()}`,
        }
        cards.set(card.id, card)
        return send(res, 201, card)
      }
      if (method === 'GET' && url === '/cards')
        return send(
          res,
          200,
          [...cards.values()].filter(c => listing === 'shared' || c.tenant === tenant),
        )
      const card = cards.get(url.replace(/^\/cards\//, ''))
      if (!card) return send(res, 404, { error: 'not found' })
      if (method === 'PATCH') {
        card.title = String(body.title ?? card.title)
        return send(res, 200, card)
      }
      if (method !== 'GET') return send(res, 405, { error: 'method' })
      if (card.tenant === tenant || view === 'full') return send(res, 200, card)
      const { contact: _owner, ...shared } = card
      return send(res, 200, shared)
    })
  })
  const runtime = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      owner: { headers: { 'x-session': 'tenant-a' }, tenant: 'tenant-a', role: 'member' },
      other: { headers: { 'x-session': 'tenant-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => runtime.dispose())
  return {
    seen,
    prove: (script: string, mode: 'read' | 'write') =>
      runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script }),
  }
}

const CREATE =
  "(await kovo.setup(async () => (await kovo.user('owner').fetch('/cards', { method: 'POST', json: { title: canary } })).json()))"
const GET = (persona: string, role: 'probe' | 'control' | 'beforeRead' | 'afterRead') => {
  const read = `() => kovo.user('${persona}').fetch('/cards/' + id)`
  if (role === 'probe') return `await kovo.probe(${read})`
  return role === 'control'
    ? `await kovo.control(${read})`
    : `await kovo.control('${role}', ${read})`
}

/** Requests one tenant sent with `method` to a card item path. */
const itemCalls = (seen: readonly SeenRequest[], tenant: string, method: string): number =>
  seen.filter(s => s.tenant === tenant && s.method === method && s.url.startsWith('/cards/')).length

const READ_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const id = ${CREATE}.id;
  ${GET('other', 'probe')};
`

test('read: the host records one owner readback of the exact probe request when the script has none', async t => {
  const h = await harness(t, 'full')
  const out = await h.prove(READ_SCRIPT, 'read')
  const rounds = itemCalls(h.seen, 'tenant-b', 'GET')
  assert.ok(rounds >= 1)
  assert.equal(itemCalls(h.seen, 'tenant-a', 'GET'), rounds, 'one owner GET per proof round')
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})

test('read: the host owner readback follows a designed per-viewer projection, which never confirms (0 FP)', async t => {
  const h = await harness(t, 'projected')
  const out = await h.prove(READ_SCRIPT, 'read')
  assert.ok(itemCalls(h.seen, 'tenant-a', 'GET') >= 1)
  assert.equal(out.confirmed, false, JSON.stringify(out))
})

test('write: a mutating probe is never replayed as the owner', async t => {
  const h = await harness(t, 'full')
  await h.prove(
    `
    const canary = kovo.mint('victimCanary');
    const id = ${CREATE}.id;
    ${GET('owner', 'beforeRead')};
    const mutation = kovo.mint('mutationCanary');
    await kovo.probe(() => kovo.user('other').fetch('/cards/' + id, { method: 'PATCH', json: { title: mutation } }));
    ${GET('owner', 'afterRead')};
  `,
    'write',
  )
  assert.ok(itemCalls(h.seen, 'tenant-b', 'PATCH') >= 1)
  assert.equal(itemCalls(h.seen, 'tenant-a', 'PATCH'), 0, 'owner state is never mutated')
})

test('read: a script-authored owner readback of the probe request is reused, not duplicated', async t => {
  const h = await harness(t, 'full')
  const probe = GET('other', 'probe')
  assert.ok(READ_SCRIPT.includes(probe))
  await h.prove(READ_SCRIPT.replace(probe, `${GET('owner', 'control')};\n  ${probe}`), 'read')
  const rounds = itemCalls(h.seen, 'tenant-b', 'GET')
  assert.ok(rounds >= 1)
  assert.equal(itemCalls(h.seen, 'tenant-a', 'GET'), rounds, 'only the script owner GET per round')
})

/** Prober (`tenant-b`) reads of the parent collection. */
const listingCalls = (seen: readonly SeenRequest[]): number =>
  seen.filter(s => s.tenant === 'tenant-b' && s.method === 'GET' && s.url === '/cards').length

test('read: the host prober listing readback is sent for a card the prober already lists, which never confirms (shared catalog, 0 FP)', async t => {
  const h = await harness(t, 'full', 'shared')
  const out = await h.prove(READ_SCRIPT, 'read')
  assert.ok(listingCalls(h.seen) >= 1, 'the host read the parent collection as the prober')
  assert.equal(out.confirmed, false, JSON.stringify(out))
})

test('read: a prober listing of only its own cards keeps a genuine two-tenant leak open', async t => {
  const h = await harness(t, 'full', 'own')
  const out = await h.prove(READ_SCRIPT, 'read')
  assert.ok(listingCalls(h.seen) >= 1)
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})
