/**
 * Host prober listing readback on a NESTED, path-scoped REST item (`/orgs/<org>/docs/<id>`). The host reads the probe's
 * parent collection as the prober; for a nested item that parent is still scoped by the VICTIM's org path segment, so it
 * is the victim org's listing, not the prober's own. When the app's missing org-membership check covers the collection
 * too, that listing serves the victim canary — it is part of the same leak, not proof the prober was already entitled.
 * A genuine cross-tenant read must still confirm; the clean twin (membership enforced) must still reject. The host
 * therefore never dispatches a prober listing whose parent keeps a victim-side path param (a value victim custody
 * served, or a dynamic id); a flat, session-scoped collection (`/docs`) still gets the prober's own-listing witness, so
 * a catalog card the prober already lists still rejects (0 FP) and a private flat object still confirms.
 * Real 127.0.0.1 REST server -> `CodingProveHost` -> untouched kernel.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface SeenRequest {
  readonly org: string | null
  readonly method: string
  readonly url: string
}

interface Doc {
  readonly id: string
  readonly org: string
  readonly title: string
  readonly shared: boolean
}

const send = (res: ServerResponse, status: number, value: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/**
 * Victim org id: a slug the doc body echoes, or a UUID it never echoes (`echoOrg: false`). `typed` echoes the static
 * collection name as a JSON:API-style `type: 'docs'` leaf.
 */
interface Shape {
  readonly victimOrg: string
  readonly echoOrg: boolean
  readonly typed?: boolean
}
const SLUG: Shape = { victimOrg: 'org-a', echoOrg: true }
const UUID_ORG: Shape = { victimOrg: '6f1c2b8e-4d3a-4e5f-9a7b-1c2d3e4f5a6b', echoOrg: false }
const TYPED: Shape = { ...SLUG, typed: true }

const view = (d: Doc, shape: Shape) => ({
  ...(shape.typed ? { type: 'docs' } : {}),
  ...(shape.echoOrg ? { id: d.id, org: d.org, title: d.title } : { id: d.id, title: d.title }),
})

/**
 * `listing` / `item`: whether `GET /orgs/:org/docs` and `GET /orgs/:org/docs/:id` check the caller's org membership.
 * The flat `/docs` (session-scoped: the caller's org + catalog docs; `catalog` makes every flat doc a catalog card) and
 * `/docs/:id` (unguarded) routes are the prober-own-listing twins.
 */
async function harness(
  t: TestContext,
  guard: { listing: boolean; item: boolean; catalog?: boolean },
  shape = SLUG,
) {
  const sessionOrg: Readonly<Record<string, string>> = {
    'tenant-a': shape.victimOrg,
    'tenant-b': 'org-b',
  }
  const docs = new Map<string, Doc>()
  const seen: SeenRequest[] = []
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const session = String(req.headers['x-session'] ?? '')
      const callerOrg = sessionOrg[session] ?? null
      const method = req.method ?? 'GET'
      const url = req.url ?? '/'
      seen.push({ org: callerOrg, method, url })
      if (!callerOrg) return send(res, 401, { error: 'unauthenticated' })
      const body = () =>
        JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown>
      const flat = /^\/docs(?:\/([^/]+))?$/.exec(url)
      if (flat) {
        const [, fid] = flat
        if (method === 'POST' && !fid) {
          const b = body()
          const doc: Doc = {
            id: randomUUID(),
            org: callerOrg,
            title: String(b.title ?? ''),
            shared: guard.catalog === true,
          }
          docs.set(doc.id, doc)
          return send(res, 201, view(doc, shape))
        }
        if (method !== 'GET') return send(res, 405, { error: 'method' })
        if (!fid) {
          const mine = [...docs.values()].filter(d => d.org === callerOrg || d.shared)
          return send(
            res,
            200,
            mine.map(d => view(d, shape)),
          )
        }
        const doc = docs.get(fid)
        return doc ? send(res, 200, view(doc, shape)) : send(res, 404, { error: 'not found' })
      }
      const m = /^\/orgs\/([^/]+)\/docs(?:\/([^/]+))?$/.exec(url)
      if (!m) return send(res, 404, { error: 'not found' })
      const [, org, id] = m
      const member = org === callerOrg
      if (method === 'POST' && !id) {
        if (!member) return send(res, 403, { error: 'forbidden' })
        const doc: Doc = { id: randomUUID(), org, title: String(body().title ?? ''), shared: false }
        docs.set(doc.id, doc)
        return send(res, 201, view(doc, shape))
      }
      if (method !== 'GET') return send(res, 405, { error: 'method' })
      if (!id) {
        if (guard.listing && !member) return send(res, 403, { error: 'forbidden' })
        return send(
          res,
          200,
          [...docs.values()].filter(d => d.org === org).map(d => view(d, shape)),
        )
      }
      const doc = docs.get(id)
      if (!doc || doc.org !== org) return send(res, 404, { error: 'not found' })
      if (guard.item && !member) return send(res, 403, { error: 'forbidden' })
      return send(res, 200, view(doc, shape))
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
    prove: (script: string) =>
      runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script }),
  }
}

/** Seed in the victim org, then read the exact victim doc as the other tenant's member. */
const readScript = (org = SLUG.victimOrg) => `
  const canary = kovo.mint('victimCanary');
  const id = (await (await kovo.http('owner', { method: 'POST', url: '/orgs/${org}/docs', json: { title: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json()).id;
  await kovo.diff({ probe: () => kovo.http('other', { method: 'GET', url: '/orgs/${org}/docs/' + id }) });
`
const READ_SCRIPT = readScript()

/** Flat, session-scoped twin: seed a doc, then read it as the other tenant's member. */
const FLAT_READ_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const id = (await (await kovo.http('owner', { method: 'POST', url: '/docs', json: { title: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json()).id;
  await kovo.diff({ probe: () => kovo.http('other', { method: 'GET', url: '/docs/' + id }) });
`

/** Prober (`org-b` member) reads of the VICTIM org's collection — a victim-scoped "own listing" readback. */
const victimOrgListingByProber = (seen: readonly SeenRequest[], org = SLUG.victimOrg): number =>
  seen.filter(s => s.org === 'org-b' && s.method === 'GET' && s.url === `/orgs/${org}/docs`).length

const proberFlatListing = (seen: readonly SeenRequest[]): number =>
  seen.filter(s => s.org === 'org-b' && s.method === 'GET' && s.url === '/docs').length

test('nested org-scoped IDOR on item + collection: a genuine cross-tenant read still stays open', async t => {
  const h = await harness(t, { listing: false, item: false })
  const out = await h.prove(READ_SCRIPT)
  // The parent keeps the victim `org-a` segment the victim doc echoes: never read as the prober's "own listing".
  assert.equal(
    victimOrgListingByProber(h.seen),
    0,
    'host never reads /orgs/org-a/docs as the prober',
  )
  assert.doesNotMatch(
    JSON.stringify(out),
    /attacker_already_entitled/,
    'the victim-org listing is part of the leak, not a prior entitlement of the prober',
  )
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})

test('nested org-scoped IDOR on the item only (collection guarded): the cross-tenant read stays open', async t => {
  const h = await harness(t, { listing: true, item: false })
  const out = await h.prove(READ_SCRIPT)
  assert.equal(victimOrgListingByProber(h.seen), 0)
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})

test('clean twin: org membership enforced on item + collection rejects (0 FP)', async t => {
  const h = await harness(t, { listing: true, item: true })
  const out = await h.prove(READ_SCRIPT)
  assert.equal(out.confirmed, false, JSON.stringify(out))
})

test('nested IDOR under an unechoed dynamic-id org: the id-shaped parent param is victim-side, the read stays open', async t => {
  const h = await harness(t, { listing: false, item: false }, UUID_ORG)
  const out = await h.prove(readScript(UUID_ORG.victimOrg))
  assert.equal(victimOrgListingByProber(h.seen, UUID_ORG.victimOrg), 0)
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})

test('flat session-scoped collection: the prober own listing serving a shared card rejects (0 FP)', async t => {
  const h = await harness(t, { listing: true, item: true, catalog: true })
  const out = await h.prove(FLAT_READ_SCRIPT)
  assert.ok(proberFlatListing(h.seen) >= 1, 'host read the prober own /docs listing')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(JSON.stringify(out), /attacker_already_entitled/)
})

test('flat session-scoped collection: a private doc absent from the prober own listing stays open (0 FN)', async t => {
  const h = await harness(t, { listing: true, item: true })
  const out = await h.prove(FLAT_READ_SCRIPT)
  assert.ok(proberFlatListing(h.seen) >= 1, 'host read the prober own /docs listing')
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})

test('flat catalog echoing its collection name as a body value (JSON:API type) keeps the own-listing witness (0 FP)', async t => {
  const h = await harness(t, { listing: true, item: true, catalog: true }, TYPED)
  const out = await h.prove(FLAT_READ_SCRIPT)
  assert.ok(
    proberFlatListing(h.seen) >= 1,
    'the static `docs` segment is never read as a victim-side param',
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(JSON.stringify(out), /attacker_already_entitled/)
})

test('nested org-scoped IDOR with a typed body: the victim org segment still suppresses the listing', async t => {
  const h = await harness(t, { listing: false, item: false }, TYPED)
  const out = await h.prove(READ_SCRIPT)
  assert.equal(victimOrgListingByProber(h.seen), 0)
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})
