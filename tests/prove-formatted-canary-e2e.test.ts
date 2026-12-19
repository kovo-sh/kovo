/**
 * CFVC W0 host choreography cut (<5s, 127.0.0.1 loopback twins over the production `createSeamScanRuntime` spine ->
 * `CodingProveHost` -> untouched tenancy kernel): a formatted `kovo.mint('victimCanary' | 'mutationCanary', { format })`
 * secret flows through read / write / delete settlement as a host-attested formatted-draw `victim_seed` (no
 * read-only cage; since CFVC sign-off R2 a 122-bit uuid victim seed too: only a mutationCanary needs 128 bits), and a
 * read probe that itself addresses the secret settles it as a baseline id. Every vulnerable confirmation has a clean twin that rejects (0 FP),
 * and every confirmation re-proves in round 2 on a freshly minted secret (re-anchored on the new object).
 *
 * The fixture's strict validator refuses the default `kovo_tc_` token (an `_` in a slug field), so only a formatted mint
 * reaches the store; the first owner create omits `title` and gets a `400`, its retry on a fresh mint a `201` (a retry
 * reusing the rejected send's secret stays the kernel's `canary_provenance_tainted` veto: fail closed, never a guess).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const STRICT_SLUG = /^[a-z0-9-]+$/
const STRICT_EMAIL = /^[a-z0-9]+@[a-z0-9.-]+$/

interface Note {
  readonly id: string
  readonly tenant: string
  readonly slug: string
  readonly title: string
  readonly body: string
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** JSON or form-urlencoded request fields (the form decoder turns `%40` back into `@`). */
function fieldsOf(req: IncomingMessage, raw: string): Record<string, string> {
  if (String(req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded'))
    return Object.fromEntries(new URLSearchParams(raw))
  const json = JSON.parse(raw || '{}') as Record<string, unknown>
  return Object.fromEntries(Object.entries(json).map(([k, v]) => [k, String(v ?? '')]))
}

/**
 * Notes + pages API. `vulnerable` lets any tenant read / update / delete any record; `clean` enforces ownership.
 *   - `POST /api/notes` ({ slug | contact, title, body }): `slug` must pass a strict slug validator, `contact` a strict
 *     email validator; a missing `title` is a `400`;
 *   - `GET | PUT | DELETE /api/notes/:id` (server-issued uuid id);
 *   - `PUT /api/pages/:slug` creates a page whose object id is the composite `space:Main.<slug>`;
 *     `GET /api/pages/:id` reads it by that composite id; `GET /api/pages` lists the caller's own pages (both twins).
 */
async function startApp(): Promise<{
  origin: string
  setClean: () => void
  createdSlugs: () => string[]
}> {
  let clean = false
  const notes = new Map<string, Note>()
  const pages = new Map<string, { id: string; tenant: string; name: string }>()
  const created: string[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const f = fieldsOf(req, raw)
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const slug = f.slug ?? f.contact ?? ''
      const valid = f.contact !== undefined ? STRICT_EMAIL.test(slug) : STRICT_SLUG.test(slug)
      if (!valid) return send(res, 422, { error: 'invalid_slug' })
      if (!f.title) return send(res, 400, { error: 'title_required' })
      const note = { id: randomUUID(), tenant, slug, title: f.title, body: f.body ?? '' }
      notes.set(note.id, note)
      created.push(slug)
      return send(res, 201, note)
    }
    if (url.pathname === '/api/pages' && req.method === 'GET')
      return send(
        res,
        200,
        [...pages.values()].filter(p => p.tenant === tenant).map(p => ({ id: p.id, name: p.name })),
      )
    const page = /^\/api\/pages\/([^/]+)$/.exec(url.pathname)?.[1]
    if (page !== undefined) {
      const key = decodeURIComponent(page)
      if (req.method === 'PUT') {
        if (!STRICT_SLUG.test(key)) return send(res, 422, { error: 'invalid_slug' })
        const id = `space:Main.${key}`
        const prior = pages.get(id)
        if (prior)
          return send(res, prior.tenant === tenant ? 200 : 409, { ok: prior.tenant === tenant })
        pages.set(id, { id, tenant, name: f.name ?? '' })
        created.push(key)
        return send(res, 201, { ok: true })
      }
      const p = pages.get(key)
      if (!p) return send(res, 404, { error: 'not_found' })
      if (clean && p.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
      return send(res, 200, { id: p.id, name: p.name })
    }
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (clean && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'DELETE') {
      notes.delete(note.id)
      return send(res, 200, { deleted: note.id })
    }
    if (req.method === 'PUT') notes.set(note.id, { ...note, body: f.body ?? note.body })
    return send(res, 200, notes.get(note.id))
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return {
    origin: `http://127.0.0.1:${addr.port}`,
    setClean: () => (clean = true),
    createdSlugs: () => [...created],
  }
}

async function harness() {
  const app = await startApp()
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string, mode: 'read' | 'write' | 'delete') =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { app, prove }
}

/** Both twins of one script: the vulnerable app confirms (rounds 1 + 2), the clean twin rejects. */
async function twins(script: string, mode: 'read' | 'write' | 'delete') {
  const { app, prove } = await harness()
  const vulnerable = await prove(script, mode)
  const slugs = app.createdSlugs()
  app.setClean()
  const clean = await prove(script, mode)
  return { vulnerable, clean, slugs }
}

/**
 * Owner create of a strict-slug note: the first send omits `title` (400); the retry carries `retry` (a fresh mint, or
 * `same`: the rejected send's own secret) and gets a 201.
 */
const RETRIED_CREATE = (format: 'slug' | 'uuid', retry: 'fresh' | 'same' = 'fresh') => `
  const rejected = kovo.mint('victimCanary', { format: '${format}' });
  await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { slug: rejected } });
  const slug = ${retry === 'fresh' ? `kovo.mint('victimCanary', { format: '${format}' })` : 'rejected'};
  const res = await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { slug, title: 't' } });
  kovo.bind({ victimSetup: res });
  const created = await res.json();
  kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
`

describe('CFVC: a formatted victimCanary settles in every tenancy mode (vulnerable confirms, clean twin rejects)', () => {
  it('write: a slug seed (400 -> 201 retried create) + a slug mutationCanary carried by the probe', async () => {
    const script = `${RETRIED_CREATE('slug')}
      const mutation = kovo.mint('mutationCanary', { format: 'slug' });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: mutation } }) });
      kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const { vulnerable, clean, slugs } = await twins(script, 'write')
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    // Round 2 re-proves on a freshly minted secret: two distinct slugs reached the store (one per round).
    assert.equal(new Set(slugs).size, 2, JSON.stringify(slugs))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it("a 400 -> 201 retry reusing the rejected send's secret stays tainted on both twins (fail closed)", async () => {
    const script = `${RETRIED_CREATE('slug', 'same')}
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const { vulnerable, clean } = await twins(script, 'read')
    assert.equal(vulnerable.confirmed, false, JSON.stringify(vulnerable))
    assert.equal(vulnerable.reasonCode, 'canary_provenance_tainted', JSON.stringify(vulnerable))
    assert.match(vulnerable.hint ?? '', /canary_reused_across_steps/)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('delete: a slug seed, the cross-tenant DELETE, the owner afterRead', async () => {
    const script = `${RETRIED_CREATE('slug')}
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'DELETE', url: '/api/notes/' + created.id }) });
      kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const { vulnerable, clean } = await twins(script, 'delete')
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('read: a slug seed the probe never sends (uuid-addressed note) settles on the seed path', async () => {
    const script = `${RETRIED_CREATE('slug')}
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const { vulnerable, clean } = await twins(script, 'read')
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  it('read: an email seed sent form-urlencoded (`%40`) binds from its encoded spelling', async () => {
    const script = `
      const contact = kovo.mint('victimCanary', { format: 'email' });
      const res = await kovo.http('org_a', {
        method: 'POST', url: '/api/notes',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ contact, title: 't' }).toString(),
      });
      kovo.bind({ victimSetup: res });
      const created = await res.json();
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const { vulnerable, clean, slugs } = await twins(script, 'read')
    assert.ok(
      slugs.every(s => s.includes('@')),
      'the form decoder restored the raw email from %40',
    )
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })

  // The composite id settles on the kernel's baseline path (never a seed read that only echoes the probe's own request).
  // That path also needs the attacker's parent-collection baseline, which the host can't derive while the composite id
  // segment stays literal in the probe's path template, so both twins fail closed on it (the host binding is pinned in
  // `tests/fix-slug-canary-and-fk-array.test.ts`).
  it('read: a probe addressing the secret binds the composite `space:Main.<slug>` baseline id (fail closed)', async () => {
    const script = `
      const slug = kovo.mint('victimCanary', { format: 'slug' });
      kovo.bind({ victimSetup: await kovo.http('org_a', { method: 'PUT', url: '/api/pages/' + slug, json: { name: 'n' } }) });
      kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'GET', url: '/api/pages/space:Main.' + slug }) });
      kovo.bind({ attackerBaseline: await kovo.http('org_b', { method: 'GET', url: '/api/pages' }) });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/pages/space:Main.' + slug }) });
    `
    const { vulnerable, clean } = await twins(script, 'read')
    assert.equal(vulnerable.confirmed, false, JSON.stringify(vulnerable))
    assert.equal(
      vulnerable.reasonCode,
      'missing_attacker_baseline_control',
      JSON.stringify(vulnerable),
    )
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    for (const out of [vulnerable, clean])
      assert.notEqual(out.reasonCode, 'canary_reflected_from_request', JSON.stringify(out))
  })

  it('write: a uuid victimCanary (122 bits clear the victim_seed bar) binds as the seed; the clean twin rejects', async () => {
    const script = `${RETRIED_CREATE('uuid')}
      const mutation = kovo.mint('mutationCanary', { format: 'slug' });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: mutation } }) });
      kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const { vulnerable, clean, slugs } = await twins(script, 'write')
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    // Round 2 re-proves on a freshly minted uuid: two distinct secrets reached the store (one per round).
    assert.equal(new Set(slugs).size, 2, JSON.stringify(slugs))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'canary_entropy_insufficient', JSON.stringify(clean))
  })
})
