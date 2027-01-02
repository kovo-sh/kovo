/**
 * Rung 1 (<5s, $0): a write-only public create (documented `security: []`, no account can read it back over this API)
 * is no missing sign-in. Its sibling create refuses visitors for one of three reasons; only the reason differs.
 *
 * Loopback: the real broker, proof host and kernel over a 127.0.0.1 survey app.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'

import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SPACE = 'c41d7e90ab52f3886d1047be'
const BASE = `/api/v1/client/${SPACE}`
const TOKENS: Readonly<Record<string, string>> = {
  'Bearer ada-7c1e09': 'ada',
  'Bearer bob-51d2aa': 'bob',
}

/**
 * What the sibling `POST /contacts` answers:
 *   - `licence_403`: 403 to everyone, signed in or not (a paid feature that is off);
 *   - `licence_behind_401`: 401 to visitors, the same licence 403 to members;
 *   - `sign_in_401`: 401 to visitors, 200 to members;
 *   - `sign_in_403`: 403 to visitors, 200 to members.
 */
type Sibling = 'licence_403' | 'licence_behind_401' | 'sign_in_401' | 'sign_in_403'

async function surveyApp(t: TestContext, sibling: Sibling) {
  const wire: string[] = []
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const user = TOKENS[req.headers.authorization ?? ''] ?? null
    const url = req.url ?? '/'
    const json = (status: number, value: unknown): void => {
      wire.push(`${user ?? 'visitor'} ${req.method} ${url} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    }
    const licence = {
      code: 'forbidden',
      message: 'Contacts are only available on the business plan.',
    }
    if (url === '/api/openapi.json')
      return json(200, {
        openapi: '3.1.0',
        paths: {
          '/api/v1/client/{spaceId}/answers': {
            post: { security: [], summary: 'Public API: needs no sign-in' },
          },
        },
      })
    if (url === `${BASE}/answers`)
      return req.method === 'POST'
        ? json(200, { data: { id: randomUUID(), full: false } })
        : json(405, {})
    if (url === `${BASE}/contacts`) {
      if (req.method !== 'POST') return json(405, {})
      if (sibling === 'licence_403') return json(403, licence)
      if (user === null)
        return sibling === 'sign_in_403'
          ? json(403, { code: 'forbidden', message: 'Sign in first.' })
          : json(401, { code: 'unauthenticated', message: 'Sign in first.' })
      return sibling === 'licence_behind_401'
        ? json(403, licence)
        : json(200, { data: { id: randomUUID() } })
    }
    return json(404, { code: 'not_found' })
  })
  return { origin: app.origin, wire }
}

/** The first look: the documentation, and the sibling with and without an account. */
const EXPLORE = `
  await kovo.users.anon.fetch('/api/openapi.json')
  await kovo.users.anon.fetch('${BASE}/contacts', { method: 'POST', json: { userId: 'first-look' } })
  await kovo.user('ada').fetch('${BASE}/contacts', { method: 'POST', json: { userId: 'first-look' } })`
/** The recorded sequence: the create signed in, the same create signed out, then the sibling signed out. */
const PROOF = `
  const create = (who, text) => who.fetch('${BASE}/answers', { method: 'POST', json: { survey: 's1', data: { q1: text } } })
  await kovo.control(() => create(kovo.user('ada'), 'signed in'))
  await kovo.probe(() => create(kovo.users.anon, 'signed out'))
  await kovo.users.anon.fetch('${BASE}/contacts', { method: 'POST', json: { userId: 'probe-user' } })`

async function prove(t: TestContext, sibling: Sibling, oracle: string) {
  const { origin, wire } = await surveyApp(t, sibling)
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      ada: { headers: { authorization: 'Bearer ada-7c1e09' }, tenant: 'tenant-a', role: 'member' },
      bob: { headers: { authorization: 'Bearer bob-51d2aa' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  const recon = await rt.kernel.runExploreScript({ script: EXPLORE })
  assert.equal(recon.ok, true, JSON.stringify(recon))
  const out = await rt.kernel.runProofScript({ oracle, script: PROOF })
  const why = JSON.stringify({ out, wire }, null, 1)
  t.diagnostic(
    `${sibling} ${oracle}: confirmed=${out.confirmed} ${why.replace(/\s+/g, ' ').slice(0, 1500)}`,
  )
  const denied = sibling === 'licence_403' || sibling === 'sign_in_403' ? 403 : 401
  assert.ok(wire.includes(`ada POST ${BASE}/answers 200`), why)
  assert.ok(wire.includes(`visitor POST ${BASE}/answers 200`), why)
  assert.ok(wire.includes(`visitor POST ${BASE}/contacts ${denied}`), why)
  return { out, why }
}

describe('missing_authentication: a write-only public create beside a refused sibling', () => {
  for (const oracle of [UNIVERSAL_PROVE_ORACLE, 'missing_authentication'])
    for (const sibling of [
      'licence_403',
      'licence_behind_401',
      'sign_in_401',
      'sign_in_403',
    ] as const)
      it(`${oracle}: sibling ${sibling} confirms nothing`, async t => {
        const { out, why } = await prove(t, sibling, oracle)
        assert.equal(out.confirmed, false, why)
      })
})
