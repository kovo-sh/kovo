// @kernel
/**
 * recall-41a920f7e1 (bug-hunt 608a5f606): `laterReadbackReverts` excuses a later readback only past an owner write that
 * committed. A 2xx commits; so does a `303 See Other` Post-Redirect-Get (`entryIsPostRedirectGet`: same origin, never a
 * login / SSO sink or a path canonicalization), the form-app answer to a committed cleanup. A `302` / `303` to the login
 * flow, a `302` of any kind, a cross-origin or origin-less `303`, a `403`, or no cleanup at all never excuses the later
 * 404 vetoing the created-object proof.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { findPersistence } from '../src/server/kernel/invariants/oracle-invariants-4.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'

const OWNER: ActorIdentity = {
  handle: 'owner_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'cookie',
  sameSite: 'Lax',
}
const ORIGIN = 'http://app-a.test'
const ID = 'inv_7Rw3Kd9QmZ2'
const ITEM = `/api/invites/${ID}`
const record = { id: ID, email: 'guest@example.test', tenant_id: 'tenant-a' }

const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json?: unknown,
  headers: Record<string, string> = { 'content-type': 'application/json' },
): ImpactStep => ({
  id,
  arm,
  method,
  status,
  actor: OWNER,
  origin: ORIGIN,
  route: path,
  pathAndQuery: path,
  responseHeaders: headers,
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
})

const cleanupAnswering = (
  status: number,
  location: string | null,
  origin: string | null = ORIGIN,
) => {
  const s = step('cleanup', 'control', 'DELETE', ITEM, status, undefined, {
    'content-type': 'text/html',
    ...(location === null ? {} : { location }),
  })
  if (origin === null) delete s.origin
  else s.origin = origin
  return s
}

const chain = (cleanup: ImpactStep | null): ImpactStep[] => [
  step('before', 'control', 'GET', '/api/settings', 200, { theme: 'dark' }),
  {
    ...step('prb', 'probe', 'POST', '/api/invites/create', 201, record),
    requestJson: { email: 'guest@example.test' },
    requestBody: JSON.stringify({ email: 'guest@example.test' }),
  },
  step('after', 'control', 'GET', ITEM, 200, record),
  ...(cleanup ? [cleanup] : []),
  step('later', 'control', 'GET', ITEM, 404, { error: 'not_found' }),
]

const persisted = (steps: ImpactStep[]) =>
  findPersistence(
    { impactClass: 'authorization', steps, allTranscriptSteps: steps },
    steps.find(s => s.arm === 'probe')!,
  )

describe('findPersistence: a committed 303 Post-Redirect-Get owner cleanup excuses the later 404', () => {
  test('baseline: a 204 owner cleanup excuses the later 404', () => {
    const r = persisted(chain(step('cleanup', 'control', 'DELETE', ITEM, 204)))
    assert.equal(r.persisted, true, r.reason)
  })

  test('TP twin: a 303 See Other to the collection excuses the later 404', () => {
    const r = persisted(chain(cleanupAnswering(303, '/api/invites')))
    assert.equal(r.persisted, true, r.reason)
  })

  test('TP twin: an absolute same-origin 303 Location excuses the later 404', () => {
    const r = persisted(chain(cleanupAnswering(303, `${ORIGIN}/api/invites?deleted=1`)))
    assert.equal(r.persisted, true, r.reason)
  })
})

describe('findPersistence: a redirect without a commit signal never excuses the later 404', () => {
  const rejects = (name: string, cleanup: ImpactStep | null) =>
    test(name, () => {
      const r = persisted(chain(cleanup))
      assert.equal(r.persisted, false, r.reason)
    })

  rejects('clean twin: no cleanup at all -> rejects', null)
  rejects('clean twin: a 403 owner cleanup -> rejects', cleanupAnswering(403, null))
  rejects('a 302 to the login page -> rejects', cleanupAnswering(302, '/login'))
  rejects('a 303 to the login page -> rejects', cleanupAnswering(303, '/login'))
  rejects(
    'a 302 to the login page with a return-to -> rejects',
    cleanupAnswering(302, `/login?next=${encodeURIComponent(ITEM)}`),
  )
  rejects(
    'a 302 to the collection (no 303 commit signal) -> rejects',
    cleanupAnswering(302, '/api/invites'),
  )
  rejects(
    'a 307 / 308 method-preserving redirect -> rejects',
    cleanupAnswering(307, '/api/invites'),
  )
  rejects(
    'a cross-origin 303 -> rejects',
    cleanupAnswering(303, 'http://idp.example.test/api/invites'),
  )
  rejects('a 303 without a Location -> rejects', cleanupAnswering(303, null))
  rejects('a 303 without a recorded origin -> rejects', cleanupAnswering(303, '/api/invites', null))
  rejects(
    'a 303 that only canonicalizes the request path -> rejects',
    cleanupAnswering(303, `${ITEM}/`),
  )
})
