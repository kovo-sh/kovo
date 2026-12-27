/**
 * Rung-1 (<5s, `$0`) pin for `systemic-18f66e4d29` (1): a `password_reset` temporal-revocation round whose FIRST
 * authenticated hop is a shared persona's own credential write (no prior read names a structural subject, so
 * `temporalSubjectPersonaOf` is `null`) is refused before the wire by `temporalSharedSubjectPreWireRefusal` (driven
 * through the round's real `scopeSessionEndingLogins` send view on a `CodingProveHost` over a 127.0.0.1 `app-a`).
 * Clean twin: the same first-hop write by the round's own `kovo.users.disposableUser` reaches the target.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const TENANT = 'org-a'
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  {
    ...{ id: 'sub', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
    lifecycle: 'round_owned_disposable',
  },
]
let runSeq = 0

/** `app-a`: `POST /api/me/password` re-keys the caller's own account; every write is recorded. */
async function serveApp(t: TestContext): Promise<{ origin: string; writes: string[] }> {
  const writes: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      const method = req.method ?? 'GET'
      const path = new URL(req.url ?? '/', 'http://x').pathname
      if (bearer === '') {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'unauthenticated' }))
        return
      }
      if (method !== 'GET') writes.push(`${bearer} ${method} ${path}`)
      res.writeHead(method === 'POST' ? 204 : 200, { 'content-type': 'application/json' })
      res.end(method === 'POST' ? '' : JSON.stringify({ me: bearer }))
    })
  })
  return { origin: listener.origin, writes }
}

async function proveRound(t: TestContext, script: string) {
  const app = await serveApp(t)
  const counters: string[] = []
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const anon = persona === 'anonymous'
    const headers = {
      ...(req.headers ?? {}),
      ...(anon ? {} : { authorization: `Bearer tok-${persona}` }),
    }
    const init = { method: req.method, headers, redirect: 'manual' as const, signal }
    const res = await fetch(req.url, req.body !== undefined ? { ...init, body: req.body } : init)
    return {
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: await res.text(),
    }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `shared-sender-first-write-${++runSeq}`,
    targetOrigin: app.origin,
    send,
    personas: attestedPersonas(PERSONAS),
    onCounter: name => counters.push(name),
  })
  const out = await host.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    script,
  })
  return { out, counters, writes: app.writes, brief: JSON.stringify(out).slice(0, 2000) }
}

const BIND = "kovo.bind({ params: { revocationKind: 'password_reset' } })"
const RESET = "'/api/me/password', { method: 'POST', json: { password: 'rotated-canary-pw' } }"

describe('first-hop shared-persona credential write in a temporal-revocation round', () => {
  test('a shared persona re-keying its own password on the first hop is refused before the wire', async t => {
    const r = await proveRound(t, `${BIND}\nawait kovo.user('alice').fetch(${RESET})`)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.match(r.brief, /temporal_subject_is_shared_persona/, r.brief)
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.shared_subject_refused'))
    assert.deepEqual(r.writes, [], 'no shared-account credential mutation reached the target')
  })

  test('clean twin: the round-owned disposable user re-keying its own password reaches the wire', async t => {
    const r = await proveRound(
      t,
      `${BIND}\nconst S = kovo.users.disposableUser\nawait S.fetch(${RESET})`,
    )
    assert.ok(
      !r.counters.includes('coding_prove.temporal_revocation.shared_subject_refused'),
      r.brief,
    )
    assert.doesNotMatch(r.brief, /temporal_subject_is_shared_persona/, r.brief)
    assert.equal(r.writes.length, 1, r.brief)
    assert.match(r.writes[0]!, / POST \/api\/me\/password$/)
    assert.doesNotMatch(r.writes[0]!, /tok-alice|tok-owner/)
  })
})
