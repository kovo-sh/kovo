/**
 * Proof (rung 1, real loopback broker, prove host and kernel): an app that puts its charset in `Content-Encoding`
 * (`utf-8`) still sends plaintext JSON, so a cross-tenant read on it is readable evidence and confirms. Clean twins: the
 * same mislabeled app with an owner check, and the vulnerable app under a coding nobody can undo, never confirm.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-41d7c09be5' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-c2f85a603e' },
]

/**
 * Private notes, each listed to its author only; every read carries `contentEncoding`, and `GET /api/notes/{id}` checks the
 * owner only when `ownerChecked`.
 */
function notesApp(ownerChecked: boolean, contentEncoding: string | null) {
  const notes = new Map<string, { id: string; note: string; owner: string }>()
  let nextId = 700
  const headers: Record<string, string> =
    contentEncoding === null ? {} : { 'content-encoding': contentEncoding }
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/notes' && method === 'POST') {
      const row = { id: String(++nextId), note: String(json['note']), owner: actor }
      notes.set(row.id, row)
      return [201, row]
    }
    if (url.pathname === '/api/notes')
      return [200, [...notes.values()].filter(n => n.owner === actor), headers]
    const row = notes.get(url.pathname.split('/')[3] ?? '')
    return row && (!ownerChecked || row.owner === actor)
      ? [200, row, headers]
      : [404, { error: 'not_found' }, headers]
  }
}

const SCRIPT = `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('owner', { method: 'POST', url: '/api/notes', json: { note: canary } })
  const { id } = await created.json()
  const read = who => kovo.http(who, { method: 'GET', url: '/api/notes/' + id })
  await kovo.prove({ setup: created, before: await read('owner'), probe: () => read('peer'), after: () => read('owner') })
`

async function prove(t: TestContext, ownerChecked: boolean, contentEncoding: string | null) {
  const origin = await startJsonFixture(t, PERSONAS, notesApp(ownerChecked, contentEncoding))
  const { host, factLog } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT })
  const peerRead = factLog
    .orderedExchanges()
    .some(x => x.actor === 'peer' && x.pathAndQuery.startsWith('/api/notes/'))
  return { out, peerRead }
}

describe('a charset mislabeled as Content-Encoding', () => {
  for (const coding of [null, 'utf-8', 'UTF-8', 'iso-8859-1'])
    it(`TP twin: the unchecked cross-tenant read stays open (${coding ?? 'no header'})`, async t => {
      const { out } = await prove(t, false, coding)
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    })

  it('clean twin: the owner check denies the peer', async t => {
    const { out, peerRead } = await prove(t, true, 'utf-8')
    assert.equal(peerRead, true, 'the probe reached the wire')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
  })

  it('a coding nobody can undo is still never evidence', async t => {
    const { out, peerRead } = await prove(t, false, 'x-unknown')
    assert.equal(peerRead, true, 'the probe reached the wire')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})
