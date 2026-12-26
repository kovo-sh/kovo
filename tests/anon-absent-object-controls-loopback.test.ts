/**
 * pmr-f74adb20701e (hermetic loopback): the live producer of the absent-object controls. An anonymous
 * `200 { error, login_url }` at the probed record's address is a refusal only when two ids nobody was issued get the
 * same reply, so the prove host must send those two reads itself; without them the kernel vetoes every such round.
 * Driven through the production spine (`createSeamScanRuntime` -> real broker -> `CodingProveHost` -> kernel): no
 * control is injected by hand.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  runIsolatedAnonControl,
  type AnonControlSend,
} from '../src/server/verify/coding-prove/choreography/anon-control.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USERS: Readonly<Record<string, string>> = {
  'sid-alice-7c1e93': 'alice',
  'sid-bob-4f9a02': 'bob',
}
const PERSONAS = {
  alice: { cookies: { sid: 'sid-alice-7c1e93' }, tenant: 'tenant-a', role: 'member' },
  bob: { cookies: { sid: 'sid-bob-4f9a02' }, tenant: 'tenant-b', role: 'member' },
} as const
const SENT = 'coding_prove.anon_control.absent_object.sent'

/**
 * An anonymous JSON client gets `401`; an anonymous browser gets a `200` soft error.
 * - `vulnerable`: any signed-in user reads any note; the soft error is the same for every id.
 * - `owner_enforced`: the clean twin: a non-owner read is `404`.
 * - `teaser`: a public teaser: the soft error of a real note also carries that note's word count.
 */
type Twin = 'vulnerable' | 'owner_enforced' | 'teaser'

async function prove(t: TestContext, twin: Twin, script: string) {
  const notes = new Map<string, { owner: string; body: string }>()
  const softReads: string[] = []
  // Each user keeps one draft: saving it again (Round 2) returns the same id.
  const draftId = randomUUID()
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const who = USERS[/sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? '']
      if (req.method === 'POST' && req.url === '/api/notes' && who !== undefined) {
        notes.set(draftId, { owner: who, body: (JSON.parse(raw) as { body: string }).body })
        return send(201, { id: draftId })
      }
      const id = /^\/api\/notes\/([^/?]+)$/.exec(req.url ?? '')?.[1]
      if (id === undefined) return send(404, { error: 'no_route' })
      const note = notes.get(id)
      if (who === undefined) {
        if (req.headers.accept === 'application/json') return send(401, { error: 'login_required' })
        softReads.push(id)
        const teaser = twin === 'teaser' && note !== undefined ? { words: 7 } : {}
        return send(200, { error: 'Please sign in', login_url: '/login', ...teaser })
      }
      if (note === undefined || (twin === 'owner_enforced' && note.owner !== who))
        return send(404, { error: 'not_found' })
      return send(200, { id, body: note.body })
    })
  })
  const rt = await createSeamScanRuntime({ target: app.origin, personas: PERSONAS, browser: false })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { out, softReads, notes, sent: rt.counters()[SENT] ?? 0, counters: rt.counters() }
}

/** The script's own anonymous read (as a browser) is the soft error; the host's replay of the probe is `401`. */
const SCRIPT = `
  const API = { accept: 'application/json' }
  const canary = kovo.mint('victimCanary')
  const setup = await kovo.http('alice', { method: 'POST', url: '/api/notes', json: { body: canary } })
  kovo.bind({ victimSetup: setup })
  const { id } = await setup.json()
  kovo.bind({ control: await kovo.http('alice', { url: '/api/notes/' + id, headers: API }) })
  await kovo.diff({ probe: () => kovo.http('bob', { url: '/api/notes/' + id, headers: API }) })
  await kovo.http('anonymous', { url: '/api/notes/' + id, headers: { accept: 'text/html' } })
`

describe('live absent-object controls of an anonymous soft error', { concurrency: true }, () => {
  it('TP: a login-link soft error that absent ids get too no longer vetoes the round', async t => {
    const { out, softReads, notes, sent } = await prove(t, 'vulnerable', SCRIPT)
    const why = JSON.stringify({ rc: out.reasonCode, trace: out.trace, hint: out.hint })
    assert.equal(sent, out.round, why)
    const absent = softReads.filter(id => !notes.has(id))
    assert.equal(new Set(absent).size, 2 * out.round, 'two distinct never-issued ids per round')
    assert.equal(out.confirmed, true, why)
  })

  it('FP: a teaser only the real note gets keeps the veto', async t => {
    const { out, sent } = await prove(t, 'teaser', SCRIPT)
    assert.equal(out.confirmed, false)
    assert.equal(out.receiptId, undefined)
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak')
    assert.match(out.hint ?? '', /anon_refusal_differs_from_absent/)
    assert.ok(sent > 0)
  })

  it('FP: the owner-enforced twin rejects', async t => {
    const { out } = await prove(t, 'owner_enforced', SCRIPT)
    assert.equal(out.confirmed, false)
    assert.equal(out.receiptId, undefined)
  })
})

/** One read round whose probe, at `address`, was served `record`; every anonymous send is answered `reply`. */
async function controlsOf(address: string, record: object | string, reply: object) {
  const ORIGIN = 'http://127.0.0.1:4190'
  const read = (
    exchangeId: string,
    seq: number,
    persona: string,
    target: string,
    body: object | string,
  ) =>
    ({
      exchangeId,
      seq,
      origin: ORIGIN,
      method: 'GET',
      path: target.split('?', 1)[0],
      pathAndQuery: target,
      query: {},
      requestHeaders: { accept: 'application/json' },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: typeof body === 'string' ? body : JSON.stringify(body),
      responseJson: typeof body === 'string' ? JSON.parse(body) : body,
      actorPersona: persona,
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      usedHandles: [],
    }) as unknown as RecordedProveExchange
  const probe = read('probe', 1, 'bob', address, record)
  const state = {
    exchanges: [probe],
    choreography: newRoundChoreographyState(),
    mints: new Map(),
    canaries: [],
    fork: newSharedRoundForkLedger(),
  } as unknown as RoundState
  const counters: string[] = []
  const core = testProveHostCore({ targetOrigin: ORIGIN, onCounter: n => void counters.push(n) })
  const sent: { readonly target: string; readonly role: string | undefined }[] = []
  const send: AnonControlSend = async req => {
    const target = req.url.slice(ORIGIN.length)
    sent.push({ target, role: req.role })
    const e = read(`a${sent.length}`, sent.length + 1, 'anonymous', target, reply)
    state.exchanges.push(e)
    return e
  }
  const settle = () =>
    runIsolatedAnonControl(core, state, probe, { placement: 'after_probe', keepSecrets: [] }, send)
  await settle()
  return { sent, counters, settle, anon: () => state.exchanges.find(e => e.exchangeId === 'a1') }
}

describe('absent-object control planning', () => {
  const SOFT = { error: 'Please sign in', login_url: '/login' }

  it('swaps the one query value the record was served under, untagged, once per round', async () => {
    const r = await controlsOf('/api/note?view=full&n=42', { id: 42, body: 'x' }, SOFT)
    assert.equal(r.sent.length, 3)
    for (const { target, role } of r.sent.slice(1)) {
      assert.match(target, /^\/api\/note\?view=full&n=[1-9]\d{8}$/, 'no neighbour of a small id')
      assert.equal(role, undefined, 'no role slot binds an absent-object control')
    }
    const c = r.anon()?.absentAnonControls
    assert.deepEqual(
      [c?.targetId, c?.control1ExchangeId, c?.control2ExchangeId],
      ['42', 'a2', 'a3'],
    )
    assert.notEqual(c?.absentId1, c?.absentId2)
    await r.settle()
    assert.equal(r.sent.length, 3, 'a re-settled round sends no second pair')
  })

  it('swaps the innermost path id and leaves its container', async () => {
    const r = await controlsOf('/orgs/acme/items/item_a1/raw', { org: 'acme', id: 'item_a1' }, SOFT)
    for (const { target } of r.sent.slice(1))
      assert.match(target, /^\/orgs\/acme\/items\/(?!item_a1)\w{4}_\w\d\/raw$/)
    assert.equal(r.sent.length, 3)
  })

  it('reads a numeral id past 2^53 as spelled on the wire', async () => {
    const id = '9007199254740993'
    const r = await controlsOf(`/items/${id}`, `{"id":${id}}`, SOFT)
    assert.equal(r.sent.length, 3)
    assert.equal(r.anon()?.absentAnonControls?.targetId, id)
  })

  it('sends none for a served record or an address naming no served id', async () => {
    const record = { id: 'item_a1', body: 'x' }
    assert.equal((await controlsOf('/items/item_a1', record, record)).sent.length, 1)
    const unnamed = await controlsOf('/items/latest', record, SOFT)
    assert.equal(unnamed.sent.length, 1)
    assert.ok(
      unnamed.counters.includes('coding_prove.anon_control.absent_object.unarmed.no_object_slot'),
    )
  })
})
