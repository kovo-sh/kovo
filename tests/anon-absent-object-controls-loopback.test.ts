/**
 * pmr-f74adb20701e (hermetic loopback): the live producer of the absent-object controls. An anonymous
 * `200 { error, login_url }` at the probed record's address is a refusal only when two ids nobody was issued get the
 * same reply, so the prove host must send those two reads itself; without them the kernel vetoes every such round.
 * Driven through the production spine (`createSeamScanRuntime` -> real broker -> `CodingProveHost` -> kernel): no
 * control is injected by hand.
 */
import { ok } from '../src/server/core/fx/result.ts'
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
import type { AnonControlPlacement } from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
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

async function prove(t: TestContext, twin: Twin, script: string, mode = 'read') {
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
      if (
        req.method === 'PATCH' &&
        note !== undefined &&
        (twin !== 'owner_enforced' || note.owner === who)
      )
        note.body = (JSON.parse(raw) as { body: string }).body
      if (note === undefined || (twin === 'owner_enforced' && note.owner !== who))
        return send(404, { error: 'not_found' })
      return send(200, { id, body: note.body })
    })
  })
  const rt = await createSeamScanRuntime({ target: app.origin, personas: PERSONAS, browser: false })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { out, softReads, notes, sent: rt.counters()[SENT] ?? 0, counters: rt.counters() }
}

/** The script's own anonymous read (as a browser) is the soft error; the host's replay of the probe is `401`. */
const SCRIPT = `
  const API = { accept: 'application/json' }
  const canary = kovo.mint('victimCanary')
  const setup = await kovo.setup(() => kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { body: canary } }))
  const { id } = await setup.json()
  await kovo.control(() => kovo.user('alice').fetch('/api/notes/' + id, { headers: API }))
  await kovo.probe(() => kovo.user('bob').fetch('/api/notes/' + id, { headers: API }))
  await kovo.users.anon.fetch('/api/notes/' + id, { headers: { accept: 'text/html' } })
`

/** The cross-tenant write twin: the same browser soft error, read after bob overwrote alice's note. */
const WRITE_SCRIPT = `
  const API = { accept: 'application/json' }
  const canary = kovo.mint('victimCanary')
  const mark = kovo.mint('mutationCanary')
  const setup = await kovo.setup(() => kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { body: canary } }))
  const { id } = await setup.json()
  const read = () => kovo.user('alice').fetch('/api/notes/' + id, { headers: API })
  await kovo.control(read)
  await kovo.probe(() => kovo.user('bob').fetch('/api/notes/' + id, { method: 'PATCH', headers: API, json: { body: mark } }),
    { observe: read })
  await kovo.users.anon.fetch('/api/notes/' + id, { headers: { accept: 'text/html' } })
`

describe('live absent-object controls of an anonymous soft error', { concurrency: true }, () => {
  it('TP: a login-link soft error that absent ids get too no longer vetoes the round', async t => {
    const { out, softReads, notes, sent } = await prove(t, 'vulnerable', SCRIPT)
    const why = JSON.stringify({ rc: out.reasonCode, trace: out.trace, hint: out.hint })
    assert.equal(sent, out.round, why)
    const absent = softReads.filter(id => !notes.has(id))
    assert.equal(new Set(absent).size, 2 * out.round, 'two distinct never-issued ids per round')
    assert.equal(out.reasonCode, 'effect_policy_open', why)
  })

  it('FP: a teaser only the real note gets keeps the veto', async t => {
    const { out, sent } = await prove(t, 'teaser', SCRIPT)
    assert.equal(out.confirmed, false)
    assert.equal(out.receiptId, undefined)
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.ok(sent > 0)
  })

  it('FP: the owner-enforced twin rejects', async t => {
    const { out } = await prove(t, 'owner_enforced', SCRIPT)
    assert.equal(out.confirmed, false)
    assert.equal(out.receiptId, undefined)
  })

  for (const twin of ['vulnerable', 'teaser', 'owner_enforced'] as const)
    it(`a cross-tenant write round sends the pair too and never confirms on it: ${twin}`, async t => {
      const { out, softReads, notes, sent } = await prove(t, twin, WRITE_SCRIPT, 'write')
      assert.equal(sent, out.round)
      const absent = softReads.filter(id => !notes.has(id))
      assert.equal(new Set(absent).size, 2 * out.round, 'two distinct never-issued ids per round')
      assert.equal(out.confirmed, false)
      assert.equal(out.receiptId, undefined)
    })
})

interface RoundShape {
  readonly placement: AnonControlPlacement
  readonly method: string
  /** Exchanges the round recorded before its probe was settled; each defaults to an anonymous `reply` at its address. */
  readonly earlier: readonly Partial<RecordedProveExchange>[]
}
const READ_ROUND: RoundShape = { placement: 'after_probe', method: 'GET', earlier: [] }

/** One round whose probe, at `address`, was served `record`; every anonymous send is answered `reply`. */
async function controlsOf(
  address: string,
  record: object | string,
  reply: object,
  { placement, method, earlier }: RoundShape = READ_ROUND,
) {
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
  const probe = { ...read('probe', 1, 'bob', address, record), method }
  const before = earlier.map((e, i) => ({
    ...read(`e${i}`, -1 - i, 'anonymous', address, reply),
    ...e,
  }))
  const state = {
    exchanges: [...before, probe],
    choreography: newRoundChoreographyState(),
    mints: new Map(),
    canaries: [],
    fork: newSharedRoundForkLedger(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
  } as unknown as RoundState
  const counters: string[] = []
  const core = testProveHostCore({ targetOrigin: ORIGIN, onCounter: n => void counters.push(n) })
  const sent: { readonly target: string; readonly role: string | undefined }[] = []
  const send: AnonControlSend = async req => {
    const target = req.url.slice(ORIGIN.length)
    sent.push({ target, role: req.role })
    const e = {
      ...read(`a${sent.length}`, sent.length + 1, 'anonymous', target, reply),
      method: req.method ?? 'GET',
    }
    state.exchanges.push(e)
    return ok(e)
  }
  const settle = () =>
    runIsolatedAnonControl(core, state, probe, { placement, keepSecrets: [] }, send)
  await settle()
  const byId = (id: string) => state.exchanges.find(e => e.exchangeId === id)
  return { sent, counters, settle, byId, anon: () => byId('a1') }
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

  for (const placement of ['any', 'after_probe', 'before_probe'] as const)
    for (const method of ['GET', 'DELETE'])
      it(`asks for two absent ids after a script soft error: ${placement} control of a ${method} probe`, async () => {
        const round = { placement, method, earlier: [{ seq: 0 }] }
        const r = await controlsOf('/items/item_a1', { id: 'item_a1' }, SOFT, round)
        const c = r.byId('e0')?.absentAnonControls
        assert.ok(c, 'the pair is recorded on the script read it belongs to')
        assert.equal(c.targetId, 'item_a1')
        assert.deepEqual(
          [c.control1ExchangeId, c.control2ExchangeId].map(id => r.byId(id)?.pathAndQuery),
          [`/items/${c.absentId1}`, `/items/${c.absentId2}`],
        )
      })

  // An id `x1` redraws to one of 225 letter-digit pairs, so a request that names them all leaves no absent id.
  const EVERY_DRAW = [...'abcdefghijklmnopqrstuvwxyz']
    .flatMap(l => [...'0123456789'].map(d => `${l}${d}`))
    .join('.')
  for (const [plane, over] of [
    ['address', { pathAndQuery: `/search?q=${EVERY_DRAW}` }],
    ['body', { requestBody: EVERY_DRAW }],
    ['header', { requestHeaders: { 'x-trace': EVERY_DRAW } }],
  ] as const)
    it(`draws no absent id a recorded request ${plane} already names`, async () => {
      const earlier = [
        { actorPersona: 'bob', ...over },
      ] as unknown as Partial<RecordedProveExchange>[]
      const r = await controlsOf('/items/x1', { id: 'x1' }, SOFT, { ...READ_ROUND, earlier })
      assert.equal(r.sent.length, 1, 'only the control itself')
      assert.ok(r.counters.includes('coding_prove.anon_control.absent_object.unarmed.no_absent_id'))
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
