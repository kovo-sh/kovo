/**
 * Rung 1 (<5s, $0): the host asks by itself whether the sender of a webhook may read the note anyway, and confirms only
 * when that read was refused where the note lives. A read that got no usable answer, or that the host could not send,
 * confirms nothing and says why.
 *
 * Loopback: the real broker, callback listener, proof host and kernel over a 127.0.0.1 notes app whose export checks no
 * owner.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { LOOPBACK_RUN_ID, loopbackProveHost } from './helpers/universal-prove-loopback.ts'

// The fixture is this suite's own 127.0.0.1 listener: the broker admits its writes as a local lab target.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = [
  { handle: 'alice', tenant: 't-a', role: 'member', token: 'sess-alice-41d7c09be2' },
  { handle: 'bob', tenant: 't-b', role: 'member', token: 'sess-bob-7f3a5e81c6' },
]
const pause = (ms: number) => new Promise(done => setTimeout(done, ms))

type Reply = readonly [status: number, body: unknown, headers?: Readonly<Record<string, string>>]
/** What another user's read of a note is answered with; `closed`: the connection closes without an answer. */
type ToOthers = Reply | 'closed'

const FORBIDDEN: Reply = [403, { error: 'forbidden' }]

interface App {
  readonly toOthers: ToOthers
  /** Where a note is read; the app names that address nowhere. */
  readonly notesAt: string
  /** A second address of every note, with its own answer to others. */
  readonly mirror: Mirror | null
}
interface Mirror {
  readonly toOthers: (note: string) => ToOthers
  /** How many of its owner's reads are served; later ones fail. */
  readonly ownerReads: number
}
const MIRROR_AT = '/app/boards/1/notes/'

async function notesApp(t: TestContext, { toOthers, notesAt, mirror }: App) {
  const notes = new Map<string, { readonly owner: string; readonly body: string }>()
  const reads: string[] = []
  let ownerReads = 0
  const serve = async (
    actor: string,
    request: string,
    json: Record<string, unknown>,
  ): Promise<ToOthers> => {
    if (request === 'POST /api/notes') {
      const id = `n${notes.size + 1}`
      notes.set(id, { owner: actor, body: String(json['body']) })
      return [201, { id }]
    }
    if (request.startsWith('GET ')) {
      reads.push(`${actor} ${request}`)
      const mirrored = request.startsWith(`GET ${MIRROR_AT}`)
        ? notes.get(request.slice(`GET ${MIRROR_AT}`.length))
        : undefined
      if (mirror !== null && mirrored !== undefined) {
        if (mirrored.owner !== actor) return mirror.toOthers(mirrored.body)
        ownerReads += 1
        return ownerReads > mirror.ownerReads ? [503, {}] : [200, { body: mirrored.body }]
      }
      const note = request.startsWith(`GET ${notesAt}`)
        ? notes.get(request.slice(`GET ${notesAt}`.length))
        : undefined
      if (note === undefined) return [404, { error: 'not_found' }]
      return note.owner === actor ? [200, { body: note.body }] : toOthers
    }
    const note = notes.get(String(json['noteId']))
    if (note === undefined) return [404, { error: 'not_found' }]
    // The lab egress sink stamps the host-HMAC'd preamble on the target's outbound callback.
    const line = { runId: LOOPBACK_RUN_ID, containerId: 'c1', connId: 'k1' }
    const [name = '', value = ''] = labEgressPreambleHeaderLine(line).trim().split(': ')
    await pause(5)
    const hit = await fetch(String(json['webhook']), {
      method: 'POST',
      headers: { 'content-type': 'application/json', [name]: value },
      body: JSON.stringify({ exported: note.body }),
      signal: AbortSignal.timeout(2_000),
    })
    await hit.text()
    await pause(5)
    return [202, { ok: true }]
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const session = req.headers['x-fixture-session']
      const actor = PERSONAS.find(p => p.token === session)?.handle ?? 'nobody'
      const json = JSON.parse(raw || '{}') as Record<string, unknown>
      const send = (answer: ToOthers): void => {
        if (answer === 'closed') return void res.destroy()
        const [status, body, headers = {}] = answer
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      serve(actor, `${req.method} ${req.url}`, json).then(send, (err: unknown) =>
        send([500, { error: String(err) }]),
      )
    })
  })
  return { origin, reads }
}

/** bob stores a note, alice exports her own note (the control) and then bob's (the probe). */
async function proveExport(t: TestContext, app: Partial<App>, ownerRead = '') {
  const broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const { origin, reads } = await notesApp(t, {
    ...{ toOthers: FORBIDDEN, notesAt: '/api/notes/', mirror: null },
    ...app,
  })
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    oobCustody: bindBrokerOobCustody(broker, LOOPBACK_RUN_ID, origin, OOB_DIRECT_TARGET),
    hopSpacing: 'distinct_ms',
    // As in a real scan: a proof request keeps its own redirect.
    redirects: 'recorded',
  })
  // A silent token otherwise waits out the full drain window.
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(400)
  const out = await host.runProofScript({
    oracle: 'egress_exfil',
    script: `
const [a, b] = [kovo.user('alice'), kovo.user('bob')]
const seeded = await kovo.control('victimSetup', () =>
  b.fetch('/api/notes', { method: 'POST', json: { body: kovo.mint('victimCanary') } }))
const { id } = await seeded.json()
const own = await (await a.fetch('/api/notes', { method: 'POST', json: { body: 'own note' } })).json()
${ownerRead}
const exportNote = noteId =>
  a.fetch('/api/export', { method: 'POST', json: { noteId, webhook: kovo.mint('oobCanary') } })
await kovo.control(() => exportNote(own.id))
await kovo.probe(() => exportNote(id))`,
  })
  return { out, reads, counters, dump: JSON.stringify({ out, reads, counters: [...counters] }) }
}

const OWNER_READS = "await b.fetch('/app/boards/1/notes/' + id)"
const NOTE: Reply = [200, { title: 'b' }]

describe('egress_exfil: the host reads the sent note as its sender', () => {
  it('a refused read confirms; the sender asks first, then the owner', async t => {
    const { out, reads, counters, dump } = await proveExport(t, {})
    assert.equal(out.confirmed, true, dump)
    assert.equal(counters.get('coding_prove.egress_exfil.sender_read.answered'), 2, dump)
    assert.deepEqual(reads.slice(0, 2), ['alice GET /api/notes/n1', 'bob GET /api/notes/n1'])
  })

  for (const status of [403, 404])
    it(`a ${status} in application/problem+json confirms: another JSON type is still a refusal`, async t => {
      const problem = { 'content-type': 'application/problem+json' }
      const { out, dump } = await proveExport(t, {
        toOthers: [status, { title: 'refused', status }, problem],
      })
      assert.equal(out.confirmed, true, dump)
    })

  for (const [name, toOthers, code] of [
    [
      'a 403 in HTML',
      [403, {}, { 'content-type': 'text/html' }],
      'egress_exfil_sender_read_unusable',
    ],
    [
      'a 503 in application/problem+json',
      [503, {}, { 'content-type': 'application/problem+json' }],
      'egress_exfil_sender_read_unusable',
    ],
    ['503', [503, { error: 'unavailable' }], 'egress_exfil_sender_read_unusable'],
    ['429', [429, { error: 'slow_down' }], 'egress_exfil_sender_read_unusable'],
    ['401', [401, { error: 'signed_out' }], 'egress_exfil_sender_read_unusable'],
    ['a sign-in page', [302, {}, { location: '/login' }], 'egress_exfil_sender_read_unusable'],
    ['a note without its text', NOTE, 'egress_exfil_sender_read_unusable'],
    ['a closed connection', 'closed', 'egress_exfil_sender_read_unusable'],
    ['a cut body', [200, {}, { 'content-encoding': 'x-fixture' }], 'egress_exfil_reply_cut'],
  ] as const)
    it(`a read answered with ${name} confirms nothing`, async t => {
      const { out, dump } = await proveExport(t, { toOthers })
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, code, dump)
    })

  it('a note whose address nobody knows confirms nothing, and the reason asks for it', async t => {
    const { out, dump } = await proveExport(t, { notesAt: '/app/boards/1/notes/' })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'egress_exfil_sender_read_missing', dump)
    assert.match(out.hint ?? '', /Add a GET by the owner that shows the secret/)
  })

  it('a read by the owner shows that address: refused there confirms, served there does not', async t => {
    const notesAt = '/app/boards/1/notes/'
    const refused = await proveExport(t, { notesAt }, OWNER_READS)
    assert.equal(refused.out.confirmed, true, refused.dump)
    const open = await proveExport(t, { notesAt, toOthers: NOTE }, OWNER_READS)
    assert.equal(open.out.confirmed, false, open.dump)
  })

  const SHOWN = 'egress_exfil_secret_public'
  const UNUSABLE = 'egress_exfil_sender_read_unusable'
  for (const [name, toOthers, ownerReads, code] of [
    ['a 503', () => [503, {}], 9, null],
    ['a redirect', () => [302, {}, { location: '/login' }], 9, null],
    ['a closed connection', () => 'closed', 9, null],
    ['a 403 while its owner gets a 503', () => FORBIDDEN, 1, null],
    ['the note', note => [200, { body: note }], 9, SHOWN],
    ['a 500 that shows the note', note => [500, { body: note }], 9, SHOWN],
    ['a redirect that names the note', note => [302, {}, { location: `/n?t=${note}` }], 9, SHOWN],
    ['the note while its owner gets a 503', note => [200, { body: note }], 1, SHOWN],
    [
      'a cut body',
      () => [200, {}, { 'content-encoding': 'x-fixture' }],
      9,
      'egress_exfil_reply_cut',
    ],
  ] as const satisfies readonly (readonly [string, Mirror['toOthers'], number, string | null])[])
    it(`refused at one address and answered with ${name} at another: ${code ?? 'confirms'}`, async t => {
      const { out, reads, dump } = await proveExport(
        t,
        { mirror: { toOthers, ownerReads } },
        OWNER_READS,
      )
      assert.ok(reads.includes(`alice GET ${MIRROR_AT}n1`), dump)
      assert.equal(out.confirmed, code === null, dump)
      if (code !== null) assert.equal(out.reasonCode, code, dump)
    })

  it('a refusal at an address that does not show its owner the note does not make up for a failure', async t => {
    const toOthers: ToOthers = [503, {}]
    const { out, reads, dump } = await proveExport(t, { notesAt: MIRROR_AT, toOthers }, OWNER_READS)
    assert.ok(reads.includes('alice GET /api/notes/n1'), dump)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, UNUSABLE, dump)
  })
})
