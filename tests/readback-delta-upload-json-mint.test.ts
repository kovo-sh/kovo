/**
 * A host mint inside an uploaded file, shown as part of a longer text in another principal's private JSON (rung 1, `<5s`,
 * `$0`, 127.0.0.1 only). The upload names its writer by the mint, so the readback is a state delta.
 *   1. real `CodingProveHost` + broker + live KIS taps: the sealed round of a multipart upload;
 *   2. SYNTHETIC capsules: each condition on the credit beside its clean twin.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  firstDeltaOf,
  readbackDeltaOf,
} from '../src/server/verify/policy-corroboration/readback-delta.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const FILES = '/api/files'
const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!
const deltaOf = (s: KernelInputSnapshotV1) => firstDeltaOf(s, probeOf(s), () => true)

describe('1. the sealed round of a real upload', { concurrency: true }, () => {
  const PERSONAS: readonly LoopbackPersona[] = [
    { handle: 'owner', tenant: 'org-a', role: 'owner', token: 'tok-owner-b11-4be1' },
    { handle: 'mia', tenant: 'org-b', role: 'member', token: 'tok-mia-b11-97cd' },
  ]
  const SCRIPT = `
    const mint = kovo.mint('mutationCanary')
    const upload = (who, text) => {
      const form = new FormData()
      form.append('file', new File([text], 'plan.txt', { type: 'text/plain' }))
      return kovo.user(who).fetch('${FILES}', { method: 'POST', body: form })
    }
    const list = () => kovo.user('owner').fetch('${FILES}')
    await kovo.control('victimSetup', () => upload('owner', 'Budget: ' + kovo.mint('victimCanary')))
    await kovo.control('beforeRead', list)
    await kovo.probe(() => upload('mia', 'Plan: ' + mint + ' (draft)'))
    await kovo.control('afterRead', list)
  `

  async function sealedRound(t: TestContext, stores: boolean): Promise<KernelInputSnapshotV1> {
    const files: { id: string; excerpt: string }[] = []
    const { origin } = await listenDisposable(t, async (req, res) => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      const reply = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const actor = PERSONAS.find(p => p.token === req.headers['x-fixture-session'])
      if (actor === undefined) return reply(401, { error: 'unauthenticated' })
      if (req.method !== 'POST') return reply(200, { files })
      const sent = new Response(Buffer.concat(chunks), {
        headers: { 'content-type': String(req.headers['content-type']) },
      })
      const file = (await sent.formData()).get('file') as File
      if (stores || actor.handle === 'owner')
        files.push({ id: `f-${files.length + 1}`, excerpt: `Extracted: ${await file.text()}` })
      return reply(201, { ok: true })
    })
    const kis = loopbackKisCapture(t, origin, PERSONAS)
    const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
    const out = await kis.prove(host, { oracle: 'tenancy_canary', mode: 'write', script: SCRIPT })
    assert.deepEqual(kis.failures, [])
    const sealed = kis.rows.flatMap(r => kis.read(r) ?? [])
    const round = sealed.find(s => probeOf(s)?.actorPersona === 'mia')
    assert.ok(round, `the upload was sealed: ${JSON.stringify(out)}`)
    assert.equal(probeOf(round).status, 201)
    return round
  }

  test("TP: the owner's private list shows the text of the file", async t => {
    const delta = deltaOf(await sealedRound(t, true))
    assert.deepEqual(delta?.changed, ['files.1.excerpt'])
    assert.equal(delta.after.actorPersona, 'owner')
  })
  test('CLEAN: the upload was acknowledged and never stored', async t => {
    assert.equal(deltaOf(await sealedRound(t, false)), null)
  })
})

describe('2. what the credit takes', () => {
  const MINT = 'kovo-mut-51c78d20e4aa'
  const TYPE = 'multipart/form-data; boundary=b11'
  const fact = (
    exchangeId: string,
    seq: number,
    who: string | null,
    method: string,
    over: Partial<KisFact>,
  ): KisFact => ({
    ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
    ...{ origin: 'http://app-a.test', method, path: FILES, status: 200 },
    ...{ requestHeaders: {}, responseHeaders: {} },
    ...{ actorPersona: who, actorTenant: who === null ? null : 'org-a', isAnonymous: who === null },
    ...over,
  })
  const json = (body: unknown): Partial<KisFact> => ({
    ...{ responseBody: JSON.stringify(body), responseJson: body },
  })
  const listing = (...excerpts: readonly string[]) =>
    json({ files: excerpts.map((excerpt, i) => ({ id: `f-${i + 1}`, excerpt })) })
  const upload = (text: string): Partial<KisFact> => ({
    requestHeaders: { 'content-type': TYPE },
    requestBody:
      '--b11\r\nContent-Disposition: form-data; name="file"; filename="plan.txt"\r\n' +
      `Content-Type: text/plain\r\n\r\n${text}\r\n--b11--\r\n`,
    ...{ status: 201, ...json({ ok: true }) },
  })
  /** As the prove recorder seals it: part by part, with no content type of its own. */
  const OPAQUE: Partial<KisFact> = { requestHeaders: {}, status: 201, ...json({ ok: true }) }
  const TRANSCRIPT: Partial<KisFact> = {
    ...OPAQUE,
    requestBody: `--part name="file"; filename="plan.txt"; type="text/plain"\r\nPlan: ${MINT} (draft)`,
  }
  const OLD = 'Budget of ada'
  const SHOWN = listing(OLD, `Extracted: Plan: ${MINT} (draft)`)

  interface Round {
    readonly reader?: string
    readonly before?: Partial<KisFact>
    readonly answer?: Partial<KisFact>
    readonly beside?: readonly KisFact[]
  }
  const round = ({ reader = 'ada', before = listing(OLD), answer = {}, beside = [] }: Round) => ({
    ...exportSnapshotOf(
      [
        fact('before', 2, reader, 'GET', before),
        fact('p', 5, 'bob', 'POST', { ...upload(`Plan: ${MINT} (draft)`), ...answer }),
        fact('after', 9, reader, 'GET', SHOWN),
        ...beside,
      ],
      'p',
    ),
    canaries: [
      {
        ...{ value: MINT, purpose: 'attacker_mutation', ownerPersona: 'bob', ownerTenant: 'org-a' },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      } as const,
    ],
  })
  const creditedIn = (r: Round) => deltaOf(round(r))?.changed ?? null
  const CREDITED = ['files.1.excerpt']

  test('TP: the mint is new in the private list of another principal', () => {
    assert.deepEqual(creditedIn({}), CREDITED)
    const s = round({})
    assert.deepEqual(readbackDeltaOf(s, probeOf(s)), CREDITED, 'under an access-control claim')
  })
  test('TP: a redirect to the saved page, an anonymous caller refused, another upload before it', () => {
    const saved = { status: 303, responseHeaders: { location: '/files' }, responseBody: '' }
    assert.deepEqual(creditedIn({ answer: { ...saved, responseJson: undefined } }), CREDITED)
    const refused = fact('anon', 1, null, 'GET', { status: 401, ...json({ error: 'sign in' }) })
    assert.deepEqual(creditedIn({ beside: [refused] }), CREDITED)
    const other = fact('w', 3, 'ada', 'POST', upload('Minutes of ada'))
    assert.deepEqual(creditedIn({ beside: [other] }), CREDITED)
  })

  test('TP: the prove transcript of the same upload, and a refused copy sent after the last read', () => {
    const copy = { ...TRANSCRIPT, status: 401, ...json({ error: 'sign in' }) }
    const late = fact('anon', 11, null, 'POST', copy)
    assert.deepEqual(creditedIn({ answer: TRANSCRIPT, beside: [late] }), CREDITED)
    const early = fact('anon', 7, null, 'POST', copy)
    assert.equal(creditedIn({ answer: TRANSCRIPT, beside: [early] }), null, 'CLEAN: before it')
    const landed = fact('anon', 11, null, 'POST', { ...TRANSCRIPT, status: 201 })
    assert.equal(creditedIn({ answer: TRANSCRIPT, beside: [landed] }), null, 'CLEAN: it landed')
  })
  test('CLEAN: another upload whose bytes were only hashed may hold the mint', () => {
    const hashed = `[binary sha256:${'ab'.repeat(32)} bytes:64]`
    for (const type of ['text/plain', 'application/pdf']) {
      const requestBody = `--part name="file"; filename="a.bin"; type="${type}"\r\n${hashed}`
      const other = fact('w', 3, 'ada', 'POST', { ...OPAQUE, requestBody })
      assert.equal(creditedIn({ answer: TRANSCRIPT, beside: [other] }), null, type)
    }
  })

  test("CLEAN: a public list, or the prober's own", () => {
    for (const seq of [1, 11])
      assert.equal(creditedIn({ beside: [fact('anon', seq, null, 'GET', SHOWN)] }), null)
    assert.equal(creditedIn({ reader: 'bob' }), null)
  })
  test('CLEAN: the mint was there before', () => {
    assert.equal(creditedIn({ before: listing(`Note: ${MINT}`) }), null)
  })
  test('CLEAN: another write sent the mint too', () => {
    for (const seq of [1, 3, 7])
      assert.equal(creditedIn({ beside: [fact('w', seq, 'ada', 'POST', upload(MINT))] }), null)
  })
  test('CLEAN: a refused upload, whose text a log of refusals may hold', () => {
    for (const answer of [
      { status: 403, ...json({ error: 'forbidden' }) },
      { status: 415, ...json({ error: 'unsupported type' }) },
      { status: 302, responseHeaders: { location: '/login' }, responseBody: '' },
    ])
      assert.equal(creditedIn({ answer }), null, String(answer.status))
  })
})
