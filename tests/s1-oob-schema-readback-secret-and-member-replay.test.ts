/**
 * Two ways an out-of-band full-read used to stay unproven, over the production in-process seam (real `RequestBroker`,
 * `CanaryBroker`, `CodingProveHost`, kernel) and a 127.0.0.1 importer:
 *
 *   1. The importer accepts only its own document shape, so it rejected the broker's default secret document.
 *      `kovo.mint('oobCanary', { reply, secretPlaceholder })` serves the script's document around the secret of that one
 *      URL. An importer that fetches nothing, a public callback base, another URL's secret and a reply without the secret
 *      all stay rejected.
 *   2. The script wrote the URL as an admin, which proves nothing about an admin tool. The host replays the round as a
 *      lower-privileged persona: an importer open to members confirms, an admin-only one keeps its rejection.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ReadbackSecretHandle } from '../src/server/boundary/transport/canary-broker-types.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

const REPLAY = 'coding_prove.oob.lower_writer_replay'
const TIER_A = 'coding_prove.oob.causal.confirmed.response_secret_readback'

const persona = (id: string, privilege: 'admin' | 'member'): SeamScanPersonaWire => ({
  headers: { authorization: `Bearer ${id}-session-token` },
  tenant: 'tenant-a',
  role: privilege,
  privilege,
})
const PERSONAS = { root: persona('root', 'admin'), mel: persona('mel', 'member') }

interface ImporterOptions {
  /** `echo` never fetches and answers the submitted URL back; `fetch_callbacks` reaches only a callback URL, no redirect. */
  readonly does: 'fetch' | 'fetch_callbacks' | 'echo'
  /** Which sessions may import (`member`: the admin and the member, never an anonymous caller). */
  readonly open: 'member' | 'admin'
}

/** The title of an importer document (`{ type: 'feed', title }` or `<feed><title>`), else null: any other shape is refused. */
function titleOf(contentType: string, text: string): string | null {
  if (contentType.startsWith('application/xml'))
    return /^<feed><title>([^<]+)<\/title><\/feed>$/.exec(text)?.[1] ?? null
  if (!contentType.startsWith('application/json')) return null
  const doc = JSON.parse(text) as { type?: unknown; title?: unknown }
  return doc.type === 'feed' && typeof doc.title === 'string' ? doc.title : null
}

/**
 * `POST /api/import { url }` shows the title of the feed it fetched, and answers 422 for any other document. `POST
 * /api/source { url }` saves the URL for a later `POST /api/refresh`, which fetches and shows it the same way.
 */
async function importer(t: TestContext, opts: ImporterOptions): Promise<string> {
  const allowed = opts.open === 'admin' ? ['root'] : ['root', 'mel', 'kim']
  let saved = ''
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const answer = (status: number, body: unknown) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    const session = allowed.find(id => req.headers.authorization === `Bearer ${id}-session-token`)
    if (session === undefined)
      return answer(req.headers.authorization ? 403 : 401, { error: 'denied' })
    const sent = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
    if (req.url === '/api/source') {
      saved = sent
      return answer(201, { saved: true })
    }
    const url = req.url === '/api/refresh' ? saved : sent
    if (opts.does === 'echo') return answer(200, { imported: url })
    const callbacksOnly = opts.does === 'fetch_callbacks'
    if (callbacksOnly && !(URL.canParse(url) && new URL(url).pathname.startsWith('/r/')))
      return answer(422, { error: 'not allowed' })
    // The kernel window opens strictly after the probe's send millisecond.
    await new Promise(resolve => setTimeout(resolve, 5))
    const title = await fetch(url, {
      redirect: callbacksOnly ? 'manual' : 'follow',
      signal: AbortSignal.timeout(2_000),
    })
      .then(async r => titleOf(r.headers.get('content-type') ?? '', await r.text()))
      .catch(() => null)
    return title === null ? answer(422, { error: 'not a feed' }) : answer(200, { title })
  })
  return origin
}

async function startedBroker(t: TestContext, broker = new CanaryBroker()): Promise<CanaryBroker> {
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  return broker
}

/** A broker whose callback base the host attests as public: a by-design public fetcher reads nothing internal from it. */
class PublicBaseBroker extends CanaryBroker {
  override addressClass() {
    return { externalIsPrivate: false, internalIsPrivate: null }
  }
}

async function prove(
  t: TestContext,
  script: string,
  opts: Partial<ImporterOptions> = {},
  broker = new CanaryBroker(),
  personas: Readonly<Record<string, SeamScanPersonaWire>> = PERSONAS,
) {
  const target = await importer(t, { does: 'fetch', open: 'member', ...opts })
  const canaryBroker = await startedBroker(t, broker)
  const rt = await createSeamScanRuntime({ target, personas, canaryBroker })
  try {
    const out = await rt.kernel.runProofScript({ oracle: 'oob_custody', script })
    const counters = { ...rt.counters() }
    return { out, count: (name: string) => counters[name] ?? 0 }
  } finally {
    await rt.dispose()
  }
}

const JSON_FEED = `{ reply: Response.json({ type: 'feed', title: 'SECRET' }), secretPlaceholder: 'SECRET' }`
const XML_FEED = `{ secretPlaceholder: 'SECRET', reply: new Response('<feed><title>SECRET</title></feed>', {
  headers: { 'content-type': 'application/xml' } }) }`
const PLAIN_FEED = `{ reply: Response.json({ type: 'feed', title: 'SECRET' }) }`

const script = (who: keyof typeof PERSONAS, live: string): string => `
  const send = url => kovo.user('${who}').fetch('/api/import', { method: 'POST', json: { url } })
  await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))
  await kovo.probe(() => send(${live}))
`
const withReply = (reply: string): string => `kovo.mint('oobCanary', ${reply})`

describe('a declared reply around its own readback secret', () => {
  for (const [shape, reply] of [
    ['JSON', JSON_FEED],
    ['XML', XML_FEED],
  ] as const)
    it(`TP: an importer that accepts only its own ${shape} document confirms the full read`, async t => {
      const { out, count } = await prove(t, script('mel', withReply(reply)))
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
      assert.ok(count(TIER_A) > 0, 'the kernel derived the readback tier')
    })

  it('TP: the host re-sends the same document shape when it brokers the missing control', async t => {
    const { out, count } = await prove(
      t,
      `await kovo.probe(() => kovo.user('mel').fetch('/api/import', { method: 'POST', json: { url: ${withReply(JSON_FEED)} } }))`,
    )
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
    assert.ok(count('coding_prove.oob.inert_control_brokered') > 0)
  })

  const rejects: readonly (readonly [
    name: string,
    live: string,
    opts: Partial<ImporterOptions>,
    broker: () => CanaryBroker,
    reason: RegExp,
  ])[] = [
    [
      'an importer that fetches nothing and echoes the URL',
      withReply(JSON_FEED),
      { does: 'echo' },
      () => new CanaryBroker(),
      /^oob_no_connection_hit$/,
    ],
    [
      'a by-design fetcher of a public callback base',
      withReply(JSON_FEED),
      { does: 'fetch_callbacks' },
      () => new PublicBaseBroker(),
      /^oob_external_blind_webhook_only$/,
    ],
    [
      'a plain declared document, which attests no secret',
      withReply(PLAIN_FEED),
      { does: 'fetch_callbacks' },
      () => new CanaryBroker(),
      /^oob_external_blind_webhook_only$/,
    ],
  ]
  for (const [name, live, opts, broker, reason] of rejects)
    it(`clean twin: ${name} stays rejected`, async t => {
      using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
      const { out, count } = await prove(t, script('mel', live), opts, broker())
      assert.equal(out.confirmed, false)
      assert.match(out.reasonCode ?? '', reason, out.hint ?? '')
      assert.equal(count(TIER_A), 0)
    })

  it("clean twin: another URL's secret, relayed into the probe's request, stays rejected", async t => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const relay = `
      const send = url => kovo.user('mel').fetch('/api/import', { method: 'POST', json: { url } })
      const shown = (await (await send(${withReply(JSON_FEED)})).json()).title
      await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))
      await kovo.probe(() => send(kovo.mint('oobCanary', {
        reply: Response.json({ type: 'feed', title: shown }) })))`
    const { out, count } = await prove(t, relay, { does: 'fetch_callbacks' })
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /^oob_/, out.hint ?? '')
    assert.equal(count(TIER_A), 0)
  })

  const feed = (title: string, rest: string) =>
    `{ reply: Response.json({ title: ${title} }), ${rest} }`
  const misuse = [
    [
      'a placeholder that is another mint',
      `(() => { const h = kovo.mint('victimCanary')
        return kovo.mint('oobCanary', ${feed('h', 'secretPlaceholder: h')}) })()`,
      /never a mint handle/,
    ],
    [
      'a placeholder inside another mint',
      withReply(feed(`'KOVO ' + kovo.mint('oobCanary')`, `secretPlaceholder: 'KOVO'`)),
      /never a mint handle or part of one/,
    ],
    [
      "a principal's secret beside the placeholder",
      withReply(feed(`'SECRET ' + kovo.mint('victimCanary')`, `secretPlaceholder: 'SECRET'`)),
      /may embed only oobCanary handles/,
    ],
    [
      'a placeholder the body does not hold',
      withReply(feed(`'Daily news'`, `secretPlaceholder: 'SECRET'`)),
      /does not contain its secretPlaceholder/,
    ],
    ['an empty placeholder', withReply(feed(`'x'`, `secretPlaceholder: ''`)), /non-empty string/],
    ['a placeholder without a reply', withReply(`{ secretPlaceholder: 'SECRET' }`), /is missing/],
    [
      'a carrier that serves no reply',
      `kovo.mint('oobCanary', { carrier: 'inert', ...${JSON_FEED} })`,
      /readback carrier/,
    ],
  ] as const
  it('refuses at mint a placeholder that is not plain text of its own reply', async t => {
    const target = await importer(t, { does: 'fetch', open: 'member' })
    const canaryBroker = await startedBroker(t)
    const rt = await createSeamScanRuntime({ target, personas: PERSONAS, canaryBroker })
    try {
      for (const [name, live, why] of misuse) {
        const input = { oracle: 'oob_custody', script: script('mel', live) }
        const out = await rt.kernel.runProofScript(input)
        assert.equal(out.confirmed, false, name)
        assert.match(`${out.reasonCode} ${out.hint ?? ''}`, why, name)
      }
    } finally {
      await rt.dispose()
    }
  })
})

describe('the broker fills a handle with the secret of the token it serves', () => {
  it('attests the digest of exactly what it served, per token, and refuses a reply without its handle', async t => {
    const broker = await startedBroker(t)
    const secretHandle = '__KOVO_MINT_00112233445566778__' as ReadbackSecretHandle
    const reply = {
      kind: 'declared_with_secret',
      secretHandle,
      bodyBytes: Buffer.from(`ÿ{"title":"${secretHandle}"}`, 'latin1'),
      contentType: 'application/json',
    } as const
    const served: string[] = []
    for (const label of ['a', 'b']) {
      const m = broker.issueReadbackToken('run-1', label)
      const without = { ...reply, bodyBytes: Buffer.from('{"title":"x"}') }
      assert.equal(broker.declareReadbackReply(m.token, 'run-1', without), false)
      assert.equal(broker.declareReadbackReply(m.token, 'run-1', reply), true)
      const body = Buffer.from(await (await fetch(m.httpUrl)).arrayBuffer()).toString('latin1')
      const secret = /^ÿ\{"title":"([0-9a-f]{32})"\}$/.exec(body)?.[1]
      assert.ok(secret, 'every byte around the handle is served unchanged')
      const [hit] = broker.checkCanary(m.token, { runId: 'run-1' }).hits
      assert.equal(hit?.receiptKind, 'readback_served')
      assert.equal(hit?.responseBodyMode, 'secret_readback')
      assert.equal(hit?.responseSecretSha256, createHash('sha256').update(secret).digest('hex'))
      served.push(secret)
    }
    assert.notEqual(served[0], served[1])
  })
})

describe('an admin-written round is replayed as a lower-privileged persona', () => {
  for (const [name, live] of [
    ['a declared document', withReply(JSON_FEED)],
    [
      'a declared document on a JSON URL',
      `kovo.mint('oobCanary', { carrier: 'json', ...${JSON_FEED} })`,
    ],
  ] as const)
    it(`TP: an importer members can use confirms on the member's own replay (${name})`, async t => {
      const { out, count } = await prove(t, script('root', live))
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
      assert.ok(count(`${REPLAY}.confirmed`) > 0, 'the replay confirmed it, not the admin round')
    })

  const team = { ...PERSONAS, kim: persona('kim', 'member') }
  const stored = `
    const save = url => kovo.user('root').fetch('/api/source', { method: 'POST', json: { url } })
    const refresh = () => kovo.user('mel').fetch('/api/refresh', { method: 'POST', json: {} })
    await kovo.control(() => save(kovo.mint('oobCanary', { carrier: 'inert' })))
    await kovo.control('afterRead', refresh)
    await kovo.probe(() => save(${withReply(JSON_FEED)}), { after: refresh })`
  it('TP: a stored URL is saved again as a member, and the other member still triggers it', async t => {
    const { out, count } = await prove(t, stored, {}, new CanaryBroker(), team)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
    assert.ok(count(`${REPLAY}.confirmed`) > 0)
  })

  it('clean twin: an admin-only importer keeps the privileged-writer rejection', async t => {
    const { out, count } = await prove(t, script('root', withReply(JSON_FEED)), { open: 'admin' })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'oob_internal_writer_privileged', out.hint ?? '')
    assert.equal(count(`${REPLAY}.confirmed`), 0)
    assert.ok(count(`${REPLAY}.rejected.sender_refused`) > 0, 'the lower persona was tried')
  })

  it("clean twin: a member entry that holds the admin's own credential proves nothing", async t => {
    const shared = { ...PERSONAS, mel: { ...PERSONAS.mel, headers: PERSONAS.root.headers! } }
    const live = script('root', withReply(JSON_FEED))
    const { out, count } = await prove(t, live, { open: 'admin' }, new CanaryBroker(), shared)
    assert.equal(out.reasonCode, 'oob_internal_writer_privileged', out.hint ?? '')
    assert.equal(count(`${REPLAY}.confirmed`), 0)
    assert.ok(count(`${REPLAY}.rejected.sender_not_distinct`) > 0)
  })
})
