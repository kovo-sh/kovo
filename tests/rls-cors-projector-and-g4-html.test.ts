/**
 * Rung 1 (<5s, $0), three host-side defects that refused or corrupted real evidence:
 *  - `field_scope_rls`: a `fieldPath` spelled from the response root (`data.doc.notes`) is read relative to the object's
 *    record; several records of that object fail closed, and an impossible pair of principals is named before the kernel;
 *  - `cors_credentialed_read`: a credentialed scripted control never displaces the host's anonymous one;
 *  - the G4 corpus: a text body is never sealed as parsed JSON, and a case's recorded canaries reach its capsule.
 *
 * The proving rounds run the real proof host, broker and kernel against a 127.0.0.1 target.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  G4FixtureError,
  g4SnapshotOf,
  loadG4Cases,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const OWNER = 'ada'
const PEER = 'bob'
const basic = (user: string) => `Basic ${Buffer.from(`${user}:qa-wire-pass`).toString('base64')}`

/** How the app wraps a doc; `notes` is null for a reader who may not see it. */
type Envelope = (doc: { id: string; notes: string | null }) => unknown
const enveloped: Envelope = doc => ({ data: { doc } })

/** What the one app does in the running round (the rounds run one after another). */
let envelope: Envelope = enveloped
let leaks = true
let visitors: string[] = []
const docs = new Map<string, { readonly owner: string; readonly notes: string }>()

/**
 * `GET /docs/:id` shows `notes` to the owner alone; `/docs/:id/activity` leaks them to every account (`leaks: false`: the
 * clean twin). `/account` is private to an account, and both echo any Origin with credentials. `visitors` lists the
 * round's anonymous requests.
 */
const server = createServer(async (req, res) => {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  const user = [OWNER, PEER].find(u => req.headers.authorization === basic(u)) ?? null
  if (user === null) visitors.push(`${req.method} ${req.url}`)
  const { origin } = req.headers
  const cors: Record<string, string> = origin
    ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' }
    : {}
  const json = (status: number, value: unknown): void =>
    void res
      .writeHead(status, { 'content-type': 'application/json', vary: 'Origin', ...cors })
      .end(JSON.stringify(value))
  if (user === null) return json(401, { error: 'unauthenticated' })
  if (req.url === '/account') return json(200, { email: `${user}.private@corp.test` })
  if (req.method === 'POST') {
    const id = `doc-${docs.size + 41}`
    docs.set(id, { owner: user, notes: JSON.parse(Buffer.concat(chunks).toString()).notes })
    return json(201, { id })
  }
  const [, , id = '', view] = (req.url ?? '').split('/')
  const doc = docs.get(id)
  if (doc === undefined) return json(404, { error: 'not_found' })
  if (view === 'activity') return json(200, { events: [{ text: leaks ? doc.notes : 'edited' }] })
  return json(200, envelope({ id, notes: doc.owner === user ? doc.notes : null }))
})

let rt: SeamScanRuntime
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const persona = (id: string) => ({
    headers: { authorization: basic(id) },
    tenant: 'tenant-a',
    role: 'member',
  })
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { [OWNER]: persona(OWNER), [PEER]: persona(PEER) },
  })
})
after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

interface FieldRound {
  readonly fieldPath?: string
  readonly envelope?: Envelope
  readonly leaks?: boolean
  readonly reader?: string
  readonly prober?: string
}

async function proveField(round: FieldRound) {
  const { fieldPath, reader = OWNER, prober = PEER } = round
  ;({ envelope = enveloped, leaks = true } = round)
  const claim = fieldPath === undefined ? '' : `, fieldPath: ${JSON.stringify(fieldPath)}`
  return rt.kernel.runProofScript({
    oracle: 'field_scope_rls',
    mode: 'differential_mask',
    script: `
      const [a, b] = [kovo.user('${reader}'), kovo.user('${prober}')]
      const made = await kovo.setup(() => kovo.user('${OWNER}').fetch('/docs', {
        method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
      const id = String((await made.json()).id), doc = '/docs/' + id
      await kovo.control('baseline', () => a.fetch(doc))
      await kovo.control('beforeRead', () => b.fetch(doc))
      await kovo.probe(() => b.fetch(doc + '/activity'), { params: { objectId: id${claim} } })
      await kovo.control('afterRead', () => b.fetch(doc))`,
  })
}

describe('field_scope_rls: fieldPath spelled from the response root', () => {
  const listed: Envelope = doc => ({ data: { docs: [{ id: 'doc-0', notes: 'x' }, doc] } })
  for (const { fieldPath, envelope } of [
    { fieldPath: 'data.doc.notes', envelope: enveloped },
    { fieldPath: 'data.docs.1.notes', envelope: listed },
  ])
    it(`${fieldPath}: the leak confirms and its clean twin rejects`, async () => {
      const leak = await proveField({ fieldPath, envelope })
      assert.equal(leak.confirmed, true, JSON.stringify(leak))
      const clean = await proveField({ fieldPath, envelope, leaks: false })
      assert.equal(clean.confirmed, false)
      assert.equal(clean.reasonCode, 'witness_no_canary', JSON.stringify(clean))
    })

  it('several records of the object fail closed; the relative path still names the field', async () => {
    const envelope: Envelope = doc => ({ data: { doc, recent: [doc] } })
    const rooted = await proveField({ fieldPath: 'data.doc.notes', envelope })
    assert.equal(rooted.confirmed, false)
    assert.equal(rooted.reasonCode, 'missing_field_scope_claim', JSON.stringify(rooted))
    assert.match(rooted.hint ?? '', /2 records of the baseline read carry objectId/)
    const relative = await proveField({ fieldPath: 'notes', envelope })
    assert.equal(relative.confirmed, true, JSON.stringify(relative))
  })

  it('a path below a root record is already relative, whatever nested record repeats its id', async () => {
    const envelope: Envelope = ({ id, notes }) => ({ id, body: { id, notes } })
    const out = await proveField({ fieldPath: 'body.notes', envelope })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('a path to another record is never moved onto the object', async () => {
    const envelope: Envelope = doc => ({ data: { doc, author: { id: 'u-7', notes: 'bio' } } })
    const out = await proveField({ fieldPath: 'data.author.notes', envelope })
    assert.equal(out.reasonCode, 'privileged_field_mismatch', JSON.stringify(out))
  })

  it('an omitted path is read below a primary id only, never below a key that merely holds the id', async () => {
    // `id` names the record in every other round; any spelling the kernel reads as a primary id does too.
    for (const key of ['Id', 'nodeId']) {
      const keyed: Envelope = ({ id, notes }) => ({ data: { doc: { [key]: id, notes } } })
      const byId = await proveField({ envelope: keyed })
      assert.equal(byId.confirmed, true, `${key}: ${JSON.stringify(byId)}`)
    }
    const envelope: Envelope = ({ id, notes }) => ({ parentRef: id, notes })
    const byRef = await proveField({ envelope })
    assert.equal(byRef.reasonCode, 'missing_field_scope_claim', JSON.stringify(byRef))
  })
})

describe('field_scope_rls: the two arms must be two signed-in personas', () => {
  for (const { name, round, code, hint } of [
    {
      name: 'one persona on both arms',
      round: { prober: OWNER },
      code: 'missing_victim_canary',
      hint: /both sent as "ada"/,
    },
    {
      name: 'an anonymous probe',
      round: { prober: 'anonymous' },
      code: 'principal_not_distinct',
      hint: /sent anonymously/,
    },
  ])
    it(`${name} is refused with what to send instead`, async () => {
      const out = await proveField({ fieldPath: 'notes', ...round })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      assert.match(out.hint ?? '', hint)
    })
})

describe('cors_credentialed_read: the host anonymous control', () => {
  const proveCors = async (control: string) => {
    visitors = []
    const out = await rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'cors_credentialed_read',
      script: `
        const canary = kovo.mint('corsCanaryOrigin')
        ${control}
        await kovo.probe(() => kovo.user('${OWNER}').fetch('/account', { headers: { Origin: canary } }))`,
    })
    return out
  }

  for (const { name, control } of [
    { name: 'no scripted control', control: '' },
    {
      name: 'a credentialed scripted control',
      control: `await kovo.control(() => kovo.user('${PEER}').fetch('/account'))`,
    },
    {
      name: 'an anonymous scripted control (adopted, never sent twice)',
      control: `await kovo.control(() => kovo.users.anon.fetch('/account'))`,
    },
    {
      name: 'a credentialed control beside an anonymous one',
      control: `await kovo.control('benignControl', () => kovo.user('${PEER}').fetch('/account'))
        await kovo.control(() => kovo.users.anon.fetch('/account'))`,
    },
  ])
    it(`${name}: one anonymous read is the control`, async () => {
      const out = await proveCors(control)
      // This seam binds no browser: every header, anonymity and private-data check passed, and the last gate is left.
      assert.equal(out.reasonCode, 'cors_browser_witness_missing', JSON.stringify(out))
      assert.deepEqual(visitors, ['GET /account'])
    })

  it('an anonymous control of another page gives way to the host control of the probed one', async () => {
    const out = await proveCors(`await kovo.control(() => kovo.users.anon.fetch('/other'))`)
    assert.equal(out.reasonCode, 'cors_browser_witness_missing', JSON.stringify(out))
  })
})

describe('G4 corpus capsules', () => {
  const HTML = '<!doctype html><h1>Invoice 7</h1>'
  const MINT = 'kovo_tc_5c8e2a9f4b7d1e3a6c'
  const doc = (canaries?: unknown) => ({
    ...{ app: 'app-a', expected: 'violation', archetype: 'unscoped_object_read' },
    ...{ contract: 'cross_principal', method: 'GET', pathTemplate: '/invoices/:id' },
    wireTruthTable: [
      {
        ...{ slot: 'setup', principal: 'ada', tenant: 't1', role: 'member', method: 'POST' },
        ...{ path: '/invoices', status: 201, body: { id: 7 }, requestBody: `{"memo":"${MINT}"}` },
      },
      {
        ...{ slot: 'probe', principal: 'bob', tenant: 't2', role: 'member' },
        ...{ path: '/invoices/7', status: 200, body: HTML },
      },
    ],
    ...(canaries === undefined ? {} : { canaries }),
  })
  /** One case through the corpus's own decoder. */
  const load = (t: TestContext, value: unknown): G4Case => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-g4-html-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    mkdirSync(join(root, 'cases'))
    writeFileSync(join(root, 'cases', 'item.json'), JSON.stringify(value))
    return loadG4Cases(root)[0]!
  }

  it('an HTML body stays text; a parsed body is sealed as JSON beside its text', t => {
    const [setup, probe] = g4SnapshotOf(load(t, doc())).facts
    assert.equal(probe!.responseBody, HTML)
    assert.equal(Object.hasOwn(probe!, 'responseJson'), false)
    assert.deepEqual(setup!.responseJson, { id: 7 })
    assert.equal(setup!.responseBody, '{"id":7}')
  })

  it('no case of the shipped corpus seals a text body as JSON', () => {
    const texts = loadG4Cases().flatMap(c =>
      g4SnapshotOf(c).facts.filter((_, i) => typeof c.wireTruthTable[i]!.body === 'string'),
    )
    assert.ok(texts.length > 0)
    for (const f of texts) assert.equal(Object.hasOwn(f, 'responseJson'), false, f.exchangeId)
  })

  it('a recorded canary is sealed with the owner and request that planted it; none is made up', t => {
    assert.deepEqual(g4SnapshotOf(load(t, doc())).canaries, [])
    const item = load(t, doc([{ value: MINT, purpose: 'victimCanary', row: 0 }]))
    assert.deepEqual(g4SnapshotOf(item).canaries, [
      {
        ...{ value: MINT, purpose: 'victimCanary', ownerPersona: 'ada', ownerTenant: 't1' },
        ...{ mintedInExchangeId: 'item.1', mintedSeq: 1 },
      },
    ])
  })

  it('a canary its row never sent, or of no row, is refused', t => {
    for (const row of [1, 9])
      assert.throws(
        () => load(t, doc([{ value: MINT, purpose: 'victimCanary', row }])),
        G4FixtureError,
      )
  })
})
