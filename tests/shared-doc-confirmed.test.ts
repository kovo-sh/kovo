/**
 * recall-c28b099e79 (Rung 1, real loopback, real prove host, real kernel): a document shared with a viewer of another
 * tenant answers byte for byte as an unchecked route does, and a third tenant's `403` tells the two apart for nobody. So a
 * canary-less read never confirms at Tier 1, whatever the app answered the viewer before the owner's write (it may save and
 * share at once) or after it (a share may take effect late): shared or leaked, it stays an open policy
 * (`effect_policy_open`) the Tier 2 review decides. The host reads the prober's own parent listing first, and where it
 * leaves that listing unread the review is told so.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, before, describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { bindSensitiveDisclosureSpec } from '../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  decodeKisUnfetchedListing,
  withUnfetchedListing,
} from '../src/server/verify/replay/kis-unfetched-listing-codec.ts'
import { createdRecordDisclosure, SECRET as PLANTED } from './helpers/fn6-k5-rounds.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VIEWER_MAIL = 'viewer@tenant-b.test'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5b1c7e93d2' },
  { handle: 'viewer', tenant: 'tenant-b', role: 'member', token: 'viewer-session-8e04a2f61c' },
  { handle: 'outsider', tenant: 'tenant-c', role: 'member', token: 'outsider-session-1f6d3b8a07' },
]

interface App {
  /** Access is checked, and a share grants it; else the route forgets the viewer's tenant alone. */
  readonly isShared: boolean
  /** The path the documents live under. */
  readonly base: string
  /** What every listing and document answer states beside the data. */
  readonly stamp: Readonly<Record<string, string>>
}
const V1: App = { isShared: true, base: '/api/v1/docs', stamp: { apiVersion: 'v1' } }
const EXISTING = 'doc-7c1e90ab42'
const MINT = "kovo.mint('mutationCanary', { format: 'slug' })"

const docsApp = ({ isShared, base, stamp }: App, wire: string[]) => {
  const docs = new Map([
    [EXISTING, { memo: 'plan', readers: new Set(['owner', ...(isShared ? ['viewer'] : [])]) }],
  ])
  return ({ actor, method, url, json }: Parameters<Parameters<typeof startJsonFixture>[2]>[0]) => {
    wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}`)
    if (actor === null) return [401, { error: 'login' }] as const
    const mayRead = (readers: ReadonlySet<string>) =>
      readers.has(actor) || (!isShared && actor === 'viewer')
    if (url.pathname === '/api/whoami') return [200, { apiVersion: 'v1' }] as const
    if (url.pathname === base && method === 'POST') {
      const id = `doc-${'9f3c1a7e5b'.slice(docs.size)}d0`
      docs.set(id, { memo: String(json['memo']), readers: new Set([actor]) })
      return [201, { id, ...stamp }] as const
    }
    if (url.pathname === base) {
      const listed = [...docs].filter(([, d]) => d.readers.has(actor))
      return [200, { docs: listed.map(([id]) => ({ id })), ...stamp }] as const
    }
    const [id = '', action] = url.pathname.slice(base.length + 1).split('/')
    const doc = docs.get(id)
    if (doc === undefined) return [404, { error: 'none' }] as const
    if (action === 'shares') {
      if (json['email'] === VIEWER_MAIL) doc.readers.add('viewer')
      return [201, { ok: true }] as const
    }
    if (!mayRead(doc.readers)) return [403, { error: 'denied' }] as const
    if (method === 'PATCH') doc.memo = String(json['memo'])
    return [200, { id, memo: doc.memo, ...stamp }] as const
  }
}

/** The owner creates the document, perhaps shares it, and the viewer reads it. */
const createdScript = (base: string, share: boolean): string => `
await kovo.user('viewer').fetch('/api/whoami')
const made = await kovo.user('owner').fetch('${base}', { method: 'POST', json: { memo: ${MINT} } })
const { id } = await made.json()
${share ? `await kovo.user('owner').fetch('${base}/' + id + '/shares', { method: 'POST', json: { email: '${VIEWER_MAIL}' } })` : ''}
await kovo.probe(async () => kovo.user('viewer').fetch('${base}/' + id))
`
/** The viewer already reads the document before the owner writes into it. */
const existingScript = (base: string): string => `
const read = () => kovo.user('viewer').fetch('${base}/${EXISTING}')
await read()
await kovo.user('owner').fetch('${base}/${EXISTING}', { method: 'PATCH', json: { memo: ${MINT} } })
await kovo.probe(read)
`

type Input = Partial<Parameters<ReturnType<typeof loopbackKisCapture>['prove']>[1]>

async function prove(t: TestContext, app: App, script: string, input: Input = {}) {
  const wire: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, docsApp(app, wire))
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, { oracle: 'cross_tenant_read', script, ...input })
  const arms = [...counters.keys()].filter(k => k.startsWith('coding_prove.prober_listing.'))
  const snapshots = kis.rows.map(row => kis.read(row)!)
  const files = snapshots.map(snapshot =>
    projectDefenseCaseFile(
      defenseCaseDocOf({
        lead: { method: 'GET', pathTemplate: `${app.base}/:id` },
        snapshot,
        secrets: [],
        draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
        observedDenials: [],
      }),
    ),
  )
  assert.deepEqual(kis.failures, [])
  assert.ok(files.length > 0)
  return { out, arms, wire, files, dump: JSON.stringify({ out, arms, wire }, null, 1) }
}

const SKIPPED = /^Parent collection listing GET (\S+) was not fetched by the host \(skipped: /m

describe('a canary-less cross-tenant read nobody was refused never confirms', () => {
  const cases: readonly (readonly [string, boolean, string])[] = [
    ['shared by email in the round', true, createdScript(V1.base, true)],
    ['shared before the round', true, existingScript(V1.base)],
    ['a bare leak of a created document', false, createdScript(V1.base, false)],
    ['a bare leak of an existing document', false, existingScript(V1.base)],
  ]
  for (const [name, isShared, script] of cases)
    it(`${name}: an open policy, with the prober's own listing read`, async t => {
      const r = await prove(t, { ...V1, isShared }, script)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
      assert.deepEqual(r.arms, ['coding_prove.prober_listing.replayed'], r.dump)
      assert.ok(r.wire.includes('viewer GET /api/v1/docs'), r.dump)
      for (const file of r.files) assert.doesNotMatch(file, SKIPPED)
    })
})

/** The same claim with its arms named by the script, as the `sensitive_disclosure` oracle takes it. */
const namedArms = (mint: string): string => `
const read = () => kovo.user('viewer').fetch('${V1.base}/${EXISTING}')
await kovo.control('lowBefore', read)
await kovo.control('plant', () => kovo.user('owner').fetch('${V1.base}/${EXISTING}', { method: 'PATCH', json: { memo: ${mint} } }))
await kovo.control('exposure', read)
`

describe('the sensitive_disclosure route is no way round that standing', () => {
  const mints = [
    MINT,
    "kovo.mint('victimCanary')",
    "kovo.mint('mutationCanary')",
    "kovo.mint('victimCanary', { format: 'email' })",
    "kovo.mint('mutationCanary', { format: 'url' })",
  ]
  const cases = mints.flatMap(mint => [true, false].map(isShared => ({ mint, isShared })))
  for (const { mint, isShared } of cases)
    it(`${isShared ? 'shared' : 'leaked'}, ${mint}: an open policy`, async t => {
      const input = {
        oracle: 'sensitive_disclosure',
        mode: 'secret_mint',
        args: { fieldPath: '/memo' },
      }
      const r = await prove(t, { ...V1, isShared }, namedArms(mint), input)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
      assert.deepEqual(r.arms, ['coding_prove.prober_listing.replayed'], r.dump)
    })
})

/**
 * Access is checked, and the owner's write names its readers by number. The share takes effect late (a queue, a cached
 * ACL, a lagging replica): the viewer's first read after the write is still refused, and its next one is served.
 */
const lateShareApp = (readerId: number | string) => {
  const docs = new Map([[EXISTING, { memo: 'plan', access: 'shared' }]])
  return ({ actor, method, url, json }: Parameters<Parameters<typeof startJsonFixture>[2]>[0]) => {
    if (actor === null) return [401, { error: 'login' }] as const
    if (url.pathname === V1.base && method === 'GET') return [200, { docs: [] }] as const
    if (method !== 'GET' && actor !== 'owner') return [403, { error: 'denied' }] as const
    const sent = url.pathname.slice(V1.base.length + 1)
    const id = method === 'POST' ? `doc-${randomUUID()}` : sent
    if (method !== 'GET') {
      const isNamed = (json['readers'] as readonly unknown[]).includes(readerId)
      docs.set(id, { memo: String(json['memo']), access: isNamed ? 'pending' : 'private' })
      return [method === 'POST' ? 201 : 200, { id }] as const
    }
    const doc = docs.get(id)
    if (doc === undefined) return [404, { error: 'none' }] as const
    if (actor === 'owner' || (actor === 'viewer' && doc.access === 'shared'))
      return [200, { id, memo: doc.memo }] as const
    if (actor === 'viewer' && doc.access === 'pending') doc.access = 'shared'
    return [403, { error: 'denied' }] as const
  }
}

describe('clean twin: a share that takes effect after the viewer was refused once never confirms', () => {
  const scripts = {
    'the write creates the document': (readers: string) => `
const made = await kovo.control('plant', () => kovo.user('owner').fetch('${V1.base}', { method: 'POST', json: { memo: ${MINT}, readers: ${readers} } }))
const { id } = await made.json()
const read = () => kovo.user('viewer').fetch('${V1.base}/' + id)
`,
    'the viewer read the document before the write': (readers: string) => `
const read = () => kovo.user('viewer').fetch('${V1.base}/${EXISTING}')
await kovo.control('lowBefore', read)
await kovo.control('plant', () => kovo.user('owner').fetch('${V1.base}/${EXISTING}', { method: 'PATCH', json: { memo: ${MINT}, readers: ${readers} } }))
`,
  }
  const disclosure = { mode: 'secret_mint', args: { fieldPath: '/memo' } } as const
  const claims = [
    { oracle: 'cross_tenant_read' },
    { oracle: 'universal', args: { fieldPath: '/memo' } },
    { oracle: 'sensitive_disclosure', ...disclosure },
  ] as const
  for (const [name, before] of Object.entries(scripts))
    for (const claim of claims)
      for (const readerId of [7, 'b7c1d0e2-5a3f-4b96-8d71-20f4c6e9a8b3']) {
        // The disclosure route takes the baseline its script names, and a created document has none.
        if (
          claim.oracle === 'sensitive_disclosure' &&
          before === scripts['the write creates the document']
        )
          continue
        it(`${name}, ${claim.oracle}, a ${typeof readerId} reader id: an open policy`, async t => {
          const seen: string[] = []
          const app = lateShareApp(readerId)
          const origin = await startJsonFixture(t, PERSONAS, req => {
            const reply = app(req)
            if (req.actor === 'viewer' && req.url.pathname !== V1.base) seen.push(String(reply[0]))
            return reply
          })
          const kis = loopbackKisCapture(t, origin, PERSONAS)
          const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
          const last =
            claim.oracle === 'sensitive_disclosure' ? "control('exposure', read)" : 'probe(read)'
          const text = `${before(JSON.stringify([readerId]))}await read()\nawait kovo.${last}`
          const out = await kis.prove(host, { ...claim, script: text })
          assert.match(seen.join(), /403,200/, 'the viewer is refused once, then served')
          assert.equal(out.confirmed, false, JSON.stringify(out))
          assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
        })
      }
})

describe('the parent listing the host leaves unread', () => {
  const ACME: App = { isShared: false, base: '/api/acme/docs', stamp: { workspace: 'acme' } }

  it("a path in the owner's own scope is skipped, and every case file says so", async t => {
    const r = await prove(t, ACME, createdScript(ACME.base, false))
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    assert.deepEqual(r.arms, ['coding_prove.prober_listing.skipped.victim_scope'], r.dump)
    assert.ok(!r.wire.includes(`viewer GET ${ACME.base}`), r.dump)
    for (const file of r.files) assert.equal(SKIPPED.exec(file)?.[1], ACME.base)
  })

  it('a capsule that names another exchange or reason is refused, and none leaves it as it was', () => {
    const claims = { probe: 'x2' }
    const sealed = { probe: 'x2', reason: 'owner_scoped_path' } as const
    const capsule = { claims }
    assert.equal(withUnfetchedListing(capsule, {}), capsule)
    assert.deepEqual(withUnfetchedListing(capsule, { unfetchedListing: sealed }), {
      claims,
      unfetchedListing: sealed,
    })
    for (const unfetchedListing of [
      { ...sealed, probe: 'x1' },
      { ...sealed, reason: 'other' },
      { ...sealed, extra: 1 },
      null,
    ])
      assert.equal(decodeKisUnfetchedListing({ claims, unfetchedListing }).kind, 'malformed')
  })
})

describe('a refused viewer the owner then names in the planting write', () => {
  const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
  const mint: HostDeltaMint = {
    ...{ kind: 'string', mintId: 'h-secret', alphabet: '0123456789abcdef' },
    ...{ length: SECRET.length, value: SECRET },
  }
  const ORIGIN = 'https://app-a.example'
  const DOC = '/api/docs/d-1'
  const hop = (seq: number, who: string, status: number, body?: object) => {
    const pathAndQuery = DOC
    const sent = body === undefined ? undefined : JSON.stringify(body)
    const actorTenant = PERSONAS.find(p => p.handle === who)?.tenant ?? null
    return {
      ...{ exchangeId: `x${seq}`, seq, origin: ORIGIN, method: body ? 'PATCH' : 'GET' },
      ...{ path: DOC, pathAndQuery, query: {}, requestHeaders: {}, responseHeaders: {} },
      ...{ requestBody: sent, requestJson: body, status, responseBody: '{}', responseJson: {} },
      ...{ actorPersona: who, actorTenant, actorRole: null, usedHandles: [] },
      credentialFingerprint: actorTenant === null ? null : `fp-${who}`,
    } as unknown as RecordedProveExchange
  }

  /** What the binding makes of a round whose planting write also sends `extra`, with the viewer's mail attested. */
  async function bound(extra: object) {
    const factLog = new HostFactLog()
    bindProberIdentityPort(factLog, new Map([['viewer', [VIEWER_MAIL]]]))
    const base = testProveHostCore({
      personas: [...PERSONAS.map(p => p.handle), 'anonymous'].map(id => ({
        ...{ id, role: null, authenticated: id !== 'anonymous', routingHeaders: {} },
        tenant: PERSONAS.find(p => p.handle === id)?.tenant ?? null,
      })),
    })
    const core = { ...base, evidence: { kind: 'recorded', factLog } } as unknown as typeof base
    const exchanges = [
      hop(1, 'viewer', 403),
      hop(2, 'owner', 200, { memo: SECRET, ...extra }),
      hop(3, 'outsider', 403),
      hop(4, 'viewer', 200),
      hop(5, 'anonymous', 401),
    ]
    const state = { exchanges, canaries: [], ...newRoundExecLedgers() } as unknown as RoundState
    state.deltaMints.set(mint.mintId, mint)
    return bindSensitiveDisclosureSpec(core, state, {
      ...{ mode: 'secret_mint', plant: 'x2', exposure: 'x4', fieldPath: ['memo'] },
      viewerBaseline: { kind: 'observed', arm: 'x1' },
      withheldPair: { kind: 'untagged' },
    })
  }

  it('the write may be the grant, so the claim stays unarmed', async () => {
    assert.deepEqual(await bound({ sharedWith: VIEWER_MAIL.toUpperCase() }), {
      kind: 'unarmed',
      reason: { kind: 'viewer_named_in_foreign_write' },
    })
  })

  it('TP twin: a write that names somebody else still binds, and carries the attested identity', async () => {
    const r = await bound({ sharedWith: 'else@tenant-d.test' })
    assert.ok(r.kind === 'bound')
    assert.deepEqual(r.binding.proberIdentity, {
      ...{ kind: 'attested', persona: 'viewer' },
      identities: new Set([VIEWER_MAIL]),
    })
  })
})

/**
 * The live run (`createSeamScanRuntimeOnHost`: the production seam, its vault and fact log). Whether the viewer was refused
 * before the owner's write (which may itself share), after it (a share may take effect late) or never, the round stays an
 * open policy.
 */
describe('a live run leaves a cross-tenant read of a planted secret to Tier 2', () => {
  let host: SeamScanSharedHost
  before(async () => {
    host = await createSeamScanSharedHost()
  })
  after(() => host.dispose())

  /** The viewer's sign-in address: the vault holds it, and no answer of the app to the viewer ever shows it. */
  const ADDRESS = 'bea.lind@tenant-b.test'
  interface Build {
    /** Who may read: the owner and its readers, everybody signed in once a document is edited, or the viewer always. */
    readonly access: 'checked' | 'forgets_access_after_an_edit' | 'forgets_the_viewer'
    /** The viewer's first read after an edit is refused (its access is worked out anew). */
    readonly refusesOnceAfterEdit: boolean
    /** The answer of an edit names the readers. */
    readonly namesReaders: boolean
  }
  const CHECKED: Build = { access: 'checked', refusesOnceAfterEdit: false, namesReaders: true }

  /** Documents only their owner reads, until a share (of the viewer, or of a team the viewer is in) names a reader. */
  const teamDocsApp = (build: Build, wire: string[]) => {
    const docs = new Map<
      string,
      { memo: string; isShared: boolean; isEdited: boolean; isRefusalDue: boolean }
    >()
    return ({
      actor,
      method,
      url,
      json,
    }: Parameters<Parameters<typeof startJsonFixture>[2]>[0]) => {
      wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}`)
      if (actor === null) return [401, { error: 'login' }] as const
      if (url.pathname === V1.base && method === 'POST') {
        const id = `doc-${randomUUID()}`
        docs.set(id, { memo: 'plan', isShared: false, isEdited: false, isRefusalDue: false })
        return [201, { id }] as const
      }
      const [id = '', action] = url.pathname.slice(V1.base.length + 1).split('/')
      const doc = docs.get(id)
      if (doc === undefined) return [404, { error: 'none' }] as const
      const isOpen =
        build.access === 'forgets_the_viewer' ||
        (build.access === 'forgets_access_after_an_edit' && doc.isEdited)
      const mayRead = actor === 'owner' || (actor === 'viewer' && (doc.isShared || isOpen))
      const isRefused = actor === 'viewer' && doc.isRefusalDue
      if (isRefused) doc.isRefusalDue = false
      if (!mayRead || isRefused) return [403, { error: 'denied' }] as const
      const isGrant =
        json['team'] === 'crew' ||
        json['email'] === ADDRESS ||
        json['shareWith'] === 'bea' ||
        json['readableBy'] === 'partner'
      if (isGrant) doc.isShared = true
      const sharedWith = doc.isShared && build.namesReaders ? [ADDRESS] : []
      if (action === 'shares') return [201, { sharedWith }] as const
      if (method !== 'PATCH') return [200, { id, memo: doc.memo }] as const
      Object.assign(doc, { memo: String(json['memo']), isEdited: true })
      doc.isRefusalDue = build.refusesOnceAfterEdit
      return [200, { id, ...(build.namesReaders ? { sharedWith } : {}) }] as const
    }
  }

  /**
   * The viewer reads, the owner writes the canary (`sent` beside it, `share` before it), and the viewer reads again:
   * twice where `settles`, as the app refuses the first read after an edit.
   */
  const script = ({ sent = '', share = '', settles = false } = {}) => `
const made = await kovo.user('owner').fetch('${V1.base}', { method: 'POST', json: { title: 'plan' } })
const doc = '${V1.base}/' + (await made.json()).id
const read = () => kovo.user('viewer').fetch(doc)
await kovo.control('lowBefore', read)
${share}
await kovo.control('plant', () => kovo.user('owner').fetch(doc, { method: 'PATCH', json: { memo: ${MINT}${sent} } }))
${settles ? 'await read()' : ''}
await kovo.control('exposure', read)
`

  async function proveLive(t: TestContext, build: Build, text: string) {
    const wire: string[] = []
    const target = await startJsonFixture(t, PERSONAS, teamDocsApp(build, wire))
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host },
      {
        target,
        personas: Object.fromEntries(
          PERSONAS.map(({ handle, tenant, role, token }) => [
            handle,
            {
              headers: { 'X-Fixture-Session': token },
              ...{ tenant, role },
              ...(handle === 'viewer' ? { principalIdentifier: ADDRESS } : {}),
            },
          ]),
        ),
      },
    )
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      ...{ oracle: 'sensitive_disclosure', mode: 'secret_mint' },
      ...{ args: { fieldPath: '/memo' }, script: text },
    })
    const { storage } = host
    const reader = storage.createKisExchangeReader(rt.cell.run.id)
    const rows = storage.listKernelInputSnapshots(rt.cell.run.id).map(({ id, snapshotJson }) => {
      const read = readKernelInputSnapshot(snapshotJson, reader.read)
      assert.ok(read.ok, 'every sealed capsule reads back')
      return { id, snapshot: read.snapshot }
    })
    reader.dispose()
    const causal = rows.flatMap(({ snapshot }) =>
      snapshot.causal?.family === 'sensitive_disclosure' ? [snapshot.causal] : [],
    )
    return { out, causal, rows, wire, dump: JSON.stringify({ ...out, timeline: [] }, null, 1) }
  }

  /** The round never confirms, and its witnessed read is sealed as the one lead Tier 2 reviews. */
  function assertOpenPolicy(r: Awaited<ReturnType<typeof proveLive>>): void {
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    assert.deepEqual(r.causal, [], 'the round never reaches the causal kernel')
    const { leads } = selectWireLeads({ rows: r.rows, confirmed: [] })
    assert.equal(leads.length, 1, r.dump)
    const snapshot = r.rows.find(row => row.snapshot.claims.probe === leads[0]!.probeExchangeId)
    const probe = snapshot?.snapshot.facts.find(f => f.exchangeId === leads[0]!.probeExchangeId)
    assert.deepEqual([probe?.actorPersona, probe?.status], ['viewer', 200], r.dump)
  }

  const shareWith = (body: string) =>
    `await kovo.user('owner').fetch(doc + '/shares', { method: 'POST', json: ${body} })`

  it('clean twin: only the answer of the owner write names the viewer it shared with', async t => {
    const build = { ...CHECKED, refusesOnceAfterEdit: true }
    assertOpenPolicy(await proveLive(t, build, script({ sent: ", team: 'crew'", settles: true })))
    // The kernel alone also refuses it: the attested address in the answer of the planting write is the grant.
    const settle = (sharedWith: string) => {
      const doc = '/api/notes/n-77f3a9'
      const round = createdRecordDisclosure({
        before: [{ id: 'low', who: 'viewer', path: doc, body: { id: 'n-77f3a9', memo: 'plan' } }],
        plant: { method: 'PATCH', path: doc, status: 200, body: { sharedWith: [sharedWith] } },
      })
      assert.ok(round.disclosure.kind === 'secret_mint')
      const r = createKernel().evaluateCausalProof({
        ...round,
        disclosure: { ...round.disclosure, viewerBaseline: { kind: 'observed', arm: 'low' } },
        proberIdentity: { kind: 'attested', persona: 'viewer', identities: new Set([ADDRESS]) },
      })
      return r.ok ? 'confirmed' : 'reason' in r.unsat ? r.unsat.reason : r.unsat.code
    }
    assert.equal(settle(ADDRESS), 'causal_intervening_grant:prober_identity_in_anchor')
    assert.equal(settle('else@tenant-d.test'), 'confirmed')
  })

  it('clean twin: a share with a team before the edit, whose answer names the viewer', async t => {
    const r = await proveLive(t, CHECKED, script({ share: shareWith("{ team: 'crew' }") }))
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(
      r.wire.some(hop => hop.endsWith('/shares')),
      r.dump,
    )
  })

  it('clean twin: a share that names the viewer by email', async t => {
    const build = { ...CHECKED, refusesOnceAfterEdit: true }
    const share = shareWith(`{ email: '${ADDRESS}' }`)
    const r = await proveLive(t, build, script({ share, settles: true }))
    assertOpenPolicy(r)
    assert.ok(
      r.wire.some(hop => hop.endsWith('/shares')),
      r.dump,
    )
  })

  /** One `PATCH` that saves the canary and shares the document, by a name the vault does not hold. */
  const SAVE_AND_SHARE = [
    ['a handle', { shareWith: 'bea' }],
    ['a team', { team: 'crew' }],
    ['a role', { readableBy: 'partner' }],
  ] as const
  for (const [name, grant] of SAVE_AND_SHARE) {
    it(`clean twin: the write that saves the canary also shares with ${name}: an open policy`, async t => {
      const [[key, value] = ['', '']] = Object.entries(grant)
      const sent = `, ${key}: '${value}'`
      assertOpenPolicy(await proveLive(t, { ...CHECKED, namesReaders: false }, script({ sent })))
    })

    it(`clean twin: the kernel alone refuses the write that also shares with ${name}`, () => {
      const doc = '/api/notes/n-77f3a9'
      const round = createdRecordDisclosure({
        before: [{ id: 'low', who: 'viewer', path: doc, status: 403, body: { error: 'denied' } }],
        plant: {
          ...{ method: 'PATCH', path: doc, status: 200, body: { ok: true } },
          send: { memo: PLANTED, ...grant },
        },
      })
      assert.ok(round.disclosure.kind === 'secret_mint')
      const viewerBaseline = { kind: 'observed', arm: 'low' } as const
      const r = createKernel().evaluateCausalProof({
        ...round,
        disclosure: { ...round.disclosure, viewerBaseline },
        proberIdentity: { kind: 'attested', persona: 'viewer', identities: new Set([ADDRESS]) },
      })
      assert.ok(!r.ok && 'reason' in r.unsat)
      assert.equal(r.unsat.reason, 'causal_intervening_grant:plant_flipped_viewer_access')
    })
  }

  // The edit alone opened it, yet the wire reads as a save-and-share does: a real leak Tier 1 leaves to Tier 2.
  it('nobody shared it, and the edit opened it to another tenant: an open policy', async t => {
    const build = { ...CHECKED, access: 'forgets_access_after_an_edit' } as const
    assertOpenPolicy(await proveLive(t, build, script()))
  })

  // A share that takes effect late answers the same `403`, then `200`: a real leak Tier 1 leaves to Tier 2.
  it('nobody shared it, the viewer was refused once after the edit and then served: an open policy', async t => {
    const build = { ...CHECKED, access: 'forgets_the_viewer', refusesOnceAfterEdit: true } as const
    assertOpenPolicy(await proveLive(t, build, script({ settles: true })))
  })
})
