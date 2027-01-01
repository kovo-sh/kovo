/**
 * recall-c28b099e79 (Rung 1, real loopback, real prove host, untouched kernel): a document shared with a viewer of another
 * tenant answers byte for byte as an unchecked route does, and a third tenant's `403` tells the two apart for nobody. So a
 * canary-less read the app never refused the viewer never confirms at Tier 1: shared or leaked, it stays an open policy
 * (`effect_policy_open`) the Tier 2 review decides. The host reads the prober's own parent listing first, and where it
 * leaves that listing unread the review is told so.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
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
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  decodeKisUnfetchedListing,
  withUnfetchedListing,
} from '../src/server/verify/replay/kis-unfetched-listing-codec.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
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
const NAMED_ARMS = `
const read = () => kovo.user('viewer').fetch('${V1.base}/${EXISTING}')
await kovo.control('lowBefore', read)
await kovo.control('plant', () => kovo.user('owner').fetch('${V1.base}/${EXISTING}', { method: 'PATCH', json: { memo: ${MINT} } }))
await kovo.control('exposure', read)
`

describe('the sensitive_disclosure route is no way round that standing', () => {
  for (const isShared of [true, false])
    it(`${isShared ? 'shared' : 'leaked'}: an open policy`, async t => {
      const input = {
        oracle: 'sensitive_disclosure',
        mode: 'secret_mint',
        args: { fieldPath: '/memo' },
      }
      const r = await prove(t, { ...V1, isShared }, NAMED_ARMS, input)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
      assert.deepEqual(r.arms, ['coding_prove.prober_listing.replayed'], r.dump)
    })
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

  it('TP twin: a write that names somebody else still binds', async () => {
    assert.equal((await bound({ sharedWith: 'else@tenant-d.test' })).kind, 'bound')
  })
})
