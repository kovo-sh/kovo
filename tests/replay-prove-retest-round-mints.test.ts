/**
 * A retest hop must carry the round's host canaries (`roundMints`) to the broker, as the live seam does. The broker reads
 * them to tell a write that plants the round's own data from one that may be a sign-out, which ends the persona's
 * renewed-cookie lineage (`personaRequestOf`).
 *
 * The app renews its session cookie on every response and answers a create with 200 / 202. A retest send that drops the
 * mints makes the owner's own create read as a possible sign-out, and every later owner read loses the attestation the
 * live round had. Both retest send paths are pinned (Verify-Fix and Gate-6) on the broker's own custody of those reads,
 * beside the write that must still end the lineage: one whose body carries no mint.
 *
 * Real `RequestBroker`, prove host and kernel over an in-process transport + public-address resolver stub (< 5s, no
 * network). Defensive QA verification only: synthetic fixture app.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'

const ORIGIN = 'https://app-a-retest-mints'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const VAULT = { alice: 'vault-alice-7f3a91c25b', bob: 'vault-bob-4e8d06b51f' } as const

type Created = 200 | 201 | 202

/** The owner plants a record whose notes are `notes` (a script expression), then reads it back twice. */
const scriptOf = (notes: string): string => `const [a, b] = kovo.personas
const canary = kovo.mint('victimCanary')
const r = await kovo.setup(() => kovo.user(a.id).fetch('/api/docs', { method: 'POST', json: { notes: ${notes} } }))
const doc = '/api/docs/' + String((await r.json()).id)
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
await kovo.user(a.id).fetch(doc)
await kovo.probe(() => kovo.user(b.id).fetch(doc))`

function harness(t: TestContext, created: Created, notes: string) {
  const sessions = new Map<string, string>([
    [VAULT.alice, 'alice'],
    [VAULT.bob, 'bob'],
  ])
  const docs: { id: string; owner: string; notes: string }[] = []
  const hops: { readonly req: BrokerHttpRequest; readonly res: BrokerExchangeResult }[] = []
  let issued = 0
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { method?: string; headers?: Record<string, string>; body?: string | Buffer },
  ) => {
    const cookie = Object.entries(options?.headers ?? {}).find(
      ([k]) => k.toLowerCase() === 'cookie',
    )?.[1]
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(cookie ?? '')?.[1] ?? ''
    const user = sessions.get(sid)
    const next = `renewed-${(issued += 1)}-${user ?? 'visitor'}-9c1e5a7d3b`
    if (user) sessions.set(next, user)
    const reply = (status: number, val: unknown) => ({
      status,
      headers: {
        'content-type': 'application/json',
        'set-cookie': `sid=${next}; Path=/; HttpOnly; Max-Age=1800`,
      },
      body: JSON.stringify(val),
    })
    if (!user) return reply(401, { error: 'unauthorized' })
    if (options?.method === 'POST' && url.pathname === '/api/docs') {
      const id = `d${docs.length + 101}`
      const { notes } = JSON.parse(String(options.body)) as { notes: string }
      docs.push({ id, owner: user, notes })
      return reply(created, { id })
    }
    const doc = docs.find(d => url.pathname === `/api/docs/${d.id}`)
    if (!doc) return reply(404, { error: 'not_found' })
    return reply(200, { id: doc.id, ...(doc.owner === user ? { notes: doc.notes } : {}) })
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  t.after(() => broker.closeTransport())
  const realExecute = broker.executeHttp.bind(broker)
  broker.executeHttp = async (req: BrokerHttpRequest, ...rest) => {
    const res = await realExecute(req, ...rest)
    hops.push({ req, res })
    return res
  }
  const persona = (handle: keyof typeof VAULT): ResolvedPersona => ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    tenantRef: 't1',
    originAllowlist: [ORIGIN],
    authKind: 'cookie',
    headerName: null,
    secret: `sid=${VAULT[handle]}`,
    canaryMarkers: [],
  })
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map((['alice', 'bob'] as const).map(h => [h, persona(h)])),
  }
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'universal',
      script: scriptOf(notes),
      hypothesis: 'another member reads the owner record',
    },
    targetOrigin: ORIGIN,
    personas: provePersonasOfGrant(grant),
    createdAt: 0,
  })
  return { broker, grant, artifact, hops }
}

type Harness = ReturnType<typeof harness>

const RETESTS = {
  'Verify-Fix': async (h: Harness, t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-mints-'))
    const storage = openPrimedStore(join(dir, 'data'))
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId, projectId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
    const findingId = 'finding-mints'
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(h.artifact))
    await retestPersistedProveArtifact({
      spec: { kind: 'http_chain', origin: ORIGIN, steps: [] },
      ...{ broker: h.broker, grant: h.grant, signal: AbortSignal.timeout(10_000) },
      ...{ storage, runId, assignmentId: 'a1', findingId },
      reposDir: projectReposDir(storage.directory, projectId),
    })
  },
  'Gate-6': async (h: Harness) => {
    const deps = gate6ProveRetestDeps({
      ...{ runId: 'g6-mints', assignmentId: 'a1', sanitizedRepoDir: SOURCE_REPO_DIR },
      ...{ broker: h.broker, grant: h.grant, artifact: h.artifact },
    })
    await retestProveScript(h.artifact, deps)
  },
} as const

/** Whom the broker attests each owner read after the create to, through a renewed cookie (`null`: nobody). */
function ownerReadsOf(h: Harness): (string | null)[] {
  const reads = h.hops.filter(({ req }) => req.persona === 'alice' && req.method === 'GET')
  assert.ok(reads.length >= 2, `the owner read the record back: ${reads.length}`)
  assert.ok(
    reads.every(({ res }) => res.status === 200),
    'the app served every owner read',
  )
  return [...new Set(reads.map(({ res }) => res.wireAuth?.renewedPersona?.personaHandle ?? null))]
}

for (const [path, retest] of Object.entries(RETESTS))
  describe(`${path} retest on an app that renews its session cookie on every response`, () => {
    // 201 is the harness control: the broker never reads it as a sign-out, whatever the body carried.
    for (const created of [201, 200, 202] as const)
      test(`the owner's renewed cookies stay attested after a planted create answers ${created}`, async t => {
        const h = harness(t, created, 'canary')
        await retest(h, t)
        assert.deepEqual(ownerReadsOf(h), ['alice'])
      })

    test('a 200 write that carries no mint still ends the lineage', async t => {
      const h = harness(t, 200, "'draft'")
      await retest(h, t)
      assert.deepEqual(ownerReadsOf(h), [null])
    })
  })
