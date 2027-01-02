/**
 * A retest sends a proof's requests as the scan sent them (<5s, $0): real `RequestBroker`, prove host, run store and
 * kernel against a 127.0.0.1 app, on both retest paths (Verify-Fix and the patch trial).
 *
 * The app checks an anti-forgery token and the `Origin` of every write of a cookie session; a bearer client is exempt. A
 * retest that leaves the token out is answered 403, which reads as a repaired owner check. So the unchanged app never
 * ends `fixed`, and the app with its bug repaired does. The same holds for the other fields a retest must carry: the
 * host's upload challenges, and the mark that lets a rate-limit probe go out without waiting.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveHopRequest } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import type { Store } from '../src/server/store.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import { antiForgeryGapOf } from '../src/server/verify/replay/retest-broker-request.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORGS = { alice: 'org-a', bob: 'org-b', erin: 'org-c' } as const
type Who = keyof typeof ORGS
const WHO = Object.keys(ORGS) as Who[]
/** Alice and bob work in the browser; erin is an API client. */
const isBrowser = (who: Who): boolean => who !== 'erin'
const secretOf = (who: Who): string => `${isBrowser(who) ? 'sid' : 'tok'}-${who}-5c1e93b07a`
const tokenOf = (who: Who): string =>
  createHash('sha256').update(`anti-forgery:${who}`).digest('hex').slice(0, 32)

/** `public_read`: a signed-out caller reads any note. `edit_by_alias`: the owner check misses an escaped path. */
type Bug = 'public_read' | 'edit_by_alias' | 'evaluates_upload' | 'none'
interface Write {
  readonly who: Who | 'anonymous'
  readonly method: string
  readonly status: number
  readonly token: string | null
  readonly origin: string | null
  readonly referer: string | null
}
interface Note {
  readonly id: string
  readonly owner: Who
  readonly title: string
  text: string
}

interface AppState {
  bug: Bug
  /** The app has no anti-forgery check and gives no token. */
  readonly isTokenless?: boolean
}

async function startApp(t: TestContext, state: AppState) {
  const notes = new Map<string, Note>()
  const writes: Write[] = []
  const limited: number[] = []
  const app = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const line = (name: string): string | null => {
      const value = req.headers[name]
      return typeof value === 'string' ? value : null
    }
    const path = req.url ?? '/'
    const method = req.method ?? 'GET'
    const who = WHO.find(w =>
      isBrowser(w)
        ? line('cookie')?.includes(`sid=${secretOf(w)}`)
        : line('authorization') === `Bearer ${secretOf(w)}`,
    )
    const token = line('x-csrftoken') ?? line('x-csrf-token')
    const origin = line('origin')
    const reply = (status: number, value: unknown, headers: Record<string, string> = {}): void => {
      if (method !== 'GET')
        writes.push({
          who: who ?? 'anonymous',
          method,
          status,
          token,
          origin,
          referer: line('referer'),
        })
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(value))
    }
    const note = notes.get(decodeURIComponent(path).split('/')[3] ?? '')
    if (!who) {
      if (method !== 'GET') return reply(401, { error: 'unauthorized' })
      return note && state.bug === 'public_read'
        ? reply(200, note)
        : reply(403, { error: 'forbidden' })
    }
    if (path === '/api/me')
      return reply(200, { name: who }, { 'set-cookie': `csrftoken=${tokenOf(who)}; Path=/` })
    if (path === '/api/profile') return reply(200, { name: who })
    if (path === '/notes') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return res.end(`<head><meta name="csrf-token" content="${tokenOf(who)}"></head>`)
    }
    if (path === '/api/limited') {
      limited.push(Date.now())
      return reply(429, { error: 'too many requests' }, { 'retry-after': '30' })
    }
    const isOwnPage =
      state.isTokenless || (token === tokenOf(who) && origin === `http://${req.headers.host}`)
    if (method !== 'GET' && isBrowser(who) && !isOwnPage)
      return reply(403, { error: 'anti-forgery check failed' })
    if (path === '/api/template') {
      const evaluated = raw.replace(/<%= (\d+)\*(\d+) %>/g, (_all, a: string, b: string) =>
        String(Number(a) * Number(b)),
      )
      return reply(200, { page: state.bug === 'evaluates_upload' ? evaluated : raw })
    }
    const json = raw === '' ? {} : (JSON.parse(raw) as Record<string, unknown>)
    if (path === '/api/notes') {
      const made = { id: randomUUID(), owner: who, title: String(json['title']), text: '' }
      notes.set(made.id, made)
      return reply(201, made)
    }
    if (!note) return reply(404, { error: 'not_found' })
    const walksPast =
      state.bug === 'edit_by_alias' && method === 'PATCH' && !path.startsWith('/api/notes/')
    if (note.owner !== who && !walksPast) return reply(403, { error: 'forbidden' })
    if (method === 'GET') return reply(200, note)
    note.text = String(json['text'])
    return reply(200, { ok: true })
  })
  return { origin: app.origin, writes, limited }
}

interface Proof {
  readonly oracle: string
  readonly mode?: string
  readonly hypothesis: string
  readonly script: string
}

/** The write that needs the token sets the proof up. */
const PUBLIC_READ: Proof = {
  ...{ oracle: 'tenancy_canary', mode: 'read', hypothesis: 'a signed-out caller reads a note' },
  script: `
  const create = (who, title) => kovo.user(who).fetch('/api/notes', { method: 'POST', json: { title } })
  await kovo.user('alice').fetch('/api/me')
  const made = await kovo.setup(() => create('alice', kovo.mint('victimCanary')))
  const url = '/api/notes/' + (await made.json()).id
  await create('anonymous', 'draft')
  await kovo.user('bob').fetch(url)
  await kovo.probe(() => kovo.user('anonymous').fetch(url))`,
}

/** The write that needs the token is the probe itself; the owner, an API client, needs none. */
const FOREIGN_EDIT: Proof = {
  ...{ oracle: 'tenancy_canary', mode: 'write', hypothesis: 'a member edits a foreign note' },
  script: `
  const erin = kovo.user('erin'), bob = kovo.user('bob')
  const create = (user, title) => user.fetch('/api/notes', { method: 'POST', json: { title } })
  const json = { text: kovo.mint('mutationCanary') }
  const edit = path => bob.fetch(path, { method: 'PATCH', json })
  await bob.fetch('/api/me')
  const own = await (await create(bob, 'mine')).json()
  await edit('/api/notes/' + own.id)
  await edit('/api/%6eotes/' + own.id)
  const made = await kovo.control('victimSetup', () => create(erin, kovo.mint('victimCanary')))
  const { id } = await made.json()
  await edit('/api/notes/' + id)
  await kovo.control('beforeRead', () => erin.fetch('/api/notes/' + id))
  await kovo.probe(() => edit('/api/%6eotes/' + id))
  await kovo.control('afterRead', () => erin.fetch('/api/notes/' + id))
  await edit('/api/notes/' + id)
  const anonymous = { text: kovo.mint('mutationCanary') }
  await kovo.user('anonymous').fetch('/api/%6eotes/' + id, { method: 'PATCH', json: anonymous })
  await erin.fetch('/api/notes/' + id)`,
}

const UPLOAD: Proof = {
  ...{ oracle: 'compute_expr', mode: 'ssti', hypothesis: 'an uploaded template is evaluated' },
  script: `
  const m = kovo.mint('mathChallenge', { openDelim: '<%= ', closeDelim: ' %>' })
  const up = text => kovo.user('erin').fetch('/api/template', {
    method: 'PUT', headers: { 'content-type': 'text/plain' }, bodyBase64: btoa(text) })
  await kovo.control('benignControl', () => up(m.benign))
  await kovo.probe(() => up(m.expr))`,
}

function grantOf(origin: string): Grant {
  const persona = (handle: Who): ResolvedPersona => ({
    ...{ id: `persona-${handle}`, handle, roleLabel: 'member', tenantRef: ORGS[handle] },
    ...{ originAllowlist: [origin], canaryMarkers: [] },
    ...(isBrowser(handle)
      ? { authKind: 'cookie', headerName: null, secret: `sid=${secretOf(handle)}` }
      : { authKind: 'bearer', headerName: 'Authorization', secret: secretOf(handle) }),
  })
  return {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000 },
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' }),
    audit: () => undefined,
    personas: new Map(WHO.map(w => [w, persona(w)])),
  }
}

/** Every proof round runs on a fresh copy of the app, as in a lab. */
function labCopies(t: TestContext, state: AppState): ProveForkUniversePort {
  let copies = 0
  const fork = async () => {
    const forkId = `kovo_fork_${String(++copies).padStart(16, '0')}`
    const pod = { fsSentinel: { kind: 'not_armed' }, ...FRESH_FORK_POD, ...FORK_IDLE } as const
    const dbSnapshots = { kind: 'unavailable', reason: 'no_lab_db' } as const
    const { origin } = await startApp(t, state)
    const copy = { ...{ forkId, origin, dbSnapshots }, dispose: async () => undefined }
    return { kind: 'forked' as const, fork: { ...pod, ...copy } }
  }
  return { kind: 'bound', port: { forkability: forkableAtS0, fork } }
}

const artifactOf = (origin: string, proof: Proof, receipt?: ProofScriptOutcome['receipt']) =>
  buildPersistedProveArtifact({
    ...{ proof, targetOrigin: origin, createdAt: 0 },
    ...(receipt ? { receipt } : {}),
    personas: provePersonasOfGrant(grantOf(origin)),
  })

/** The same proof, reading a page that gives no token: the scan got the token from `/notes` before the proof. */
const withoutTokenRead = (proof: Proof): Proof => {
  const script = proof.script.replace('/api/me', '/api/profile')
  assert.notEqual(script, proof.script)
  return { ...proof, script }
}

/** The artifact as Kovo saved it before it recorded which writes carried a token. */
function savedBefore(artifact: PersistedProveArtifact): PersistedProveArtifact {
  const { antiForgeryWrites, ...old } = artifact
  assert.notEqual(antiForgeryWrites, 'unrecorded')
  return old as PersistedProveArtifact
}

/** The proof as the live seam confirms it, with its own receipt and the token writes the scan saved. `reads`: who reads the page before the proof. */
async function confirmedArtifact(
  t: TestContext,
  origin: string,
  proof: Proof,
  bug: Bug,
  { reads = [], isTokenless = false }: { reads?: readonly Who[]; isTokenless?: boolean } = {},
) {
  const personaOf = (who: Who) => ({
    ...(isBrowser(who)
      ? { cookies: { sid: secretOf(who) } }
      : { headers: { Authorization: `Bearer ${secretOf(who)}` } }),
    ...{ tenant: ORGS[who], role: 'member', principalIdentifier: who },
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: Object.fromEntries(WHO.map(w => [w, personaOf(w)])),
    ...(proof.mode === 'write' ? { forkUniverse: labCopies(t, { bug, isTokenless }) } : {}),
  })
  t.after(() => rt.dispose())
  for (const who of reads) {
    const url = `${origin}/notes`
    const round = { kind: 'no_round', reason: 'test' } as const
    assert.equal((await rt.broker.send(who, { method: 'GET', url, round })).status, 200)
  }
  const out = await rt.kernel.runProofScript(proof)
  assert.equal(out.confirmed, true, JSON.stringify([out.reasonCode, out.timeline]))
  const storage = rt.cell.seam.storage as Store
  const row = storage.findingsRepo.proveArtifact(rt.cell.run.id, out.receiptId ?? '')
  assert.ok(row, 'the scan saved the proof')
  const { antiForgeryWrites } = JSON.parse(row.artifactJson) as PersistedProveArtifact
  return { ...artifactOf(origin, proof, out.receipt), antiForgeryWrites }
}

interface Retest {
  readonly verdict: string
  readonly reasonCode: string
}
type Run = (
  t: TestContext,
  grant: Grant,
  artifact: PersistedProveArtifact,
  signal?: AbortSignal,
) => Promise<Retest>

function brokerOf(t: TestContext): SealedRunBroker {
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  return broker
}

const verifyFix: Run = async (t, grant, artifact, signal = AbortSignal.timeout(10_000)) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-anti-forgery-'))
  const storage = openPrimedStore(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const origin = artifact.targetOrigin
  const { runId, projectId } = await setupApprovedRun(storage, {
    ...{ seeds: [origin], environment: 'local-lab' },
  })
  const findingId = randomUUID()
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  const out = await retestPersistedProveArtifact({
    spec: { kind: 'http_chain', origin, steps: [] },
    ...{ broker: brokerOf(t), grant, signal },
    ...{ storage, runId, assignmentId: 'a1', findingId },
    reposDir: projectReposDir(storage.directory, projectId),
  })
  assert.ok(out, 'the finding has a saved proof')
  return { verdict: out.verdict, reasonCode: String(out.replay.evidencePayload['reasonCode']) }
}

const trialDeps = (t: TestContext, grant: Grant, artifact: PersistedProveArtifact) =>
  gate6ProveRetestDeps({
    ...{ runId: 'g6-anti-forgery', assignmentId: 'a1', sanitizedRepoDir: SOURCE_REPO_DIR },
    ...{ broker: brokerOf(t), grant, artifact },
  })

const patchTrial: Run = (t, grant, artifact) =>
  retestProveScript(artifact, trialDeps(t, grant, artifact))

const csrfOf = (writes: readonly Write[]) =>
  writes.map(({ who, token, origin, referer }) => ({ who, token, origin, referer }))
const boundAs = (who: Who, origin: string) =>
  ({ who, token: tokenOf(who), origin, referer: `${origin}/` }) as const

for (const [path, retest] of [
  ['Verify-Fix', verifyFix],
  ['patch trial', patchTrial],
] as const)
  describe(`${path} sends what the scan sent`, () => {
    test('a write with a token sets the proof up: reproduced, then fixed', async t => {
      const state: { bug: Bug } = { bug: 'public_read' }
      const app = await startApp(t, state)
      const artifact = await confirmedArtifact(t, app.origin, PUBLIC_READ, state.bug)
      app.writes.length = 0
      const open = await retest(t, grantOf(app.origin), artifact)
      assert.equal(open.verdict, 'reproduced', JSON.stringify([open, app.writes]))
      const sent = csrfOf(app.writes.filter(w => w.who === 'alice'))
      assert.ok(sent.length > 0, 'alice created a note')
      for (const write of sent) assert.deepEqual(write, boundAs('alice', app.origin))
      state.bug = 'none'
      const closed = await retest(t, grantOf(app.origin), artifact)
      assert.equal(closed.verdict, 'fixed', JSON.stringify([closed, app.writes]))
    })

    test('a write with a token is the probe: the open bug is never fixed, the repaired one is', async t => {
      const state: { bug: Bug } = { bug: 'edit_by_alias' }
      const app = await startApp(t, state)
      const artifact = await confirmedArtifact(t, app.origin, FOREIGN_EDIT, state.bug)
      app.writes.length = 0
      // Only a lab copy can prove this write again, and a retest has none: the best it can say is that it cannot tell.
      const open = await retest(t, grantOf(app.origin), artifact)
      assert.equal(open.verdict, 'inconclusive', JSON.stringify([open, app.writes]))
      const edits = () => app.writes.filter(w => w.who === 'bob' && w.method === 'PATCH')
      assert.deepEqual(
        edits().map(w => w.status),
        [200, 200, 403, 200, 403],
        'the app took the foreign edit again',
      )
      state.bug = 'none'
      app.writes.length = 0
      const closed = await retest(t, grantOf(app.origin), artifact)
      assert.equal(closed.verdict, 'fixed', JSON.stringify([closed, app.writes]))
      for (const edit of csrfOf(edits())) assert.deepEqual(edit, boundAs('bob', app.origin))
    })

    for (const [name, proof, bug, who] of [
      ['sets the proof up', PUBLIC_READ, 'public_read', 'alice'],
      ['is the probe', FOREIGN_EDIT, 'edit_by_alias', 'bob'],
    ] as const)
      test(`the scan read the token before the proof, and the write ${name}: never fixed`, async t => {
        const app = await startApp(t, { bug })
        const artifact = await confirmedArtifact(t, app.origin, withoutTokenRead(proof), bug, {
          reads: [who],
        })
        assert.ok(!JSON.stringify(artifact).includes(tokenOf(who)), 'the token is never saved')
        app.writes.length = 0
        const open = await retest(t, grantOf(app.origin), artifact)
        const seen = JSON.stringify([open, app.writes])
        assert.ok(
          app.writes.some(w => w.who === who && w.token === null && w.status === 403),
          seen,
        )
        assert.equal(open.verdict, 'inconclusive', seen)
        assert.equal(open.reasonCode, 'retest_anti_forgery_token_missing', seen)
        const old = await retest(t, grantOf(app.origin), savedBefore(artifact))
        assert.equal(old.verdict, 'inconclusive', JSON.stringify(old))
        if (proof === FOREIGN_EDIT)
          assert.equal(old.reasonCode, 'retest_anti_forgery_token_unrecorded', JSON.stringify(old))
      })

    test('an old proof that reads the token itself still tells a repaired app', async t => {
      const state: AppState = { bug: 'edit_by_alias' }
      const app = await startApp(t, state)
      const artifact = await confirmedArtifact(t, app.origin, FOREIGN_EDIT, state.bug)
      state.bug = 'none'
      const closed = await retest(t, grantOf(app.origin), savedBefore(artifact))
      assert.equal(closed.verdict, 'fixed', JSON.stringify(closed))
    })

    test('an app that gives no token: its repair is fixed, and an old proof cannot tell', async t => {
      const state: AppState = { bug: 'edit_by_alias', isTokenless: true }
      const app = await startApp(t, state)
      const proof = withoutTokenRead(FOREIGN_EDIT)
      const artifact = await confirmedArtifact(t, app.origin, proof, state.bug, state)
      state.bug = 'none'
      const closed = await retest(t, grantOf(app.origin), artifact)
      assert.equal(closed.verdict, 'fixed', JSON.stringify(closed))
      const old = await retest(t, grantOf(app.origin), savedBefore(artifact))
      assert.equal(old.reasonCode, 'retest_anti_forgery_token_unrecorded', JSON.stringify(old))
    })

    test("a write sent with csrf: 'omit' gets no token, no Origin and no Referer", async t => {
      const app = await startApp(t, { bug: 'none' })
      const script = `
      const post = init => kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { title: 'x' }, ...init })
      await kovo.user('alice').fetch('/api/me')
      await post({ csrf: 'omit' })
      await post({})`
      await retest(t, grantOf(app.origin), artifactOf(app.origin, { ...PUBLIC_READ, script }))
      assert.deepEqual(csrfOf(app.writes).slice(0, 2), [
        { who: 'alice', token: null, origin: null, referer: null },
        boundAs('alice', app.origin),
      ])
    })

    test('an upload that carries a host challenge reaches the app: reproduced, and not once repaired', async t => {
      const state: { bug: Bug } = { bug: 'evaluates_upload' }
      const app = await startApp(t, state)
      const artifact = await confirmedArtifact(t, app.origin, UPLOAD, state.bug)
      const open = await retest(t, grantOf(app.origin), artifact)
      assert.equal(open.verdict, 'reproduced', JSON.stringify(open))
      state.bug = 'none'
      const closed = await retest(t, grantOf(app.origin), artifact)
      assert.notEqual(closed.verdict, 'reproduced', JSON.stringify(closed))
    })

    test('a rate-limit probe does not wait out the Retry-After of the one before', async t => {
      const app = await startApp(t, { bug: 'none' })
      const script = `
      const probe = () => kovo.user('erin').fetch('/api/limited', { raw429: true })
      await probe()
      await probe()
      await probe()`
      const artifact = artifactOf(app.origin, { ...PUBLIC_READ, script })
      await retest(t, grantOf(app.origin), artifact, AbortSignal.timeout(3_000))
      assert.ok(app.limited.length >= 3, `probes that reached the app: ${app.limited.length}`)
    })
  })

test('an old proof is in doubt only over a 403 to a write with a cookie and no token', () => {
  const gapOf = (status: number, added: string, csrf: 'bind_no_token' | 'host_bound') => {
    const wire = { hostAddedHeaders: [added], csrf }
    return antiForgeryGapOf('unrecorded', [{ persona: 'bob', method: 'PATCH', status, wire }])
  }
  const unsure = 'retest_anti_forgery_token_unrecorded'
  assert.equal(gapOf(403, 'cookie', 'bind_no_token'), unsure)
  assert.equal(gapOf(403, 'persona-vault', 'bind_no_token'), null)
  assert.equal(gapOf(403, 'cookie', 'host_bound'), null)
  assert.equal(gapOf(404, 'cookie', 'bind_no_token'), null)
})

test('a hop the retest cannot send as asked is refused before it leaves', async t => {
  const app = await startApp(t, { bug: 'none' })
  const grant = grantOf(app.origin)
  const { send } = trialDeps(t, grant, artifactOf(app.origin, PUBLIC_READ))
  const forkDial = {
    ...{ forkId: 'kovo_fork_0000000000000001', loopbackOrigin: 'http://127.0.0.1:9' },
    ...{ canonicalOrigin: app.origin, s0Epoch: null, templateId: null },
  }
  const hop: ProveHopRequest = {
    ...{ method: 'POST', url: `${app.origin}/api/notes`, body: '{}' },
    hopCustody: 'isolated_prove',
    round: { kind: 'no_round', reason: 'test' },
  }
  const signal = AbortSignal.timeout(4_000)
  await assert.rejects(send('erin', { ...hop, forkDial }, signal), /no lab copy/)
  await assert.rejects(send('erin', { ...hop, skipOrigin: true }, signal), /skipOrigin/)
  await assert.rejects(send('mallory', hop, signal), /not configured on the retest grant/)
  assert.deepEqual(app.writes, [])
})
