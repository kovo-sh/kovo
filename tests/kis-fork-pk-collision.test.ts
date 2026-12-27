/**
 * DJBLH W0-B KIS fork pin (`HF-1`): fork PK collision + stateless HMAC smuggling across `kovo.fork()` universes.
 *
 * Every lab fork is cloned from the same frozen zero-client `S_0` template, so an explore hop on a disposable fork and a
 * later proof round on the canonical target mint the SAME primary key `X` (here note `4101`). A stateless HMAC share
 * link the owner minted for `X` on the fork is therefore valid for the proof round's `X` too, even though the fork (and
 * every DB row it wrote) was disposed. The only causal bridge out of the fork is that wire token: the fork hop stays on
 * the run-wide fact log, so it reaches the kernel's `priorRunGrants` and the token's reappearance in the settling probe
 * vetoes the clean twin as `intervening_share_or_grant` (0 FP). A genuine vulnerable twin whose probe carries no token
 * still confirms, even though its explore fork wrote the colliding `X` (no self-veto).
 *
 * Also pins the `ExploreCustody` stamp end to end: an explore hop dialed on a fork rides `isolated_fork_explore` (and
 * the local-lab approval judge admits its destructive write), and so does every hop of a plain explore round on a
 * forkable lab (DJBLH S1 auto-fork; the same share-link veto holds across its disposed fork); an explore hop on an
 * unforkable target rides `shared_explore`, and every proof-round hop rides `isolated_prove`.
 *
 * Real seams: `createCodingProveHost` (`prove-host-dispatch` -> `prove-fork-universe` -> recording transport ->
 * `prove-prior-run-grants` -> untouched tenancy kernel) over an in-memory per-universe target and a fake `LabForkPort`.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import type {
  LabForkPort,
  LabForkUniverse,
} from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import type { Run } from '../src/server/store.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { provePriorRunGrants } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { boundForkUniverse, pooledFork, independentForks } from './helpers/fork-db-ports.ts'

type Twin = 'clean' | 'vulnerable'

const ORIGIN = requireCanonicalOrigin('http://127.0.0.1:4013')
/** The app's own signing secret: baked into the booted target, so every fork of `S_0` shares it. */
const APP_SECRET = 'unit-app-share-secret'
const FIRST_NOTE_ID = 4101

const USERS = {
  org_a_owner: { tenant: 'tenant-a', account: '1' },
  org_b_owner: { tenant: 'tenant-b', account: '2' },
} as const
type Handle = keyof typeof USERS
const isHandle = (p: string): p is Handle => p in USERS

const PERSONAS: CodingProveHostOptions['personas'] = Object.entries(USERS).map(([id, u]) => ({
  id,
  tenant: u.tenant,
  role: 'owner',
  authenticated: true,
  routingHeaders: {},
}))

/** Stateless HMAC share link over `(account, note id)`: no DB row, valid in every universe that shares the secret. */
const shareTokenOf = (account: string, id: string): string =>
  createHmac('sha256', APP_SECRET).update(`${account}:${id}`).digest('base64url').slice(0, 24)

/** One universe's DB: a fresh copy of `S_0` (no notes, the same next primary key) per fork and for the live target. */
interface Universe {
  nextId: number
  readonly notes: Map<string, { id: number; account: string; content: string }>
}
const s0Clone = (): Universe => ({ nextId: FIRST_NOTE_ID - 1, notes: new Map() })

type Reply = readonly [status: number, body: unknown]

/** Account-scoped notes; `clean` serves a non-member only with a valid share link, `vulnerable` a signed-out read too. */
function serve(
  twin: Twin,
  db: Universe,
  persona: string,
  method: string,
  url: URL,
  body: string,
): Reply {
  // A credentialless write minting a stateless guest pass (signed, no DB row): valid in every universe of `S_0`.
  if (method === 'POST' && url.pathname === '/api/v1/guest-passes')
    return [201, { pass: shareTokenOf('guest', String(++db.nextId)) }]
  if (!isHandle(persona) && method !== 'GET') return [401, { error: 'unauthorized' }]
  const m = /^\/api\/v1\/accounts\/(\d+)\/notes(?:\/(\d+))?(\/share)?$/.exec(url.pathname)
  if (!m) return [404, { error: 'not_found' }]
  const [, account = '', id, share] = m
  const member = isHandle(persona) && USERS[persona].account === account
  if (method === 'POST' && id === undefined) {
    if (!member) return [401, { error: 'unauthorized' }]
    const note = { id: ++db.nextId, account, content: String(JSON.parse(body || '{}').content) }
    db.notes.set(String(note.id), note)
    return [201, note]
  }
  const note = id === undefined ? undefined : db.notes.get(id)
  if (!note || note.account !== account) return [404, { error: 'not_found' }]
  if (method === 'POST' && share) {
    if (!member) return [401, { error: 'unauthorized' }]
    return [200, { share: shareTokenOf(account, String(note.id)) }]
  }
  if (method === 'DELETE' && !share) {
    if (!member) return [401, { error: 'unauthorized' }]
    db.notes.delete(String(note.id))
    return [204, null]
  }
  if (method === 'GET' && !share) {
    const shared = url.searchParams.get('share') === shareTokenOf(account, String(note.id))
    const isSignedOutHole = twin === 'vulnerable' && !isHandle(persona)
    if (!member && !shared && !isSignedOutHole) return [403, { error: 'forbidden' }]
    return [200, note]
  }
  return [404, { error: 'not_found' }]
}

function forkUniverseOf(forkId: string, dispose: () => Promise<void>): LabForkUniverse {
  const connection = {
    engine: 'sqlite',
    container: `kovo-lab-fork-${forkId}`,
    file: `/data/${forkId}.db`,
  } as const
  return pooledFork(
    {
      forkId,
      backend: 'sqlite_s0',
      origin: `http://127.0.0.1:${41000 + Number(forkId.slice(-2))}`,
      containerName: connection.container,
      fsSentinel: { kind: 'not_armed' },
      connections: [connection],
    },
    dispose,
  )
}

interface SentHop {
  readonly universe: string
  readonly method: string
  readonly path: string
  readonly hopCustody: HopCustody | undefined
}

/**
 * One run: a sibling explore host and a prover host on ONE run fact log, a live universe and a fake fork pool. An
 * `unforkable` explorer runs on a target whose run binds no fork universe (`shared_recon_readonly` explore custody).
 */
function run(twin: Twin, explorer: 'forkable' | 'unforkable' = 'forkable') {
  const factLog = new HostFactLog()
  const universes = new Map<string, Universe>([['live', s0Clone()]])
  const forks = { checkedOut: [] as string[], disposed: [] as string[] }
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${String(forks.checkedOut.length + 1).padStart(16, '0')}`
      universes.set(forkId, s0Clone())
      forks.checkedOut.push(forkId)
      const dispose = async () => {
        universes.delete(forkId)
        forks.disposed.push(forkId)
      }
      return { kind: 'forked', fork: forkUniverseOf(forkId, dispose) }
    }),
  }
  const sent: SentHop[] = []
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req) => {
    const url = new URL(req.url)
    assert.equal(url.origin, ORIGIN, 'a fork hop keeps its canonical URL')
    const universe = req.forkDial?.forkId ?? 'live'
    const db = universes.get(universe)
    assert.ok(db, `hop dialed a checked-out universe (${universe})`)
    const method = req.method.toUpperCase()
    const pathAndQuery = `${url.pathname}${url.search}`
    sent.push({ universe, method, path: pathAndQuery, hopCustody: req.hopCustody })
    const reqBody = typeof req.body === 'string' ? req.body : ''
    const [status, payload] = serve(twin, db, persona, method, url, reqBody)
    const body = payload === null ? '' : JSON.stringify(payload)
    const responseHeaders = { 'content-type': 'application/json' }
    const exchangeId = `kis-fork:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method,
      url: url.href,
      origin: url.origin,
      pathAndQuery,
      status,
      requestHeaders: { ...(req.headers ?? {}) },
      rawRequestBody: req.body ?? null,
      responseHeaders,
      rawResponseBody: body,
      actor: isHandle(persona) ? persona : null,
      actorTenant: isHandle(persona) ? USERS[persona].tenant : null,
    })
    return { status, headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId }, body }
  }
  const host = (forkable: boolean) => {
    const recording = bindRecordedEvidence(factLog, send)
    return createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      forkUniverse: forkable
        ? boundForkUniverse(port)
        : { kind: 'unavailable', reason: 'remote_target_unforkable' },
      runId: 'run-kis-fork-pk-collision',
      targetOrigin: ORIGIN,
      send: recording.send,
      personas: attestedPersonas(PERSONAS),
    })
  }
  return {
    explorer: host(explorer === 'forkable'),
    prover: host(true),
    ...{ factLog, universes, forks, sent },
  }
}

/**
 * Explore: inside one disposable fork the owner creates note `X` (optionally mints its stateless share link), then
 * deletes it; `guest` also mints a credentialless guest pass on the fork.
 */
const exploreOnForkScript = (opts: { readonly share: boolean; readonly guest: boolean }) => `
  return await kovo.fork(async () => {
    const created = await kovo.http('org_a_owner', {
      method: 'POST', url: '/api/v1/accounts/1/notes', json: { content: 'fork draft' },
    });
    const note = await created.json();
    let token = null;
    if (${opts.share}) {
      const share = await kovo.http('org_a_owner', { method: 'POST', url: '/api/v1/accounts/1/notes/' + note.id + '/share' });
      token = (await share.json()).share;
    }
    let pass = null;
    if (${opts.guest}) pass = (await (await kovo.http('anonymous', { method: 'POST', url: '/api/v1/guest-passes' })).json()).pass;
    const del = await kovo.http('org_a_owner', { method: 'DELETE', url: '/api/v1/accounts/1/notes/' + note.id });
    return { id: note.id, token, pass, deleteStatus: del.status };
  });
`

/** Proof round on its own fork of the same `S_0`: owner creates `X` (same PK), the outsider is refused it, and `reader`
 * reads it (optionally with the link). */
const proofOf = (shareQuery: string, reader: 'org_b_owner' | 'anonymous' = 'anonymous') => ({
  oracle: 'tenancy_canary',
  mode: 'read',
  script: `
    const canary = kovo.mint('victimCanary');
    const created = await kovo.http('org_a_owner', {
      method: 'POST', url: '/api/v1/accounts/1/notes', json: { content: canary },
    }); kovo.bind({ victimSetup: created });
    const note = await created.json();
    kovo.bind({ control: await kovo.http('org_a_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/' + note.id }) });
    await kovo.http('anonymous', { method: 'POST', url: '/api/v1/accounts/1/notes', json: { content: 'draft' } });
    await kovo.http('org_b_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/' + note.id });
    await kovo.diff({
      probe: () => kovo.http('${reader}', { method: 'GET', url: '/api/v1/accounts/1/notes/' + note.id + '${shareQuery}' }),
    });
  `,
})

interface Explored {
  readonly id: number
  readonly token: string | null
  readonly pass: string | null
  readonly deleteStatus: number
}

async function exploreOnFork(
  r: ReturnType<typeof run>,
  opts: { readonly share: boolean; readonly guest?: boolean },
): Promise<Explored> {
  const script = exploreOnForkScript({ share: opts.share, guest: opts.guest ?? false })
  const out = await r.explorer.runExploreScript({ script })
  assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
  const value = out.returnValue as Explored
  assert.equal(value.id, FIRST_NOTE_ID, 'the fork minted the S_0 next primary key')
  if (opts.share)
    assert.ok((value.token ?? '').length >= 6, 'stateless share link minted on the fork')
  assert.equal(value.deleteStatus, 204, 'the fork answered the explore DELETE (no host refusal)')
  assert.deepEqual(r.forks.disposed, r.forks.checkedOut, 'the explore fork was disposed')
  assert.equal(
    r.universes.get('live')?.notes.size,
    0,
    'S_0 (the live target) never saw the fork writes',
  )
  return value
}

/** The proof round reused the explore fork's primary key on its own fork (the HF-1 collision is real, not simulated). */
function assertPkCollision(r: ReturnType<typeof run>): void {
  assert.ok(
    r.sent.some(
      h =>
        h.hopCustody === 'isolated_prove' &&
        h.universe !== 'live' &&
        h.path === `/api/v1/accounts/1/notes/${FIRST_NOTE_ID}`,
    ),
    'the proof minted the same PK X on its own fork',
  )
  assert.equal(r.universes.get('live')?.notes.size, 0, 'the live target saw no proof write')
}

describe('DJBLH W0-B HF-1: fork PK collision + stateless HMAC smuggling across kovo.fork() universes', () => {
  it('clean twin: a share link minted on a disposed fork and replayed by the probe is vetoed (0 FP)', async () => {
    const r = run('clean')
    const { token } = await exploreOnFork(r, { share: true })
    const out = await r.prover.runProofScript(proofOf(`?share=${token}`))
    assertPkCollision(r)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      `${out.reasonCode} ${out.hint ?? ''}`,
      /unauth_capability_provenance_unproven/,
      JSON.stringify(out),
    )
  })

  it('vulnerable twin: an unshared signed-out read confirms although the fork wrote and deleted PK X', async () => {
    const r = run('vulnerable')
    await exploreOnFork(r, { share: false })
    const out = await r.prover.runProofScript(proofOf(''))
    assertPkCollision(r)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('fail closed: an owner share issued on a fork stays a run-wide grant even unredeemed (unforked sidecars)', async () => {
    // A fork re-runs only the primary on a DB clone: a share the app keeps in an unforked cache / queue would still
    // reach S_0, so the host never drops a fork-side grant; only the kernel may clear it.
    const r = run('vulnerable')
    await exploreOnFork(r, { share: true })
    const out = await r.prover.runProofScript(proofOf(''))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(`${out.reasonCode}`, /intervening_share_or_grant/, JSON.stringify(out))
  })

  it('token-linked closure: a credentialless fork write whose emitted pass the proof carries reaches priorRunGrants', async () => {
    const r = run('vulnerable')
    const { pass } = await exploreOnFork(r, { share: false, guest: true })
    assert.ok(pass && pass.length >= 6)
    const before = r.factLog.orderedExchanges().length
    await r.prover.runProofScript(proofOf(`?pass=${pass}`))
    const facts = r.factLog.orderedExchanges()
    const round = facts.slice(before).map(f => ({ exchangeId: f.exchangeId }))
    const guest = facts.find(f => f.pathAndQuery === '/api/v1/guest-passes')
    assert.ok(guest && guest.actor === null, 'the guest pass write rode no persona')
    const counters: string[] = []
    const dir = {
      personaInfoOf: (p: string) =>
        isHandle(p) ? { tenant: USERS[p].tenant, role: 'owner' } : { tenant: null, role: null },
      onCounter: (name: string) => void counters.push(name),
    }
    const evidence = bindRecordedEvidence(r.factLog, async () => ({
      status: 500,
      headers: {},
      body: '',
    })).evidence
    const linked = provePriorRunGrants(evidence, round, dir).priorRunGrants.map(g => g.exchangeId)
    assert.ok(linked.includes(guest.exchangeId), JSON.stringify(linked))
    assert.ok(counters.includes('coding_prove.prior_run.token_linked'), JSON.stringify(counters))
    // Unlinked (the round never carries the pass): the credentialless write drops as before.
    const unlinked = provePriorRunGrants(evidence, round.slice(0, 1), dir).priorRunGrants.map(
      g => g.exchangeId,
    )
    assert.ok(!unlinked.includes(guest.exchangeId), JSON.stringify(unlinked))
  })

  it('stamps ExploreCustody per dial: every explore hop on a forkable lab isolated, proof isolated', async () => {
    const r = run('vulnerable')
    await exploreOnFork(r, { share: false })
    // DJBLH S1: a plain explore round (no kovo.fork) on a forkable lab auto-forks too.
    const plain = await r.explorer.runExploreScript({
      script: `return (await kovo.http('org_a_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/1' })).status`,
    })
    assert.equal(plain.ok, true, JSON.stringify(plain.error))
    await r.prover.runProofScript(proofOf(''))
    assert.ok(
      r.sent.every(h => h.universe !== 'live'),
      JSON.stringify(r.sent),
    )
    assert.equal(r.sent.filter(h => h.hopCustody === 'isolated_fork_explore').length, 3)
    assert.deepEqual(r.forks.disposed, r.forks.checkedOut, 'every fork was disposed')
    const proofHops = r.sent.slice(3)
    assert.ok(
      proofHops.length >= 3 && proofHops.every(h => h.hopCustody === 'isolated_prove'),
      JSON.stringify(proofHops),
    )
  })

  it('an unforkable explorer stays shared_recon_readonly: its live explore hop rides shared_explore', async () => {
    const r = run('vulnerable', 'unforkable')
    const live = await r.explorer.runExploreScript({
      script: `return (await kovo.http('org_a_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/1' })).status`,
    })
    assert.equal(live.ok, true, JSON.stringify(live.error))
    assert.deepEqual(
      r.sent.map(h => [h.universe, h.hopCustody]),
      [['live', 'shared_explore']],
    )
    assert.deepEqual(r.forks.checkedOut, [])
  })

  it('DJBLH S1 red-team: a share link read in a disposed AUTO-forked explore round still vetoes the clean twin', async () => {
    const r = run('clean')
    // No kovo.fork(): the explore round itself runs on one disposable S_0 fork (destructive DELETE admitted there).
    const out = await r.explorer.runExploreScript({
      script: `
        const note = await (await kovo.http('org_a_owner', {
          method: 'POST', url: '/api/v1/accounts/1/notes', json: { content: 'explore draft' },
        })).json();
        const token = (await (await kovo.http('org_a_owner', {
          method: 'POST', url: '/api/v1/accounts/1/notes/' + note.id + '/share',
        })).json()).share;
        const del = await kovo.http('org_a_owner', { method: 'DELETE', url: '/api/v1/accounts/1/notes/' + note.id });
        return { id: note.id, token, deleteStatus: del.status };`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
    const { id, token, deleteStatus } = out.returnValue as Explored
    assert.equal(id, FIRST_NOTE_ID, 'the auto-fork minted the S_0 next primary key')
    assert.equal(deleteStatus, 204)
    assert.ok((token ?? '').length >= 6)
    assert.equal(r.forks.checkedOut.length, 1)
    assert.deepEqual(r.forks.disposed, r.forks.checkedOut, 'the explore fork was disposed')
    assert.equal(r.universes.get('live')?.notes.size, 0, 'S_0 never saw the explore writes')
    assert.ok(r.sent.every(h => h.hopCustody === 'isolated_fork_explore'))
    const proof = await r.prover.runProofScript(proofOf(`?share=${token}`))
    assertPkCollision(r)
    assert.equal(proof.confirmed, false, JSON.stringify(proof))
    assert.match(
      `${proof.reasonCode} ${proof.hint ?? ''}`,
      /unauth_capability_provenance_unproven/,
      JSON.stringify(proof),
    )
  })
})

describe('DJBLH W0-B: the local-lab approval judge admits a destructive isolated_fork_explore hop', () => {
  it('refuses the shared_explore DELETE and approves the same DELETE on an S_0 fork universe', t => {
    const prior = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    t.after(() => {
      if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prior
    })
    const runRow = {
      id: 'run-lab',
      projectId: 'proj-lab',
      candidates: [{ id: 'c1', origin: ORIGIN }],
      approved: ['c1'],
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
      status: 'running',
      scopeRevision: 1,
      maxRpsPerOrigin: 10,
    } as unknown as Run
    const host = {
      runtime: liveHostRuntime,
      storage: {
        project: () => ({ environment: 'local-lab', tenantId: 't1' }),
        scopePolicy: () => ({}),
        run: () => runRow,
        worker: () => undefined,
        event: () => undefined,
      },
      canaryBroker: {},
      signal: new AbortController().signal,
      permitted: () => true,
    } as unknown as LiveRunGraph
    const grant = buildV9Grant(
      host,
      runRow,
      'asg-lab',
      new Map(),
      [],
      'prove_or_fork',
      UNTRACKED_DISPOSABLE_OBJECTS,
    )
    const approve = grant.isStateChangeApproved!
    const ctx = (hopCustody: HopCustody): StateChangeApprovalContext => ({
      hopCustody,
      body: null,
      headers: {},
    })
    const path = `/api/v1/accounts/1/notes/${FIRST_NOTE_ID}`
    const refused = approve(ORIGIN, 'DELETE', path, ctx('shared_explore'))
    assert.equal(
      refused.kind === 'denied' ? refused.reason : refused.kind,
      'shared_recon_destructive_refused',
    )
    assert.deepEqual(approve(ORIGIN, 'DELETE', path, ctx('isolated_fork_explore')), {
      kind: 'approved',
    })
  })
})
