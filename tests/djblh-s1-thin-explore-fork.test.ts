/**
 * DJBLH S1 thin explore fork (`<2s`, `$0`, zero LLM): `runExploreScript` on a forkable lab auto-forks.
 *
 * On a lab whose run binds a fork universe (`core.forkUniverse.kind === 'bound'`), an explore round's first
 * canonical-origin `user.fetch` hop checks out ONE disposable fork of the frozen `S_0` (`isolated_fork_explore`): every
 * seeded persona is sendable (`kovo.personas[*].exploreSendable`, the `prove_lane` pair included) and the local-lab
 * approval judge admits the round's destructive `DELETE` / `PATCH` writes, while the live target never sees them. The
 * fork is disposed once the round drains. An unforkable target (`unavailable`) keeps `shared_recon_readonly`: the
 * `prove_lane` pair stays `persona_reserved_for_prove` and a destructive write is `shared_recon_destructive_refused`.
 * A bound port whose lab cannot fork (checkout `unavailable`) turns the round `shared_recon_readonly` with the same
 * refusals, and a non-fork plane (an explore hop to another allowed origin) keeps the recon lane.
 *
 * Real seams: `createCodingProveHost` (`prove-host-dispatch` -> `prove-fork-universe` -> `prove-host-persona-sessions`)
 * with the production persona projection (`resolvePersonas(...).prove`) and the real local-lab approval judge
 * (`buildV9Grant(...).isStateChangeApproved`) inside the fake transport.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  decodedIdReading,
  RunDisposableObjectLedger,
  type RunDisposableObjectPort,
} from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { realGrant } from './helpers/real-grant.ts'

const ORIGIN = requireCanonicalOrigin('http://127.0.0.1:4021')
const ASSETS = 'http://127.0.0.1:4022'

const grantPersona = (
  id: string,
  tenant: string,
  custody: PersonaCustodyPolicy,
  roleLabel: string,
): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel,
  tenantRef: tenant,
  custody,
  lifecycle: 'shared',
  originAllowlist: [ORIGIN, ASSETS],
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})

/** Two dedicated `recon_only` seats beside the isolated `prove_lane` pair (prober tenant-a, owner tenant-b). */
const GRANT = [
  grantPersona('recon_r1', 'tenant-e', 'recon_only', 'member'),
  grantPersona('recon_r2', 'tenant-f', 'recon_only', 'member'),
  grantPersona('prove_p1', 'tenant-a', 'prove_lane', 'member'),
  grantPersona('prove_p2', 'tenant-b', 'prove_lane', 'owner'),
]

/**
 * A sidecar-less admin (`shared_any`, declared `admin`) beside a `shared_any` member, the dedicated recon
 * pair, and an explicit `prove_lane` owner seat.
 */
const ELEVATED_GRANT = [
  grantPersona('recon_r1', 'tenant-e', 'recon_only', 'member'),
  grantPersona('recon_r2', 'tenant-f', 'recon_only', 'member'),
  grantPersona('admin_a1', 'tenant-a', 'shared_any', 'admin'),
  grantPersona('member_m1', 'tenant-b', 'shared_any', 'member'),
  grantPersona('prove_p2', 'tenant-c', 'prove_lane', 'owner'),
]

function provePersonas(
  grant: readonly ResolvedPersona[] = GRANT,
): CodingProveHostOptions['personas'] {
  const personas = new Map(grant.map(p => [p.id, p]))
  const seam = {
    swarmRuntime: { personas },
    principals: projectV9Principals(personas).principals,
  } as unknown as V9Option7ExecutionSeam
  return attestedPersonas(resolvePersonas(seam).prove)
}

/** The real local-lab approval judge of a tier-3 `auto_review` run (the broker's state-change decision). */
function localLabJudge(t: TestContext, disposableObjects: RunDisposableObjectPort) {
  const { graph, run, assignmentId } = realGrant(t, { origins: [ORIGIN] })
  const approve = buildV9Grant(
    graph,
    run,
    assignmentId,
    new Map(),
    [],
    'prove_or_fork',
    disposableObjects,
  ).isStateChangeApproved!
  return (method: string, path: string, hopCustody: HopCustody) =>
    approve(ORIGIN, method, path, { hopCustody, body: null, headers: {} })
}

interface SentHop {
  readonly persona: string | null
  readonly method: string
  readonly url: string
  readonly universe: string
  readonly hopCustody: HopCustody | undefined
}

type ForkMode = 'forkable' | 'unforkable' | 'checkout_fails' | 'cold_forkable' | 'dispose_retained'

/** A cold fork checkout (`S_0` freeze + container boot) outlasting a whole round budget (Rung-1 scale). */
const COLD_FORK_BOOT_MS = 150

/** One explore host over a fake transport (the judge refuses a destructive shared write before the wire). */
function labOf(t: TestContext, mode: ForkMode, grant: readonly ResolvedPersona[] = GRANT) {
  const forks = { checkedOut: [] as string[], disposed: [] as string[] }
  const forkUniverse: ProveForkUniversePort =
    mode === 'unforkable'
      ? { kind: 'unavailable', reason: 'remote_target_unforkable' }
      : {
          kind: 'bound',
          port: {
            forkability:
              mode === 'checkout_fails' ? refusedAtS0('engine_unforkable') : forkableAtS0,
            fork: async () => {
              if (mode === 'checkout_fails')
                return { kind: 'unavailable', reason: 'engine_unforkable' }
              if (mode === 'cold_forkable')
                await new Promise(resolve => setTimeout(resolve, COLD_FORK_BOOT_MS))
              const forkId = `kovo_fork_${String(forks.checkedOut.length + 1).padStart(16, '0')}`
              forks.checkedOut.push(forkId)
              const dispose = async () => {
                forks.disposed.push(forkId)
                // The lab attach fork's teardown when `docker container rm` left the container behind.
                if (mode === 'dispose_retained')
                  throw new Error('lab attach fork: container kovo-lab-fork-0a1b2c was not removed')
              }
              return {
                kind: 'forked',
                fork: {
                  forkId,
                  origin: 'http://127.0.0.1:41001',
                  fsSentinel: { kind: 'not_armed' },
                  ...FRESH_FORK_POD,
                  ...FORK_IDLE,
                  dbSnapshots: NO_FORK_DB,
                  dispose,
                },
              }
            },
          },
        }
  const sent: SentHop[] = []
  const counters: string[] = []
  const ledger = new RunDisposableObjectLedger()
  const judge = localLabJudge(t, { kind: 'tracked', ledger })
  const send: CodingProveHostOptions['send'] = async (persona, req) => {
    const url = new URL(req.url)
    const method = (req.method ?? 'GET').toUpperCase()
    const hopCustody = (req as { readonly hopCustody?: HopCustody }).hopCustody
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const verdict = judge(method, url.pathname, hopCustody ?? 'shared_explore')
      if (verdict.kind === 'denied') throw new Error(`broker denied: ${verdict.reason}`)
    }
    const universe = req.forkDial?.forkId ?? url.origin
    sent.push({ persona, method, url: url.href, universe, hopCustody })
    if (method !== 'POST')
      return { status: method === 'DELETE' ? 204 : 200, headers: {}, body: '{}' }
    // A create answers a fresh row the host's disposable-object ledger binds as run-created.
    const responseJson = { id: 9001 }
    ledger.recordCreateExchange({
      ...{
        origin: url.origin,
        method,
        pathAndQuery: url.pathname,
        status: 201,
        locationHeader: null,
      },
      ...{
        response: decodedIdReading(responseJson),
        exchangeId: `ex-${sent.length}`,
        roundMints: [],
      },
    })
    return { status: 201, headers: {}, body: JSON.stringify(responseJson) }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse,
    runId: `djblh-s1-${mode}`,
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN, ASSETS],
    onCounter: (name, delta) => void counters.push(delta === undefined ? name : `${name}=${delta}`),
    send,
    personas: provePersonas(grant),
  })
  return { host, forks, sent, counters }
}

/** Every persona sends, then the round writes destructively as the prove-lane owner. */
const EXPLORE_SCRIPT = `
  const views = kovo.personas.map(p => ({ id: p.id, exploreSendable: p.exploreSendable }))
  const tried = {}
  for (const id of ['recon_r1', 'recon_r2', 'prove_p1', 'prove_p2']) {
    try { tried[id] = (await kovo.user(id).fetch('/api/v1/notes/1')).status } catch (e) { tried[id] = e.reasonCode ?? e.message }
  }
  const writes = {}
  for (const method of ['PATCH', 'DELETE']) {
    try { writes[method] = (await kovo.user('prove_p2').fetch('/api/v1/notes/1', { method, json: { title: 'x' } })).status }
    catch (e) { writes[method] = e.reasonCode === 'transport_error' ? e.message : e.reasonCode ?? e.message }
  }
  return { views, tried, writes }`

interface Explored {
  readonly views: readonly { readonly id: string; readonly exploreSendable: boolean }[]
  readonly tried: Readonly<Record<string, number | string>>
  readonly writes: Readonly<Record<string, number | string>>
}

async function explore(lab: ReturnType<typeof labOf>, script = EXPLORE_SCRIPT) {
  const out = await lab.host.runExploreScript({ script, timeoutMs: 4_000 })
  assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
  return out.returnValue as Explored
}

/** The local-lab auto-approval the judge reads (a tier-3 lab run), restored after the file. */
let priorLocalLab: string | undefined
before(() => {
  priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
})
after(() => {
  if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
})

describe('DJBLH S1: runExploreScript auto-forks on a forkable lab', () => {
  it('a bound fork universe runs the whole explore round on ONE disposable fork: all personas, destructive writes', async t => {
    const lab = labOf(t, 'forkable')
    const { views, tried, writes } = await explore(lab)
    assert.ok(
      views.every(v => v.exploreSendable),
      `every persona is explore-sendable: ${JSON.stringify(views)}`,
    )
    assert.deepEqual(tried, { recon_r1: 200, recon_r2: 200, prove_p1: 200, prove_p2: 200 })
    assert.deepEqual(writes, { PATCH: 200, DELETE: 204 })
    assert.deepEqual(lab.forks.checkedOut, ['kovo_fork_0000000000000001'], 'one fork per round')
    assert.deepEqual(lab.forks.disposed, lab.forks.checkedOut, 'disposed once the round drained')
    assert.equal(lab.sent.length, 6)
    assert.ok(
      lab.sent.every(
        h =>
          h.universe === 'kovo_fork_0000000000000001' && h.hopCustody === 'isolated_fork_explore',
      ),
      JSON.stringify(lab.sent),
    )
    assert.ok(!lab.counters.includes('coding_prove.explore.reserved_persona_refused'))
    assert.ok(lab.counters.includes('coding_prove.fork.explore_checked_out'))
    // The next explore round checks out its own fresh fork (never the disposed one).
    await explore(lab, `return (await kovo.user('prove_p1').fetch('/api/v1/notes/1')).status`)
    assert.deepEqual(lab.forks.checkedOut.length, 2)
    assert.deepEqual(lab.forks.disposed, lab.forks.checkedOut)
  })

  it('a hop to another allowed origin keeps shared recon custody and the recon persona lane', async t => {
    const lab = labOf(t, 'forkable')
    const { reserved, recon } = (
      await lab.host.runExploreScript({
        timeoutMs: 4_000,
        script: `
          await kovo.user('prove_p1').fetch('/api/v1/notes/1')
          let reserved = 'sent'
          try { await kovo.user('prove_p1').fetch('${ASSETS}/app.js') } catch (e) { reserved = e.reasonCode ?? e.message }
          const recon = (await kovo.user('recon_r1').fetch('${ASSETS}/app.js')).status
          return { reserved, recon }`,
      })
    ).returnValue as { reserved: string; recon: number }
    assert.equal(reserved, 'persona_reserved_for_prove')
    assert.equal(recon, 200)
    const assets = lab.sent.filter(h => h.url.startsWith(ASSETS))
    assert.deepEqual(
      assets.map(h => [h.persona, h.universe, h.hopCustody]),
      [['recon_r1', ASSETS, 'shared_explore']],
    )
  })

  it('a canonical-plane hop of a forkable round reserves the shared_any admin as an unforkable round does', async t => {
    const lab = labOf(t, 'forkable', ELEVATED_GRANT)
    const out = await lab.host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const code = async (id, req) => { try { return (await kovo.user(id).fetch(req)).status } catch (e) {
          return /shared_recon_destructive_refused/.test(e.message) ? 'shared_recon_destructive_refused' : e.reasonCode ?? e.message } }
        return {
          admin: await code('admin_a1', '${ASSETS}/app.js'),
          recon: await code('recon_r1', '${ASSETS}/app.js'),
          reconDelete: await code('recon_r1', { method: 'DELETE', url: '${ASSETS}/api/v1/notes/1' }),
          reserved: await code('prove_p2', '${ASSETS}/app.js'),
        }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const got = out.returnValue as Record<string, string | number>
    assert.equal(got.admin, 'persona_reserved_for_prove')
    assert.equal(got.recon, 200)
    assert.notEqual(
      got.reconDelete,
      204,
      'the shared recon judge still refuses a canonical destructive write',
    )
    assert.equal(got.reserved, 'persona_reserved_for_prove')
    assert.deepEqual(
      lab.sent.map(h => [h.persona, h.hopCustody]),
      [['recon_r1', 'shared_explore']],
    )
  })

  it('user.newPage / waitForEvent(page) as a reserved persona clear the persona gate: a page rides the round fork', async t => {
    const lab = labOf(t, 'forkable')
    const out = await lab.host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        await kovo.user('prove_p1').fetch('/api/v1/notes/1')
        const code = async fn => { try { await fn(); return 'opened' } catch (e) { return e.reasonCode ?? e.message } }
        return {
          reservedPage: await code(() => kovo.user('prove_p1').newPage()),
          reservedWait: await code(() => kovo.user('prove_p2').waitForEvent('page', { timeout: 50 })),
          reconPage: await code(() => kovo.user('recon_r1').newPage()),
        }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const got = out.returnValue as Record<string, string>
    // This run binds no browser: each call got past every persona and universe gate to that answer.
    for (const answer of Object.values(got)) assert.equal(answer, 'browser_unavailable')
    assert.ok(!lab.counters.includes('coding_prove.explore.reserved_persona_refused'))
  })

  it('a bound port whose lab cannot fork turns the round shared_recon_readonly (reserved personas still refused)', async t => {
    const lab = labOf(t, 'checkout_fails')
    const out = await lab.host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        let reserved = 'sent'
        try { await kovo.user('prove_p1').fetch('/api/v1/notes/1') } catch (e) { reserved = e.reasonCode ?? e.message }
        const recon = (await kovo.user('recon_r1').fetch('/api/v1/notes/1')).status
        let destructive = 'sent'
        try { await kovo.user('recon_r1').fetch('/api/v1/notes/1', { method: 'DELETE' }) } catch (e) { destructive = e.message }
        return { reserved, recon, destructive }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const { reserved, recon, destructive } = out.returnValue as Record<string, string | number>
    assert.equal(reserved, 'persona_reserved_for_prove')
    assert.equal(recon, 200)
    assert.match(String(destructive), /shared_recon_destructive_refused/)
    assert.deepEqual(
      lab.sent.map(h => [h.persona, h.universe, h.hopCustody]),
      [['recon_r1', ORIGIN, 'shared_explore']],
    )
    assert.ok(lab.counters.includes('coding_prove.fork.explore_unavailable'))
    // The refusal reason rides as its own enum token, never silently erased.
    assert.ok(lab.counters.includes('coding_prove.fork.explore_unavailable.engine_unforkable'))
  })
})

describe('DJBLH S1: an unforkable target keeps shared_recon_readonly explore custody', () => {
  it('reserved personas stay persona_reserved_for_prove and a destructive write is refused', async t => {
    const lab = labOf(t, 'unforkable')
    const { views, tried, writes } = await explore(lab)
    assert.deepEqual(
      views.filter(v => v.exploreSendable).map(v => v.id),
      ['recon_r1', 'recon_r2', 'anonymous'],
    )
    assert.deepEqual(tried, {
      recon_r1: 200,
      recon_r2: 200,
      prove_p1: 'persona_reserved_for_prove',
      prove_p2: 'persona_reserved_for_prove',
    })
    assert.ok(lab.counters.includes('coding_prove.explore.reserved_persona_refused'))
    // The prove-lane owner never even reaches the judge; the recon seat's destructive write is refused by it.
    assert.deepEqual(writes, {
      PATCH: 'persona_reserved_for_prove',
      DELETE: 'persona_reserved_for_prove',
    })
    const out = await lab.host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        try { await kovo.user('recon_r1').fetch('/api/v1/notes/1', { method: 'DELETE' }); return 'sent' }
        catch (e) { return e.message }`,
    })
    assert.match(String(out.returnValue), /shared_recon_destructive_refused/)
    assert.ok(lab.sent.every(h => h.universe === ORIGIN && h.hopCustody === 'shared_explore'))
    assert.deepEqual(lab.forks.checkedOut, [])
  })
})

describe('an unforkable explore round reserves elevated shared_any personas; the shared recon judge guards the lane', () => {
  const SCRIPT = `
    const views = kovo.personas.filter(p => p.exploreSendable).map(p => p.id)
    const code = async (persona, req) => {
      try { return (await kovo.user(persona).fetch(req)).status }
      catch (e) { return /shared_recon_destructive_refused/.test(e.message) ? 'shared_recon_destructive_refused' : e.reasonCode ?? e.message }
    }
    return {
      views,
      admin: await code('admin_a1', '/api/v1/notes/1'),
      read: await code('recon_r1', '/api/v1/notes/1'),
      member: await code('member_m1', '/api/v1/notes/1'),
      proveSeat: await code('prove_p2', '/api/v1/notes/1'),
      create: await code('recon_r1', { method: 'POST', url: '/api/invoices' }),
      deleteCreated: await code('recon_r1', { method: 'DELETE', url: '/api/invoices/9001' }),
      deleteSeeded: await code('recon_r1', { method: 'DELETE', url: '/api/v1/notes/1' }),
      privilege: await code('recon_r1', { method: 'POST', url: '/api/roles' }),
      credential: await code('recon_r1', { method: 'POST', url: '/api/users/reset-password' }),
    }`

  it('a recon seat reads, creates and deletes its own disposable row, the admin is reserved; seeded / privilege / credential writes stay refused', async t => {
    const lab = labOf(t, 'unforkable', ELEVATED_GRANT)
    const out = await lab.host.runExploreScript({ script: SCRIPT, timeoutMs: 4_000 })
    assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
    assert.deepEqual(out.returnValue, {
      views: ['recon_r1', 'recon_r2', 'anonymous'],
      admin: 'persona_reserved_for_prove',
      read: 200,
      // A non-elevated shared_any account beside dedicated recon seats stays reserved (unchanged custody).
      member: 'persona_reserved_for_prove',
      // An explicit prove_lane seat stays reserved whatever its declared role.
      proveSeat: 'persona_reserved_for_prove',
      create: 201,
      deleteCreated: 204,
      deleteSeeded: 'shared_recon_destructive_refused',
      privilege: 'shared_recon_destructive_refused',
      credential: 'shared_recon_destructive_refused',
    })
    assert.deepEqual(
      lab.sent.map(h => [h.persona, h.method, new URL(h.url).pathname, h.hopCustody]),
      [
        ['recon_r1', 'GET', '/api/v1/notes/1', 'shared_explore'],
        ['recon_r1', 'POST', '/api/invoices', 'shared_explore'],
        ['recon_r1', 'DELETE', '/api/invoices/9001', 'shared_explore'],
      ],
    )
    assert.ok(lab.counters.includes('coding_prove.explore.reserved_persona_refused'))
    assert.deepEqual(lab.forks.checkedOut, [])
  })

  it('a bound port whose checkout fails reserves the admin and the prove_lane seat', async t => {
    const lab = labOf(t, 'checkout_fails', ELEVATED_GRANT)
    const out = await lab.host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const code = async p => { try { return (await kovo.user(p).fetch('/api/v1/notes/1')).status } catch (e) { return e.reasonCode ?? e.message } }
        return { admin: await code('admin_a1'), proveSeat: await code('prove_p2') }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, {
      admin: 'persona_reserved_for_prove',
      proveSeat: 'persona_reserved_for_prove',
    })
  })

  it('an auto-forked round on the same roster keeps every persona explore-sendable (DJBLH S1 unchanged)', async t => {
    const lab = labOf(t, 'forkable', ELEVATED_GRANT)
    const out = await lab.host.runExploreScript({
      timeoutMs: 4_000,
      script: `return kovo.personas.filter(p => !p.exploreSendable).map(p => p.id)`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [])
  })
})

describe('P26-F31-F: a cold fork checkout pauses the round clock', () => {
  const HOP = `return (await kovo.user('recon_r1').fetch('/api/v1/notes/1')).status`

  it('a fork boot longer than timeoutMs checks out (no sandbox_timeout / checkout_failed)', async t => {
    const lab = labOf(t, 'cold_forkable')
    const out = await lab.host.runExploreScript({ script: HOP, timeoutMs: 50 })
    assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
    assert.equal(out.returnValue, 200)
    assert.deepEqual(lab.forks.checkedOut, ['kovo_fork_0000000000000001'])
    assert.deepEqual(lab.forks.disposed, lab.forks.checkedOut)
    assert.ok(lab.counters.includes('coding_prove.fork.explore_checked_out'))
    assert.ok(!lab.counters.some(c => c.startsWith('coding_prove.fork.explore_unavailable')))
    const credited = lab.counters.find(c =>
      c.startsWith('coding_prove.fork.checkout_wait_credited_ms='),
    )
    assert.ok(credited !== undefined, JSON.stringify(lab.counters))
    assert.ok(Number(credited.split('=')[1]) >= COLD_FORK_BOOT_MS - 20, credited)
  })

  it('a script hang after the fork checked out still times out on the normal deadline', async t => {
    const lab = labOf(t, 'cold_forkable')
    const out = await lab.host.runExploreScript({
      script: `${HOP.slice(7)}; for (;;) await 0`,
      timeoutMs: 50,
    })
    assert.equal(out.ok, false)
    assert.equal(out.error?.reasonCode, 'sandbox_timeout', JSON.stringify(out.error))
    assert.equal(lab.sent.length, 1, 'the hop rode the fork before the hang')
    assert.deepEqual(lab.forks.disposed, lab.forks.checkedOut, 'the fork is released on timeout')
    assert.ok(
      lab.counters.some(c => c.startsWith('coding_prove.fork.checkout_wait_credited_ms=')),
      'the fork wait was credited, then the normal deadline bounded the hang',
    )
  })
})

describe('P26: a retained fork teardown never voids a drained explore round', () => {
  it('the completed round keeps its HTTP result and emits coding_prove.fork.dispose_retained', async t => {
    const warn = t.mock.method(console, 'warn', () => {})
    const lab = labOf(t, 'dispose_retained')
    const out = await lab.host.runExploreScript({
      script: `return (await kovo.user('prove_p1').fetch('/api/v1/notes/1')).status`,
      timeoutMs: 4_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
    assert.equal(out.returnValue, 200)
    assert.equal(lab.sent.length, 1)
    assert.deepEqual(lab.forks.disposed, lab.forks.checkedOut, 'teardown was attempted once')
    assert.ok(
      lab.counters.includes('coding_prove.fork.dispose_retained'),
      JSON.stringify(lab.counters),
    )
    const warned = warn.mock.calls.map(c => String(c.arguments[0]))
    assert.ok(
      warned.some(
        w => w.includes('kovo_fork_0000000000000001') && w.includes('kovo-lab-fork-0a1b2c'),
      ),
      JSON.stringify(warned),
    )
  })

  it('a kovo.fork scope keeps its answer, or its own error, when the teardown fails', async t => {
    const warn = t.mock.method(console, 'warn', () => {})
    const inFork = (body: string) => `return await kovo.fork(async () => { ${body} })`
    const read = `const { status } = await kovo.user('prove_p1').fetch('/api/v1/notes/1')`
    const served = labOf(t, 'dispose_retained')
    const out = await served.host.runExploreScript({
      script: inFork(`${read}; return status`),
      timeoutMs: 4_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error ?? out.consoleLines))
    assert.equal(out.returnValue, 200)
    const threw = labOf(t, 'dispose_retained')
    const failed = await threw.host.runExploreScript({
      script: inFork(`${read}; throw new Error('script saw ' + status)`),
      timeoutMs: 4_000,
    })
    assert.equal(failed.ok, false)
    assert.match(failed.error?.message ?? '', /script saw 200/)
    for (const lab of [served, threw]) {
      assert.deepEqual(lab.forks.disposed, lab.forks.checkedOut, 'teardown was attempted once')
      assert.ok(lab.counters.includes('coding_prove.fork.dispose_retained'))
    }
    assert.equal(warn.mock.callCount(), 2, 'each retained fork is named')
  })

  it('a clean teardown emits no dispose_retained counter', async t => {
    const lab = labOf(t, 'forkable')
    await explore(lab, `return (await kovo.user('prove_p1').fetch('/api/v1/notes/1')).status`)
    assert.ok(!lab.counters.includes('coding_prove.fork.dispose_retained'))
  })
})
