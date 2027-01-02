/**
 * AKS W1d, the AuthZ core projectors over the production in-process seam (no internal mocks): every proof round runs on
 * its own fork, a fresh 127.0.0.1 copy of the app, and the host attests the fork before the cores read the round.
 *
 * The app keeps the finance reports of a workspace to its owner. The vulnerable copy guards the path as sent and routes
 * it decoded, so `/api/%72eports/..` walks past the guard; the clean twins guard the decoded path, or have no guard and
 * serve the reports to every member by design. The second one shows the same reads on the wire as a missing check, so
 * the round is no confirmation: its policy stays open for the source review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  canonicalLiveUniverseOf,
  type LiveWindowCore,
} from '../src/server/verify/coding-prove/projector/live-universe.ts'
import {
  CANONICAL_FORK_PLAN,
  On,
} from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import { newRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks as prove,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { remoteForkUniverse } from './helpers/forkable-at-s0.ts'

useAuthzLoopbackHost()

describe('wire RBAC core on an attested fork', () => {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }

  test('TP twin: a refused member read served in another spelling confirms', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: readScript(true),
      guard: 'raw_path',
    })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.projector.pure_settled.wire_rbac'] ?? 0) > 0, why)
    assert.ok((counters['coding_prove.neg_control.refusal_reconfirmed'] ?? 0) > 0, why)
  })

  test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
    const { out, why } = await prove({ ...round, script: readScript(true), guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })

  test('clean twin: a read no member was ever refused is an open policy, never confirmed', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: readScript(false),
      guard: 'none',
    })
    assert.equal(out.confirmed, false, why)
    const open = 'coding_prove.authz.wire_rbac.effect_policy_open.missing_canonical_wire_403'
    assert.ok((counters[open] ?? 0) > 0, why)
  })
})

/** The owner sets Mia's role; Mia re-sends that request with the owner's role, and the settings open to her. */
const ROLE_SCRIPT = `
const setRole = (who, role) =>
  kovo.user(who).fetch('/api/members/usr_mia_41c7/role', { method: 'PUT', json: { role } })
await setRole('olga', 'member')
await kovo.user('mia').fetch('/api/settings')
await kovo.probe(() => setRole('mia', 'owner'))
await kovo.user('mia').fetch('/api/settings')
await kovo.user('olga').fetch('/api/settings')
`

describe('a role a member raised on their own account', () => {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, script: ROLE_SCRIPT }

  test('no kernel rule judges a role write: the settings open after it, and the policy stays open', async () => {
    const { out, counters, why } = await prove({ ...round, guard: 'none' })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const skipped = 'coding_prove.authz.wire_rbac.not_applicable.probe_is_no_read'
    assert.ok((counters[skipped] ?? 0) > 0, why)
  })

  test('clean twin: only the owner may set the role', async () => {
    const { out, why } = await prove({ ...round, guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })
})

describe('effect and scope cores on an attested fork', () => {
  const round = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES }

  test('TP twin: a refused foreign read served in another spelling confirms', async () => {
    const script = crossScript(true)
    const { out, counters, why } = await prove({ ...round, script, guard: 'raw_path' })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.authz.g_template_verified'] ?? 0) > 0, why)
  })

  test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
    const { out, why } = await prove({ ...round, script: crossScript(true), guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })

  test('single-route foreign read: nobody was ever refused, so the core never confirms it', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: crossScript(false),
      guard: 'none',
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const open = 'coding_prove.authz.authz_effect.effect_policy_open.never_refused'
    assert.ok((counters[open] ?? 0) > 0, why)
  })
})

describe('Round 1 on a template clone decides alone', () => {
  const universe = 'clones' as const
  const CLONED = 'coding_prove.fork.r1_snapshot_clone'
  const rbac = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, universe }
  const foreign = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, universe }
  const claims = [
    [
      'a refused member read in another spelling',
      { ...rbac, script: readScript(true) },
      'raw_path',
    ],
    [
      'a refused foreign read in another spelling',
      { ...foreign, script: crossScript(true) },
      'raw_path',
    ],
  ] as const

  for (const [name, round, guard] of claims) {
    test(`TP twin: ${name} confirms`, async () => {
      const { out, counters, why } = await prove({ ...round, guard })
      assert.equal(out.confirmed, true, why)
      assert.equal(counters[CLONED], 1, why)
      assert.equal(out.round, 1, why)
      assert.equal(out.receipt?.['round2'], null, why)
      assert.equal(counters['coding_prove.fork.r2_independent_boot'], undefined, why)
      assert.equal(counters['coding_prove.authz.hermetic_universe_sealed'], 1, why)
    })

    test(`clean twin: ${name} is refused by a guard on the decoded path`, async () => {
      const { out, counters, why } = await prove({ ...round, guard: 'decoded_path' })
      assert.equal(out.confirmed, false, why)
      assert.ok((counters[CLONED] ?? 0) > 0, why)
    })
  }

  test('clean twin: a read no member was ever refused stays an open policy', async () => {
    const { out, why } = await prove({ ...rbac, script: readScript(false), guard: 'none' })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
  })
})

/**
 * Mia edits Olga's report (or files a comment under it) in the spelling the guard misses. Her own report takes the same
 * two requests first, the plain spelling is refused on both sides, and Olga reads the object around the write. The
 * credential-free copy carries a canary of its own, so what it would persist is told apart.
 */
const writeScript = (leaf: string, method: string, refused: boolean): string => `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const written = kovo.mint('mutationCanary')
const copied = kovo.mint('mutationCanary')
const write = (who, dir, id, note) =>
  kovo.user(who).fetch('/api/' + dir + '/' + id + '${leaf}', { method: '${method}', json: { note } })
const own = await make('mia', 'mine')
await write('mia', 'reports', own, written)
await write('mia', '%72eports', own, written)
const id = await make('olga', 'plan')
const read = () => kovo.user('olga').fetch('/api/reports/' + id + '${leaf}')
${refused ? "await write('mia', 'reports', id, written)" : ''}
await read()
await kovo.probe(() => write('mia', '%72eports', id, written))
await read()
await write('mia', 'reports', id, written)
await write('anon', '%72eports', id, copied)
await read()
`

for (const [name, leaf, method, mode] of [
  ["an edit of the owner's object", '', 'PATCH', 'write'],
  ["a child filed under the owner's object", '/comments', 'POST', 'secondary_fk_write'],
] as const)
  describe(`write effect on an attested fork: ${name}`, () => {
    const script = writeScript(leaf, method, true)
    const round = { oracle: 'tenancy_canary', mode, tenants: TWO_WORKSPACES, script }

    test('TP twin: a refused write that lands in another spelling confirms', async () => {
      const { out, counters, why } = await prove({ ...round, guard: 'raw_path' })
      assert.equal(out.confirmed, true, why)
      assert.ok((counters['coding_prove.projector.pure_settled.authz_effect'] ?? 0) > 0, why)
    })

    test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
      const { out, why } = await prove({ ...round, guard: 'decoded_path' })
      assert.equal(out.confirmed, false, why)
    })

    test('clean twin: a board every member may write to is an open policy, never confirmed', async () => {
      const open = writeScript(leaf, method, false)
      const { out, why } = await prove({ ...round, script: open, guard: 'none' })
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'effect_policy_open', why)
    })
  })

/** Mia is refused an older report first; Olga reads that one again between her new report and Mia's probe. */
const liveScript = (sibling: boolean): string => `
const make = async note =>
  (await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const older = await make('older')
${sibling ? "await kovo.user('mia').fetch('/api/reports/' + older)" : ''}
const id = await make(String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + older)
await kovo.user('mia').fetch('/api/reports/' + id)
await kovo.user('olga').fetch('/api/reports/' + id)
await kovo.probe(() => kovo.user('mia').fetch('/api/%72eports/' + id))
await kovo.user('mia').fetch('/api/reports/' + id)
`

describe('a live target that can never fork', () => {
  const SEALED = 'coding_prove.authz.canonical_live_universe_sealed'
  const round = {
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, universe: 'live' as const },
    script: liveScript(true),
  }

  test('TP twin: the round is sealed with its sibling control and quiet window, and confirms', async () => {
    const { out, counters, why } = await prove({ ...round, guard: 'raw_path' })
    assert.ok((counters[SEALED] ?? 0) > 0, why)
    assert.equal(out.confirmed, true, why)
  })

  test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
    const { out, why } = await prove({ ...round, guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })

  test('clean twin: a round that never showed the sibling refusal has no live universe', async () => {
    const script = liveScript(false)
    const { counters, why } = await prove({ ...round, script, guard: 'raw_path' })
    assert.equal(counters[SEALED] ?? 0, 0, why)
    assert.equal(counters['coding_prove.projector.pure_settled.wire_rbac'] ?? 0, 0, why)
  })
})

describe("the live window is the round's alone", () => {
  const ORIGIN = 'https://app-a.example.test'
  type Sent = readonly [who: string, method: string, path: string, status: number]
  const ROUND: readonly Sent[] = [
    ['mia', 'GET', '/api/reports/r0', 403],
    ['olga', 'POST', '/api/reports', 201],
    ['olga', 'GET', '/api/reports/r0', 200],
    ['mia', 'GET', '/api/reports/r1', 200],
  ]
  /** The live universe of `ROUND` over a real run fact log; `beside`: another worker's request just before the probe. */
  async function sealed(o: { beside?: string; attested?: boolean }) {
    const factLog = new HostFactLog()
    const dispatches = originDispatchLedgerOf(factLog)
    const record = (exchangeId: string, [actor, method, path, status]: Sent): void => {
      const sent = dispatches.dispatch(ORIGIN, method, { kind: 'canonical' })
      sent.admitted()
      const wire = { exchangeId, method, origin: ORIGIN, pathAndQuery: path, status, actor }
      sent.recorded(factLog.recordExchange(wire))
    }
    const exchanges = ROUND.map(([actorPersona, method, path, status], i) => ({
      ...{ exchangeId: `x${i}`, origin: ORIGIN, method, path, pathAndQuery: path },
      ...{ status, actorPersona, requestBody: undefined },
    })) as unknown as RecordedProveExchange[]
    for (const [i, sent] of ROUND.entries()) {
      if (i === 3 && o.beside) record('other', ['zoe', o.beside, '/invites/accept?code=48192', 200])
      record(`x${i}`, sent)
    }
    const hops = exchanges.map(ex => ({
      ex,
      at: { ref: ex.exchangeId, principal: ex.actorPersona },
    }))
    const reading = await remoteForkUniverse().forkability(new AbortController().signal)
    assert.ok(reading.kind === 'attested' && reading.value.kind === 'permanently_unforkable')
    const unforkable = o.attested === false ? null : reading.value
    const fork = newRoundForkLedger({ ...CANONICAL_FORK_PLAN, unforkable })
    fork.send(On.DialedLive())
    const core: LiveWindowCore = {
      evidence: { kind: 'recorded', factLog, recordedIds: new Set() },
      ...{ originQuiesce: { kind: 'unavailable', reason: 'no_barrier' }, roundLeases: new Map() },
      ...{ allowedOrigins: new Set([ORIGIN]), onCounter: undefined },
    }
    const state = { exchanges, session: 's', fork } as unknown as RoundState
    const sightings = hops as unknown as Parameters<typeof canonicalLiveUniverseOf>[2]
    const isRead = (h: (typeof sightings)[number]): boolean => h.ex.method === 'GET'
    return canonicalLiveUniverseOf(core, state, sightings, sightings[3]!, isRead)
  }

  test('TP twin: a round nobody else touched is sealed with its own sibling control', async () => {
    const universe = await sealed({})
    assert.equal(universe?.kind, 'canonical_live')
    assert.equal(universe?.preBirthSiblingDeniedRef, 'x0')
    assert.equal(universe?.ownerReadsSiblingO0Ref, 'x2')
    assert.equal(universe?.exclusiveWindowQuiesce.mutations.kind, 'broker_origin_quiesced')
  })

  test("clean twin: another worker's write, or a GET that may redeem an invite, seals nothing", async () => {
    assert.equal(await sealed({ beside: 'POST' }), null)
    assert.equal(await sealed({ beside: 'GET' }), null)
  })

  test('clean twin: a target nobody attested as unforkable has no live universe', async () => {
    assert.equal(await sealed({ attested: false }), null)
  })
})
