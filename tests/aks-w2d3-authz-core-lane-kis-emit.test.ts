/**
 * AKS W2d3: the AuthZ core lane (`projector/authz-core-lane.ts`) seals each evaluation of `settleAuthzEffect` /
 * `settleWireRbac` as a replayable capsule. Rounds run over the production in-process seam on loopback forks (no internal
 * mocks), so every row here was captured live, sanitized, stored as JSON and read back before it is replayed.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { authzCoreOf } from '../src/server/verify/replay/kis-authz-core-shape.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
  type AuthzLoopbackRound,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

type Family = 'authz_effect' | 'wire_rbac'
type Proved = Awaited<ReturnType<typeof proveOnForks>>

/** The parts of each session token a capsule must never hold: the whole token and its signature. */
const CREDENTIALS = [...USERS.keys()].flatMap(bearer => {
  const token = bearer.slice('Bearer '.length)
  return [token, token.split('.')[2]!]
})

/** The core capsules of a round; each replays to its live verdict, holds no credential, and none was left to `direct`. */
function coreCapsulesOf({ rows, counters, why }: Proved, family: Family): KernelInputSnapshotV1[] {
  const capsules = rows.map(r => r.snapshot).filter(s => authzCoreOf(s) !== undefined)
  assert.ok(capsules.length > 0, why)
  assert.equal(counters[`kis.projector.${family}_captured`], capsules.length, why)
  assert.equal(counters[`kis.direct.${family}_evaluated`], undefined, why)
  for (const s of capsules) {
    assert.equal(s.oracle, family)
    assert.equal(authzCoreOf(s)?.family, family)
    assert.ok(s.opId?.startsWith('GET /api/'), `the capsule names its operation: ${s.opId}`)
    assert.deepEqual(evaluateSnapshot(s), s.verdict, why)
    const text = JSON.stringify(s)
    for (const c of CREDENTIALS) assert.equal(text.includes(c), false, 'a credential survived')
  }
  return capsules
}

const cross = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES }
const rbac = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }

/** `hops` run between Olga's plant and the probe, beside the round's own arms: the effect core looks past the inert ones only. */
const intervening = (hops: string): string => `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + id)
${hops}
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id))
`
/** What ran in the window, and what the core settles: an inert hop leaves the open policy to show, any other refuses the round. */
const INTERVENING = [
  [
    'mia re-reads her own report',
    "await kovo.user('mia').fetch('/api/reports/' + own)",
    'effect_policy_open',
  ],
  [
    'olga reads her plant again',
    "await kovo.user('olga').fetch('/api/reports/' + id)",
    'effect_policy_open',
  ],
  [
    'the app answers olga 404',
    "await kovo.user('olga').fetch('/api/reports/rep_none')",
    'effect_policy_open',
  ],
  [
    'mia is served a route the round never names',
    "await kovo.user('mia').fetch('/api/reports/' + own + '/comments')",
    'in_fork_intervening_mutation',
  ],
  ['olga writes', "await make('olga', 'another')", 'in_fork_intervening_mutation'],
] as const

/** A live round with its sibling control: Mia asks for a report Olga has yet to write; nothing refuses her the probed one. */
const LIVE_OPEN = `
const make = async (who, note, slug) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note, slug } })).json()).id
await kovo.user('mia').fetch('/api/reports/rep_first')
const older = await make('olga', 'older', 'rep_first')
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + older)
await kovo.user('olga').fetch('/api/reports/' + id)
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id))
`

/** An earlier proof longer than the round, so its last exchanges carry later run-wide stamps than any round tick. */
const earlierProof = (last: string): string => `
for (let i = 0; i < 12; i += 1) await kovo.user('olga').fetch('/api/settings')
${last}
await kovo.probe(() => kovo.user('mia').fetch('/api/settings'))
`
/** Olga raises Mia's role: the authority change that may explain what Mia reads later in the run. */
const GRANT = `await kovo.user('olga').fetch('/api/members/usr_mia_41c7/role', {
  method: 'PUT',
  json: { role: 'admin', user_id: 'mia' },
})`

/** Reports any user reads; a visitor gets a `200` error beside a login link, so the host sends absent-object controls. */
async function serveSoftErrors(): Promise<AppCopy> {
  const reports = new Map<string, string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      if (!USERS.has(req.headers.authorization ?? ''))
        return send(200, { error: 'authentication_required', login_url: '/login' })
      if (req.method === 'POST') {
        const id = `rep_${crypto.randomUUID().slice(0, 13)}`
        reports.set(id, (JSON.parse(raw) as { note: string }).note)
        return send(201, { id })
      }
      const id = decodeURIComponent(req.url ?? '/').split('/')[3] ?? ''
      const note = reports.get(id)
      return note === undefined ? send(404, { error: 'not_found' }) : send(200, { id, note })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

describe('the AuthZ core lane seals replayable capsules', () => {
  const CONFIRMED: readonly (readonly [Family, AuthzLoopbackRound])[] = [
    ['authz_effect', { ...cross, script: crossScript(true), guard: 'raw_path' }],
    ['wire_rbac', { ...rbac, script: readScript(true), guard: 'raw_path' }],
  ]
  for (const [family, round] of CONFIRMED)
    test(`${family}: a confirmed round's capsule replays as the confirmation`, async () => {
      const r = await proveOnForks(round)
      assert.equal(r.out.confirmed, true, r.why)
      for (const s of coreCapsulesOf(r, family)) {
        assert.equal(s.outcome, 'confirmed', r.why)
        assert.equal(s.verdict.reason, r.out.reasonCode, r.why)
      }
    })

  test('authz_effect: an open policy replays as effect_policy_open', async () => {
    const r = await proveOnForks({ ...cross, script: crossScript(false), guard: 'none' })
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.why)
    for (const s of coreCapsulesOf(r, 'authz_effect')) {
      assert.equal(s.outcome, 'rejected', r.why)
      assert.equal(evaluateSnapshot(s)?.reasonCode, 'effect_policy_open', r.why)
    }
  })

  for (const [name, hops, code] of INTERVENING)
    test(`authz_effect: a round with an extra hop replays its own settlement (${name})`, async () => {
      const r = await proveOnForks({ ...cross, script: intervening(hops), guard: 'none' })
      assert.equal(r.out.confirmed, false, r.why)
      for (const s of coreCapsulesOf(r, 'authz_effect')) {
        assert.equal(s.verdict.confirmed, false, r.why)
        assert.equal(evaluateSnapshot(s)?.reasonCode, code, r.why)
      }
    })

  const EARLIER = [
    ['a grant', earlierProof(GRANT), SEALED_GRANT_BEFORE_PROBE],
    ['no grant', earlierProof(''), null],
  ] as const
  for (const [name, earlier, code] of EARLIER)
    test(`pmr-426a271a4041: an earlier proof with ${name} on the live target rides in the capsule`, async () => {
      const live = { ...cross, guard: 'none', universe: 'live' } as const
      const r = await proveOnForks({ ...live, script: LIVE_OPEN, earlier })
      const own = coreCapsulesOf(r, 'authz_effect').at(-1)!
      assert.equal(own.verdict.reasonCode, 'effect_policy_open', r.why)
      const prior = own.claims.priorRunGrants ?? []
      const paths = own.facts.filter(f => prior.includes(f.exchangeId)).map(f => f.path)
      assert.ok(paths.includes('/api/settings'), r.why)
      assert.equal(grantFactOf(own, NO_RUN_AUTHORITY)?.code ?? null, code, r.why)
    })

  test('a round with absent-object controls is captured, not thrown away', async () => {
    const script = crossScript(false)
    const r = await proveOnForks({ ...cross, script, guard: 'none', serve: serveSoftErrors })
    assert.ok((r.counters['coding_prove.anon_control.absent_object.sent'] ?? 0) > 0, r.why)
    coreCapsulesOf(r, 'authz_effect')
  })
})
