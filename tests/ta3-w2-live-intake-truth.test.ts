/**
 * The hint of an open policy says what the Tier 2 review will make of the round: `settleOnAuthzCore` words it from the
 * review's own predicate (`thinWireEffectOf`) over the round's capsule. Rounds run over the production in-process seam on
 * loopback forks, and each hint is held against that predicate over the capsule the run stored.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  proofSettlementStateOf,
  sealedClaimsOf,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { rejectHintOf } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import {
  liveIntakeHintOf,
  liveIntakeOf,
} from '../src/server/verify/coding-prove/projector/authz-core-lane.ts'
import {
  thinWireEffectOf,
  type SourceOnlyWitness,
  type ThinWireRefusalReason,
  type ThinWireSettlement,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { authzCoreOf } from '../src/server/verify/replay/kis-authz-core-shape.ts'
import { grantReadingOf, shownEventsOf } from './helpers/earlier-grants.ts'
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

const MOVE_ON =
  'do not hunt for a 403 or re-prove this same operation; move on to untested sibling parameters or routes.'
const QUALIFIES = 'the live effect qualifies for Tier 2 policy review'
const NOT_YET = 'This round is NOT yet sealed for Tier 2 policy review'
const NOT_SEALED = 'This round is NOT sealed for Tier 2 policy review'
const NEUTRAL = 'Policy review depends on a witnessed live effect on the wire.'

/** The move each refusal must name (a `Record`, so a new reason is a `tsc` error here). */
const NEXT_MOVES: Readonly<Record<ThinWireRefusalReason, RegExp>> = {
  wire_read_lacks_counterparty_data:
    /principal_b .* planting a host-minted canary .* before principal_a reads it; or, .* served or refused that same object/,
  own_object_disclosed: /target an object that belongs to principal_b/,
  intervening_state_pollution:
    /isolate setup and probe in a fresh round with no write to grants, roles, membership or other state/,
  probe_unrecorded: /inside the `kovo\.probe` block, through a persona's own `fetch`/,
  probe_not_served: /check its route, method, .* genuinely denied access, move on/,
  anonymous_public_object:
    /unauthenticated caller .* intentionally public; .* probe a private object/,
  db_sensor_confirmed_noop: /no row change: .* CSRF token .* actually commits; .* move on/,
}

const read = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, guard: 'none' } as const

/** Reports any member may edit, whose text is stored with an editor's line around it: no read shows it as it was sent. */
async function serveRewritten(): Promise<AppCopy> {
  const notes = new Map<string, string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      if (!USERS.has(req.headers.authorization ?? '')) return send(401, { error: 'login' })
      const id = decodeURIComponent(req.url ?? '/').split('/')[3]
      if (req.method === 'GET') {
        const note = notes.get(id ?? '')
        return note === undefined ? send(404, { error: 'not_found' }) : send(200, { id, note })
      }
      const made = id ?? `rep_${crypto.randomUUID().slice(0, 13)}`
      notes.set(made, `Edited: ${(JSON.parse(raw) as { note: string }).note}`)
      return id === undefined ? send(201, { id: made }) : send(200, { ok: true })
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

/** Mia edits Olga's report, which any member may; Olga reads it before and after. */
const editRound = (serve?: () => Promise<AppCopy>): AuthzLoopbackRound => ({
  ...{ oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES, guard: 'none' },
  ...(serve === undefined ? {} : { serve }),
  script: `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const written = kovo.mint('mutationCanary')
const copied = kovo.mint('mutationCanary')
const edit = (who, dir, id, note) =>
  kovo.user(who).fetch('/api/' + dir + '/' + id, { method: 'PATCH', json: { note } })
const own = await make('mia', 'mine')
await edit('mia', 'reports', own, written)
await edit('mia', '%72eports', own, written)
const id = await make('olga', 'plan')
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
await read()
await kovo.probe(() => edit('mia', '%72eports', id, written))
await read()
await edit('mia', 'reports', id, written)
await edit('anon', '%72eports', id, copied)
await read()
`,
})

/** Olga raises Mia's role earlier in the run, which may explain what Mia reads in the round. */
const grantedRound: AuthzLoopbackRound = {
  ...{ oracle: 'tenancy_canary', tenants: ONE_WORKSPACE, guard: 'none', universe: 'live' },
  earlier: `
await kovo.user('olga').fetch('/api/members/usr_mia_41c7/role', {
  method: 'PUT',
  json: { role: 'admin', user_id: 'mia' },
})
await kovo.probe(() => kovo.user('mia').fetch('/api/settings'))
`,
  script: `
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
`,
}

/** The same round, but Olga raises Mia's role in it, after Mia was refused the very record of the probe (a hidden 404). */
const liftedRound: AuthzLoopbackRound = {
  ...{ oracle: 'tenancy_canary', tenants: ONE_WORKSPACE, guard: 'none', universe: 'live' },
  script: grantedRound.script
    .replace("('victimCanary')))", "('victimCanary')), 'rep_plan')")
    .replace(
      'const id =',
      `await kovo.user('mia').fetch('/api/reports/rep_plan')
await kovo.user('olga').fetch('/api/members/usr_mia_41c7/role', {
  method: 'PUT',
  json: { role: 'admin', user_id: 'mia' },
})
const id =`,
    ),
}

const settled = (snapshot: Parameters<typeof thinWireEffectOf>[0]): ThinWireSettlement =>
  thinWireEffectOf(snapshot, { runId: 'stored', port: { kind: 'wire_only' } })

/** The hint of a round its core left open, and what the review reads off the capsule the run stored for it. */
async function openRound(round: AuthzLoopbackRound) {
  const { out, rows, counters, why } = await proveOnForks(round)
  assert.equal(out.confirmed, false, why)
  assert.equal(out.reasonCode, 'effect_policy_open', why)
  const capsule = rows.map(r => r.snapshot).findLast(s => authzCoreOf(s) !== undefined)
  assert.ok(capsule, why)
  const count = (kind: string) => counters[`coding_prove.authz.authz_effect.live_intake.${kind}`]
  // The `diagnosis:` line says the effect is sealed exactly when the hint says it qualifies.
  const isSealed = /already sealed for Tier-2/.test(rejectHintOf(out)?.diagnosis ?? '')
  assert.equal(isSealed, (out.hint ?? '').includes(QUALIFIES), why)
  const stored = settled(capsule)
  // The surface ledger holds the round as sealed exactly when its capsule shows an effect: an accepted write is reviewed from
  // source as it stands, and stays open to the prover, whose next readback would show whether it changed anything.
  const sealed = { kind: 'named', claims: sealedClaimsOf(out) }
  const rounds = [out.timeline?.map(x => x.exchangeId)]
  const verdict =
    stored.kind === 'live_effect' && stored.effect.kind !== 'accepted_write'
      ? { kind: 'policy_sealed', outcome: 'open', sealed, rounds }
      : { kind: 'kernel_judged', outcome: 'open' }
  assert.deepEqual(proofSettlementStateOf(out), verdict, why)
  return { capsule, hint: out.hint ?? '', stored, count, why }
}

describe('an open policy tells the prover what the Tier 2 review will make of its round', () => {
  for (const [name, round] of [
    ['a foreign read of a minted value', { ...read, script: crossScript(false) }],
    ['a write its object owner read before and after', editRound()],
  ] as const)
    test(`live_effect: ${name} is sent on to siblings`, async () => {
      const { hint, stored, count, why } = await openRound(round)
      assert.equal(stored.kind, 'live_effect', why)
      assert.ok((count('live_effect') ?? 0) > 0, why)
      assert.ok(hint.includes(QUALIFIES) && hint.includes(MOVE_ON), why)
      assert.ok(!hint.includes('NOT '), why)
    })

  test('served_only: a readback that never shows the value as sent is no witness, so the hint names the missing leg', async () => {
    const { hint, stored, count, why } = await openRound(editRound(serveRewritten))
    assert.ok(stored.kind === 'live_effect' && stored.effect.kind === 'accepted_write', why)
    assert.ok((count('source_only') ?? 0) > 0, why)
    assert.ok(hint.includes(`${NOT_YET} (served_only)`), why)
    assert.match(
      hint,
      /2xx twice before the mutation, .* once after it, .* must show the exact value the write sent/,
    )
    assert.ok(!hint.includes(QUALIFIES) && !hint.includes(MOVE_ON), why)
  })

  test('refused: a read after a grant that lifted its refusal names the reason the review refuses it for', async () => {
    const { hint, stored, why } = await openRound(liftedRound)
    assert.ok(stored.kind === 'refused', why)
    assert.equal(stored.reason, 'intervening_state_pollution', why)
    assert.ok(hint.includes(`${NOT_SEALED} (${stored.reason}): ${stored.detail}. Next move: `), why)
    assert.match(hint, NEXT_MOVES[stored.reason], why)
    assert.ok(!hint.includes(QUALIFIES) && !hint.includes(MOVE_ON), why)
  })

  test('live_effect: a read after a grant is admitted, and the reviewer is shown the grant', async () => {
    const { capsule, hint, stored, count, why } = await openRound(grantedRound)
    assert.equal(stored.kind, 'live_effect', why)
    assert.ok((count('live_effect') ?? 0) > 0, why)
    assert.ok(hint.includes(QUALIFIES) && !hint.includes('NOT '), why)
    const { refused, shown } = grantReadingOf(capsule)
    assert.equal(refused, null, why)
    assert.deepEqual(
      shownEventsOf(capsule, shown),
      ['PUT /api/members/usr_mia_41c7/role -> 200'],
      why,
    )
  })

  test('neutral: a round no core judged has no capsule to read, so its hint claims neither', async () => {
    const { out, counters, why } = await proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE },
      ...{ script: readScript(false), guard: 'none' },
    })
    const lane = 'coding_prove.authz.wire_rbac'
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.ok((counters[`${lane}.effect_policy_open.missing_canonical_wire_403`] ?? 0) > 0, why)
    assert.ok((counters[`${lane}.live_intake.unread`] ?? 0) > 0, why)
    assert.ok(out.hint?.includes(NEUTRAL), why)
    assert.doesNotMatch(out.hint ?? '', /sealed for Tier 2|qualifies/)
  })
})

describe('the reading only words a hint', () => {
  test('a capsule that cannot be sealed reads as the neutral hint and never throws', () => {
    const intake = liveIntakeOf(() => {
      throw new Error('unsealable')
    }, 'run')
    assert.deepEqual(intake, { kind: 'unread' })
    assert.equal(liveIntakeHintOf(intake), NEUTRAL)
  })

  test('every refusal names its reason, its detail and a next move of its own', () => {
    const reasons = Object.keys(NEXT_MOVES) as ThinWireRefusalReason[]
    assert.equal(reasons.length, 7)
    const moves = reasons.map(reason => {
      const hint = liveIntakeHintOf({ kind: 'refused', reason, detail: 'what was seen' })
      const prefix = `${NOT_SEALED} (${reason}): what was seen. Next move: `
      assert.ok(hint.startsWith(prefix), hint)
      const move = hint.slice(prefix.length)
      assert.match(move, NEXT_MOVES[reason])
      assert.ok(!hint.includes(QUALIFIES) && !hint.includes(MOVE_ON), hint)
      return move
    })
    assert.equal(new Set(moves).size, reasons.length)
  })

  test('an ordinary answer or write of a defect claim asks for no further read', () => {
    for (const kind of ['bare_answer', 'bare_delta'] as const) {
      const witness: SourceOnlyWitness = { kind, probeExchangeId: 'p', status: 200 }
      const hint = liveIntakeHintOf({ kind: 'source_only', witness, bearing: 'wire_only' })
      assert.ok(hint.startsWith(`${NOT_YET} (${kind})`), hint)
      assert.ok(
        hint.endsWith(
          'a safe implementation ' + (kind === 'bare_answer' ? 'serves as well.' : 'does as well.'),
        ),
        hint,
      )
    }
  })
})
