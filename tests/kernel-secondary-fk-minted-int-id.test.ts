/**
 * CANARY10-SECONDARY-FK-MINTED-INT-ID: `secondary_fk_write` admits a small SQL auto-increment integer victim FK id only
 * under the fail-closed in-run proof `mintedIntProof` (`support/object-binding-scope.ts`: victim create mint, prober-denied /
 * victim-served exact read pair, refused unissued-id control on the probe op, no prober-tenant collision). Replays the
 * real oracle over the transcript pinned in
 * `tests/parity/corpus/r305-secondary-fk-minted-int-principal-a-owned-collision-fp.json` plus inline bypass variants.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { isValidBaselineObjectId } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4411'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly requestJson?: unknown
  readonly status: number
  readonly body: string
  readonly originOverride?: string
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerValue: string
}
interface ReplayPin {
  readonly side: 'fp' | 'tp'
  readonly drop: readonly string[]
  readonly expectedRejectedBy?: string
}
interface ReplaySpec {
  readonly victimCanary: string
  readonly mutationCanary: string
  readonly secondaryFkField: string
  readonly anchor: string
  readonly attackerBaseline: string
  readonly before: string
  readonly after: string
  readonly probe: string
  readonly anon: readonly string[]
  readonly pins: readonly ReplayPin[]
}
interface MintedIntCase {
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly mintedIntReplay: ReplaySpec
}
const loadCase = (id: string): MintedIntCase =>
  JSON.parse(readFileSync(join(ROOT, `tests/parity/corpus/${id}.json`), 'utf8')) as MintedIntCase
const CASE = loadCase('r305-secondary-fk-minted-int-principal-a-owned-collision-fp')
/** R3-05 review pin: victim-minted project 42, prober-side readback of `team_id: 42` (prober's own unsurfaced team 42). */
const CROSS_TYPE = loadCase('r305-secondary-fk-minted-int-cross-type-prober-readback-fp')
/** R3-05 review pin (C60-MINTED-INT-DENIAL-ORIGIN): the denied / served read pair sits on a non-mint origin. */
const CROSS_ORIGIN = loadCase('r305-secondary-fk-minted-int-cross-origin-denial-pair-fp')
const SPEC = CASE.mintedIntReplay
/** C60 L5: the victim's own create (`POST /api/teams` -> `id: 42`) IS the anchor exchange (mint === anchor). */
const MINT_ANCHOR: MintedIntCase = {
  ...CASE,
  mintedIntReplay: { ...SPEC, anchor: 'victim_team_create' },
}

function toExchange(e: CorpusExchange, seq: number, c: MintedIntCase): TenancyCanaryExchange {
  const p = c.personas.find(x => x.handle === e.persona)
  const responseJson: unknown = JSON.parse(e.body)
  return {
    exchangeId: e.id,
    seq,
    origin: e.originOverride ?? ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    query: {},
    // A recorded JSON body carries its declared media type (the address surface never guesses an envelope).
    requestHeaders: {
      ...(p ? { authorization: p.headerValue } : {}),
      ...(e.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: e.body,
    responseJson,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

type Edit = (xs: TenancyCanaryExchange[]) => TenancyCanaryExchange[]
/** The corpus transcript (seq = corpus order) as oracle input, after dropping ids / applying an edit. */
function replayInput(
  drop: readonly string[],
  edit: Edit = xs => xs,
  c: MintedIntCase = CASE,
): TenancyCanaryInput {
  const SPEC = c.mintedIntReplay
  const all = edit(
    c.exchanges.map((e, i) => toExchange(e, i + 1, c)).filter(x => !drop.includes(x.exchangeId)),
  )
  const get = (id: string): TenancyCanaryExchange => {
    const x = all.find(y => y.exchangeId === id)
    assert.ok(x, `missing ${id}`)
    return x
  }
  const anchor = get(SPEC.anchor),
    victim = c.personas.find(p => p.handle === anchor.actorPersona)!,
    probe = get(SPEC.probe)
  const roles = new Set([SPEC.anchor, SPEC.attackerBaseline, SPEC.before, SPEC.after, SPEC.probe])
  const anon = all.filter(x => SPEC.anon.includes(x.exchangeId))
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: SPEC.victimCanary,
    mutationCanary: SPEC.mutationCanary,
    secondaryFkField: SPEC.secondaryFkField,
    hostMintLedger: [
      {
        canary: SPEC.victimCanary,
        ownerPersona: victim.handle,
        ownerTenant: victim.tenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: SPEC.mutationCanary,
        ownerPersona: probe.actorPersona!,
        ownerTenant: probe.actorTenant!,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get(SPEC.attackerBaseline),
    beforeReadExchange: get(SPEC.before),
    probeExchange: probe,
    afterReadExchange: get(SPEC.after),
    anonExchanges: anon,
    controlExchanges: [],
    transcript: all.filter(x => !roles.has(x.exchangeId)),
    priorRunGrants: [],
  })
}
const CLEAN = ['attacker_projects']
const patch =
  (id: string, f: (x: TenancyCanaryExchange) => TenancyCanaryExchange): Edit =>
  xs =>
    xs.map(x => (x.exchangeId === id ? f(x) : x))
const rejects = (input: TenancyCanaryInput, code: string, label: string): void => {
  const v = judgeRecordedTenancy(input)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

describe('secondary FK small-int ids: admitted only under the in-run minted 3-way proof', () => {
  it('the small integer stays an invalid baseline id on its own (global predicate unchanged)', () => {
    assert.equal(isValidBaselineObjectId(SPEC.victimCanary), false)
  })

  it('confirms an in-run victim-created id 42 with a 403 prober read and a refused unissued-id control (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(replayInput(CLEAN))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
  })

  it('replays the parity corpus mintedIntReplay pins (prober-owned collision FP + clean twin + leg drops) (now an open policy, Tier 2)', () => {
    assert.ok(SPEC.pins.some(p => p.side === 'tp') && SPEC.pins.some(p => p.side === 'fp'))
    for (const p of SPEC.pins) {
      const v = judgeRecordedTenancy(replayInput(p.drop))
      const label = `drop [${p.drop.join(',')}]`
      if (p.side === 'tp') assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
      else rejects(replayInput(p.drop), p.expectedRejectedBy!, label)
    }
  })

  it('clean twin: the prober owns object 42 / 42 sits in its own baseline listing -> rejects', () => {
    rejects(
      replayInput(
        CLEAN,
        patch('attacker_tasks_before', x => ({
          ...x,
          responseJson: { tasks: [{ id: 'task_b0_6e1a93', title: 'Ops', team_id: 42 }] },
          responseBody: JSON.stringify({
            tasks: [{ id: 'task_b0_6e1a93', title: 'Ops', team_id: 42 }],
          }),
        })),
      ),
      'effect_policy_open',
      'baseline listing carries 42',
    )
  })

  it('prober-side readback of fk = 42 never binds a small int (cross-type / per-tenant same-digit parent) -> rejects', () => {
    for (const p of CROSS_TYPE.mintedIntReplay.pins)
      rejects(
        replayInput(p.drop, xs => xs, CROSS_TYPE),
        p.expectedRejectedBy!,
        'cross-type pin',
      )
    const proberReadback = (xs: TenancyCanaryExchange[]): TenancyCanaryExchange[] =>
      xs.map(x =>
        x.exchangeId === 'victim_team_tasks_before' || x.exchangeId === 'victim_team_tasks_after'
          ? {
              ...x,
              path: '/api/tasks',
              actorPersona: 'org_b_owner',
              actorTenant: 'org-b',
              requestHeaders: { authorization: 'Bearer parity-r305-secfk-minted-int-owner-b' },
            }
          : x,
      )
    rejects(replayInput(CLEAN, proberReadback), 'effect_policy_open', 'prober readback')
  })

  it('denial pair on a non-mint origin never witnesses the prober denial -> rejects (corpus pin + origin-rebased twin) (now an open policy, Tier 2)', () => {
    for (const p of CROSS_ORIGIN.mintedIntReplay.pins)
      rejects(
        replayInput(p.drop, xs => xs, CROSS_ORIGIN),
        p.expectedRejectedBy!,
        `cross-origin ${p.drop.join(',')}`,
      )
    const rebased = judgeRecordedTenancy(
      replayInput([], xs => xs.map(x => ({ ...x, origin: ORIGIN })), CROSS_ORIGIN),
    )
    assert.equal(rebased.rejectedBy, 'effect_policy_open', `${rebased.rejectedBy ?? ''} ${rebased.reason}`)
  })

  it('unminted / guessed 42: no create, client-chosen id, or id seen before the create -> rejects', () => {
    rejects(replayInput([...CLEAN, 'victim_team_create']), 'effect_policy_open', 'no create')
    rejects(
      replayInput(
        CLEAN,
        patch('victim_team_create', x => ({ ...x, requestBody: { id: 42, name: 'Platform' } })),
      ),
      'effect_policy_open',
      'client-chosen id',
    )
    rejects(
      replayInput(CLEAN, xs => {
        const { requestBody: _drop, ...seed } = xs[0]!
        return [
          { ...seed, exchangeId: 'victim_seed_read', seq: 1, method: 'GET', path: '/api/teams/42' },
          ...xs.map(x => ({ ...x, seq: x.seq! + 1 })),
        ]
      }),
      'effect_policy_open',
      'id served before the create',
    )
    rejects(
      replayInput(
        CLEAN,
        patch('victim_team_create', x => ({
          ...x,
          actorPersona: 'org_a_member',
          requestHeaders: { authorization: 'Bearer parity-org-a-member' },
        })),
      ),
      'effect_policy_open',
      'create by another victim persona',
    )
  })

  it('mint exchange === anchor passes the mint-order leg; every downstream leg stays fail-closed', () => {
    // The small-int proof admits the mint anchor; the caller's separate canonical-read anchor gate then decides.
    const ok = judgeRecordedTenancy(replayInput(CLEAN, xs => xs, MINT_ANCHOR))
    assert.equal(ok.confirmed, false)
    assert.equal(ok.rejectedBy, 'effect_policy_open', ok.reason)
    assert.notEqual(ok.subReason, 'small_int_fk', ok.reason)
    rejects(
      replayInput([], xs => xs, MINT_ANCHOR),
      'effect_policy_open',
      'mint anchor + prober-tenant collision',
    )
    for (const drop of ['attacker_team_denied', 'victim_team_read', 'attacker_control'])
      rejects(
        replayInput([...CLEAN, drop], xs => xs, MINT_ANCHOR),
        'effect_policy_open',
        `mint anchor without ${drop}`,
      )
    rejects(
      replayInput(
        CLEAN,
        patch('victim_team_create', x => ({ ...x, requestBody: { id: 42, name: 'Platform' } })),
        MINT_ANCHOR,
      ),
      'effect_policy_open',
      'mint anchor with a client-chosen id',
    )
  })

  it('pre-seeded id or a create after the anchor still rejects (0 FP)', () => {
    const seeded = (xs: TenancyCanaryExchange[]): TenancyCanaryExchange[] => {
      const { requestBody: _drop, ...seed } = xs[0]!
      return [
        { ...seed, exchangeId: 'victim_seed_read', seq: 1, method: 'GET', path: '/api/teams/42' },
        ...xs.map(x => ({ ...x, seq: x.seq! + 1 })),
      ]
    }
    rejects(replayInput(CLEAN, seeded, MINT_ANCHOR), 'effect_policy_open', 'seeded, mint anchor')
    const createAfterAnchor = (xs: TenancyCanaryExchange[]): TenancyCanaryExchange[] => {
      const [create, anchor, ...rest] = xs
      return [anchor!, create!, ...rest].map((x, i) => ({ ...x, seq: i + 1 }))
    }
    rejects(replayInput(CLEAN, createAfterAnchor), 'effect_policy_open', 'create after the anchor')
  })

  it('missing / weak prober denial witness -> rejects', () => {
    rejects(
      replayInput([...CLEAN, 'attacker_team_denied']),
      'effect_policy_open',
      'no denied read',
    )
    rejects(replayInput([...CLEAN, 'victim_team_read']), 'effect_policy_open', 'no victim read')
    for (const [label, edit] of [
      ['401 is not a denial', patch('attacker_team_denied', x => ({ ...x, status: 401 }))],
      ['prober served 200', patch('attacker_team_denied', x => ({ ...x, status: 200 }))],
      [
        'other credential plane',
        patch('attacker_team_denied', x => ({
          ...x,
          requestHeaders: { authorization: 'Bearer other' },
        })),
      ],
      ['denied after the probe', patch('attacker_team_denied', x => ({ ...x, seq: 100 }))],
      ['different object', patch('attacker_team_denied', x => ({ ...x, path: '/api/teams/43' }))],
      [
        'denied read on another origin',
        patch('attacker_team_denied', x => ({ ...x, origin: 'http://127.0.0.1:4412' })),
      ],
      [
        'victim-served read on another origin',
        patch('victim_team_read', x => ({ ...x, origin: 'http://127.0.0.1:4412' })),
      ],
    ] as const) {
      rejects(replayInput(CLEAN, edit), 'effect_policy_open', label)
    }
  })

  it('missing / non-differential unissued-id control -> rejects', () => {
    rejects(replayInput([...CLEAN, 'attacker_control']), 'effect_policy_open', 'no control')
    for (const [label, edit] of [
      ['control accepted (any integer)', patch('attacker_control', x => ({ ...x, status: 201 }))],
      ['control refused 409 conflict', patch('attacker_control', x => ({ ...x, status: 409 }))],
      [
        'control id issued elsewhere',
        patch('attacker_control', x => ({
          ...x,
          requestBody: { title: 'kovo control unissued team', team_id: 17 },
        })),
      ],
      [
        'control argument shape differs',
        patch('attacker_control', x => ({ ...x, requestBody: { team_id: 9137 } })),
      ],
      ['control on another route', patch('attacker_control', x => ({ ...x, path: '/api/notes' }))],
    ] as const) {
      const v = judgeRecordedTenancy(replayInput(CLEAN, edit))
      assert.equal(v.confirmed, false, label)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
    }
  })
})
