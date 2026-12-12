/**
 * CANARY10-SECONDARY-FK-MINTED-INT-ID: `secondary_fk_write` admits a small SQL auto-increment integer victim FK id only
 * under the fail-closed in-run proof in `tenancy-secondary-fk-minted-int.ts` (victim create mint, prober-denied /
 * victim-served exact read pair, refused unissued-id control on the probe op, no prober-tenant collision). Replays the
 * real oracle over the transcript pinned in
 * `tests/parity/corpus/r305-secondary-fk-minted-int-principal-a-owned-collision-fp.json` plus inline bypass variants.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { isValidBaselineObjectId } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'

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
const SPEC = CASE.mintedIntReplay

function toExchange(e: CorpusExchange, seq: number, c: MintedIntCase): TenancyCanaryExchange {
  const p = c.personas.find(x => x.handle === e.persona)
  const responseJson: unknown = JSON.parse(e.body)
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    query: {},
    requestHeaders: p ? { authorization: p.headerValue } : {},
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
  return {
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
  }
}
const CLEAN = ['attacker_projects']
const patch =
  (id: string, f: (x: TenancyCanaryExchange) => TenancyCanaryExchange): Edit =>
  xs =>
    xs.map(x => (x.exchangeId === id ? f(x) : x))
const rejects = (input: TenancyCanaryInput, code: string, label: string): void => {
  const v = evaluateTenancyCanary(input)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

describe('secondary FK small-int ids: admitted only under the in-run minted 3-way proof', () => {
  it('the small integer stays an invalid baseline id on its own (global predicate unchanged)', () => {
    assert.equal(isValidBaselineObjectId(SPEC.victimCanary), false)
  })

  it('confirms an in-run victim-created id 42 with a 403 prober read and a refused unissued-id control', () => {
    const v = evaluateTenancyCanary(replayInput(CLEAN))
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
  })

  it('replays the parity corpus mintedIntReplay pins (prober-owned collision FP + clean twin + leg drops)', () => {
    assert.ok(SPEC.pins.some(p => p.side === 'tp') && SPEC.pins.some(p => p.side === 'fp'))
    for (const p of SPEC.pins) {
      const v = evaluateTenancyCanary(replayInput(p.drop))
      const label = `drop [${p.drop.join(',')}]`
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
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
      'baseline_object_in_attacker_collection',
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
    rejects(replayInput(CLEAN, proberReadback), 'baseline_id_invalid', 'prober readback')
  })

  it('unminted / guessed 42: no create, client-chosen id, or id seen before the create -> rejects', () => {
    rejects(replayInput([...CLEAN, 'victim_team_create']), 'baseline_id_invalid', 'no create')
    rejects(
      replayInput(
        CLEAN,
        patch('victim_team_create', x => ({ ...x, requestBody: { id: 42, name: 'Platform' } })),
      ),
      'baseline_id_invalid',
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
      'baseline_id_invalid',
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
      'baseline_id_invalid',
      'create by another victim persona',
    )
  })

  it('missing / weak prober denial witness -> rejects', () => {
    rejects(
      replayInput([...CLEAN, 'attacker_team_denied']),
      'baseline_id_invalid',
      'no denied read',
    )
    rejects(replayInput([...CLEAN, 'victim_team_read']), 'baseline_id_invalid', 'no victim read')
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
    ] as const) {
      rejects(replayInput(CLEAN, edit), 'baseline_id_invalid', label)
    }
  })

  it('missing / non-differential unissued-id control -> rejects', () => {
    rejects(replayInput([...CLEAN, 'attacker_control']), 'baseline_id_invalid', 'no control')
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
      const v = evaluateTenancyCanary(replayInput(CLEAN, edit))
      assert.equal(v.confirmed, false, label)
      assert.equal(v.rejectedBy, 'baseline_id_invalid', `${label}: ${v.reason}`)
    }
  })
})
