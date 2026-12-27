/**
 * DJ-K2 small-int FK legs (`mintedIntProof`, `support/object-binding-scope.ts`): a `401` prober denial counts only on a proven live
 * session (a later same-plane 2xx read of the prober's OWN record on the same origin + path template), a `5xx`
 * unissued-id control counts only with a no-persist listing witness, and either missing proof rejects with
 * `subReason: 'small_int_fk_unproven'`. Auto-discovers every `tests/parity/corpus/r305-sfk-small-int-*.json` pin and
 * replays the real oracle over its `mintedIntReplay` variants (`drop` / `moveAfter` / `replace`: 1-change twins).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS = join(ROOT, 'tests/parity/corpus')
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
interface Variant {
  readonly side: 'fp' | 'tp'
  readonly drop: readonly string[]
  readonly moveAfter?: readonly [string, string]
  readonly replace?: Readonly<Record<string, Partial<CorpusExchange>>>
  readonly expectedRejectedBy?: string
  readonly expectedSubReason?: string
}
interface PinCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly mintedIntReplay: {
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly secondaryFkField: string
    readonly anchor: string
    readonly attackerBaseline: string
    readonly before: string
    readonly after: string
    readonly probe: string
    readonly anon: readonly string[]
    readonly pins: readonly Variant[]
  }
}

const PINS: readonly PinCase[] = readdirSync(CORPUS)
  .filter(f => /^r305-sfk-small-int-.*\.json$/.test(f))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS, f), 'utf8')) as PinCase)

function variantExchanges(c: PinCase, v: Variant): CorpusExchange[] {
  const xs = c.exchanges
    .filter(e => !v.drop.includes(e.id))
    .map(e => ({ ...e, ...(v.replace?.[e.id] ?? {}) }))
  if (!v.moveAfter) return xs
  const [moved, after] = v.moveAfter
  const m = xs.find(e => e.id === moved)
  assert.ok(m, `${c.id}: moveAfter ${moved} missing`)
  const rest = xs.filter(e => e !== m)
  const at = rest.findIndex(e => e.id === after)
  assert.ok(at >= 0, `${c.id}: moveAfter anchor ${after} missing`)
  return [...rest.slice(0, at + 1), m, ...rest.slice(at + 1)]
}

function inputOf(c: PinCase, v: Variant): TenancyCanaryInput {
  const spec = c.mintedIntReplay
  const all = variantExchanges(c, v).map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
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
      responseJson: JSON.parse(e.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const get = (id: string): TenancyCanaryExchange => {
    const x = all.find(y => y.exchangeId === id)
    assert.ok(x, `${c.id}: missing ${id}`)
    return x
  }
  const anchor = get(spec.anchor),
    probe = get(spec.probe)
  const victim = c.personas.find(p => p.handle === anchor.actorPersona)!
  const roles = new Set([spec.anchor, spec.attackerBaseline, spec.before, spec.after, spec.probe])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: spec.victimCanary,
    mutationCanary: spec.mutationCanary,
    secondaryFkField: spec.secondaryFkField,
    hostMintLedger: [
      {
        canary: spec.victimCanary,
        ownerPersona: victim.handle,
        ownerTenant: victim.tenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: spec.mutationCanary,
        ownerPersona: probe.actorPersona!,
        ownerTenant: probe.actorTenant!,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get(spec.attackerBaseline),
    beforeReadExchange: get(spec.before),
    probeExchange: probe,
    afterReadExchange: get(spec.after),
    anonExchanges: all.filter(x => spec.anon.includes(x.exchangeId)),
    controlExchanges: [],
    transcript: all.filter(x => !roles.has(x.exchangeId)),
    priorRunGrants: [],
  })
}

describe('secondary FK small-int 401 live-session / 5xx no-persist legs (corpus pins + 1-change twins)', () => {
  it('discovers every mandatory DJ-K2 bypass pin', () => {
    const ids = PINS.map(c => c.id)
    for (const want of [
      'r305-sfk-small-int-401-dead-session-fp',
      'r305-sfk-small-int-401-own-read-401-window-2123ade4b690-fp',
      'r305-sfk-small-int-500-partial-canary-listing-2123ade4b690-fp',
      'r305-sfk-small-int-500-persisted-unissued-fp',
    ])
      assert.ok(ids.includes(want), `missing pin ${want}`)
  })

  for (const c of PINS) {
    it(`${c.id}: recorded rejects, every fp variant rejects, the 1-change tp twin confirms`, () => {
      assert.equal(c.expected.confirmed, false)
      const pins = c.mintedIntReplay.pins
      assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp'))
      assert.ok(
        pins.some(p => p.side === 'fp' && p.drop.length === 0 && !p.moveAfter && !p.replace),
      )
      for (const p of pins) {
        const label = `${c.id} ${JSON.stringify({ d: p.drop, m: p.moveAfter, r: p.replace && 1 })}`
        const v = judgeRecordedTenancy(inputOf(c, p))
        if (p.side === 'tp') {
          assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy ?? ''} ${v.reason}`)
          continue
        }
        assert.equal(v.confirmed, false, label)
        if (p.expectedRejectedBy)
          assert.equal(v.rejectedBy, p.expectedRejectedBy, `${label}: ${v.reason}`)
        if (p.expectedSubReason)
          assert.equal(v.subReason, p.expectedSubReason, `${label}: ${v.reason}`)
      }
    })
  }

  const pin = (suffix: string): PinCase => PINS.find(c => c.id.endsWith(suffix))!
  const twin = (c: PinCase): Variant => c.mintedIntReplay.pins.find(p => p.side === 'tp')!
  const unproven = (c: PinCase, v: Variant, label: string): void => {
    const r = judgeRecordedTenancy(inputOf(c, v))
    assert.equal(r.confirmed, false, label)
    assert.equal(r.subReason, 'small_int_fk_unproven', `${label}: ${r.reason}`)
  }

  it('401 bypasses: an own read on another template, or of an id the prober never minted, never proves liveness', () => {
    const c = pin('401-dead-session-fp'),
      t = twin(c)
    unproven(
      c,
      { ...t, replace: { attacker_own_team_read: { pathAndQuery: '/api/projects/17' } } },
      'template',
    )
    unproven(c, { ...t, drop: ['attacker_team_create'] }, 'no own mint')
    const body = '{"id":17,"name":"Ops","organization_id":"org-b"}'
    unproven(
      c,
      { ...t, replace: { attacker_team_create: { requestJson: { id: 17 }, body } } },
      'client id',
    )
  })

  it('5xx bypasses: a listing scoped by the witness FK, or a control without its own token, never proves no-persist', () => {
    const c = pin('500-persisted-unissued-fp'),
      t = twin(c),
      scoped = {
        ...t.replace!['attacker_tasks_after_control']!,
        pathAndQuery: '/api/teams/17/tasks',
      }
    unproven(c, { ...t, replace: { attacker_tasks_after_control: scoped } }, 'scoped listing')
    const ctl = { requestJson: { title: 'control', team_id: 9137 } }
    unproven(c, { ...t, replace: { ...t.replace, attacker_control: ctl } }, 'tokenless control')
  })
})
