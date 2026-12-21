/**
 * KFIX-B fix-forward (R3-05 P0 37ae26149a48): `strictDenialRedirect` (`support/object-binding-minted-int-legs.ts`)
 * resolves a relative `Location` against the request target (RFC 3986 §5.2), never the bare origin. A same-path
 * re-address spelled as a query-only (`?view=readonly`), fragment-only (`#readonly`) or self-relative
 * (`42?view=readonly`) reference is the object's own address, so it never reads as a root path-prefix bounce and is
 * never credited as the prober denial in `deniedReadPair`; the verdict no longer depends on `Location` spelling.
 * Replays the real oracle over every `mintedIntReplay` variant of
 * `tests/parity/corpus/r305-kfix-b-relative-same-path-location-37ae26149a48-fp.json` and pins the pure classifier.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  strictDenialRedirect,
  type RedirectWire,
} from '../src/server/kernel/support/object-binding-minted-int-legs.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

const ORIGIN = 'http://127.0.0.1:4411'
// The authored pin plus the independent reviewer's pin (a relative parent bounce that still names the key).
const CASE_IDS = [
  'r305-kfix-b-relative-same-path-location-37ae26149a48-fp',
  'r305-kfix-b-relative-parent-bounce-names-key-fp',
] as const

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly requestJson?: unknown
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
}
interface Variant {
  readonly side: 'fp' | 'tp'
  readonly drop: readonly string[]
  readonly replace?: Readonly<Record<string, Partial<CorpusExchange>>>
  readonly expectedRejectedBy?: string
  readonly expectedSubReason?: string
}
interface PinCase {
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerValue: string
  }[]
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

const loadCase = (id: string): PinCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinCase

function inputOf(CASE: PinCase, v: Variant): TenancyCanaryInput {
  const spec = CASE.mintedIntReplay
  const all = CASE.exchanges
    .filter(e => !v.drop.includes(e.id))
    .map(e => ({ ...e, ...(v.replace?.[e.id] ?? {}) }))
    .map((e, i): TenancyCanaryExchange => {
      const p = CASE.personas.find(x => x.handle === e.persona)
      return {
        exchangeId: e.id,
        seq: i + 1,
        origin: ORIGIN,
        method: e.method,
        path: e.pathAndQuery,
        query: {},
        requestHeaders: {
          ...(p ? { authorization: p.headerValue } : {}),
          ...(e.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
        },
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        status: e.status,
        responseHeaders: e.responseHeaders,
        responseBody: e.body,
        ...(e.body === '' ? {} : { responseJson: JSON.parse(e.body) as unknown }),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
  const get = (id: string): TenancyCanaryExchange => {
    const x = all.find(y => y.exchangeId === id)
    assert.ok(x, `missing ${id}`)
    return x
  }
  const anchor = get(spec.anchor),
    probe = get(spec.probe)
  const victim = CASE.personas.find(p => p.handle === anchor.actorPersona)!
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

describe('strictDenialRedirect resolves a relative Location against the request target (corpus pin)', () => {
  for (const id of CASE_IDS)
    it(`${id}: re-addressing relative spellings reject, genuine key-free parent bounces confirm`, () => {
      const CASE = loadCase(id)
      assert.equal(CASE.expected.confirmed, false)
      assert.ok(
        CASE.covers.files.includes('src/server/kernel/support/object-binding-minted-int-legs.ts'),
      )
      const pins = CASE.mintedIntReplay.pins
      assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp' && !p.replace))
      for (const p of pins) {
        const label = JSON.stringify(p.replace ?? 'as recorded')
        const v = evaluateTenancyCanary(inputOf(CASE, p))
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
})

describe('strictDenialRedirect: relative references are spelling-invariant', () => {
  const wire = (target: string, location: string): RedirectWire => ({
    origin: ORIGIN,
    target,
    status: 302,
    locations: [location],
    refreshes: 0,
    setsCookie: false,
  })
  const hit = (target: string, location: string) =>
    strictDenialRedirect(wire(target, location), '42', 1)

  it('a same-path query / fragment / self / sub-route-sibling reference never qualifies', () => {
    for (const [target, location] of [
      ['/tasks/42', '?view=readonly'],
      ['/tasks/42', '#readonly'],
      ['/tasks/42', '?view=readonly#ro'],
      ['/tasks/42', '42?view=readonly'],
      ['/tasks/42/edit', '.'],
      ['/tasks/42/edit', './'],
      ['/tasks/42/edit', 'view'],
      ['/tasks/42/edit?x=1', '?'],
    ] as const)
      assert.equal(hit(target, location), null, `${target} -> ${location}`)
  })

  it('a relative reference resolving to a genuine key-free parent still qualifies, at the resolved path', () => {
    assert.equal(hit('/tasks/42', '.')?.pathname, '/tasks/')
    assert.equal(hit('/tasks/42/edit', '..')?.pathname, '/tasks/')
    assert.equal(hit('/tasks/42', '../tasks')?.pathname, '/tasks')
    assert.equal(hit('/tasks/42', '/tasks')?.pathname, '/tasks')
  })
})
