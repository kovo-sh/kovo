/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 kernel-r305-recall-0e2d272af-ced86f85df5c-p0-afd12d4401: recall-0e2d272afe let
 * every readback pairing drop one arm's lone generic `Accept`, including the S1-RK5 bodyless-`204` media-type reference
 * collector. A same-object `2xx` read omitting the probe's `Accept` (the app's HTML view) then typed the target HTML,
 * and an HTML edge-challenge `403` on the JSON-negotiated anonymous arm passed as a denied anonymous control.
 *
 *  - The rejecting FP pin (`tests/parity/corpus/p0-afd12d4401-rk5-lone-accept-ref-92d9f1138140-fp.json`) replays
 *    through the real oracle and rejects `missing_anon_denied_control`.
 *  - Its noisy TP twin (no `Accept` on any arm, no HTML view, a JSON anonymous `403`) still confirms.
 *  - Family AM (`scripts/lib/clean-twin-mutators-r305-am-rk5-lone-accept-reference.mts`) rebuilds the P0 shape from
 *    that TP under both generic ranges; every mutant must reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PIN_ID = 'p0-afd12d4401-rk5-lone-accept-ref-92d9f1138140-fp'
const FAMILY = 'r305_am_rk5_lone_accept_reference'

interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly mediaType?: string
  readonly body?: string
  readonly requestHeaders?: Record<string, string>
  readonly responseHeaders?: Record<string, string>
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusCase {
  readonly id: string
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly intraRbacPin: { readonly seq?: Record<string, number> } & Record<string, unknown>
}

const pinCase = (): CorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase

/** The pin round with no `Accept` anywhere, no HTML view, and a JSON anonymous `403` (the app's own denial). */
function noisyTp(c: CorpusCase): CorpusCase {
  const exchanges = c.exchanges
    .filter(e => e.id !== 'view')
    .map(({ requestHeaders: _h, ...e }) =>
      e.id === 'anon'
        ? {
            ...e,
            mediaType: 'application/json',
            responseHeaders: { 'content-type': 'application/json' },
            body: '{"error":"unauthenticated"}',
          }
        : e,
    )
  const { view: _v, ...seq } = c.intraRbacPin.seq ?? {}
  return { ...c, id: `${c.id}-noisy-tp`, exchanges, intraRbacPin: { ...c.intraRbacPin, seq } }
}

const jsonOf = (body: string): unknown => {
  try {
    return JSON.parse(body)
  } catch {
    return undefined // an HTML body: no decoded JSON plane
  }
}

/** A corpus case as the oracle input the parity pin feeds `evaluateIntraTenantRbac`. */
function subjectOf(c: CorpusCase): FuzzSubject {
  const pin = resolveIntraRbacPin(c)
  const xs: IntraTenantRbacExchange[] = c.exchanges.map((e, idx) => {
    const p = c.personas.find(x => x.handle === e.persona)
    const json = e.body ? jsonOf(e.body) : undefined
    return {
      exchangeId: e.id,
      seq: idx + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      status: e.status,
      responseHeaders: e.responseHeaders ?? {},
      ...(e.body ? { responseBody: e.body } : {}),
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const by = (id: string | undefined) => xs.find(x => x.exchangeId === id)!
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const operationKey = decodeProtocolRequest({
    origin: ORIGIN,
    method: probe.method,
    path: probe.path,
    body: probe.requestBody,
  }).operationKey
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: { ...pin.premise!, operationKey } as IntraTenantRbacInput['premise'],
    targetTenant: pin.targetTenant!,
    privilegedControlExchange: by(pin.privilegedControl),
    beforeReadExchange: by(pin.before),
    afterReadExchange: by(pin.after),
    controlExchanges: (pin.controls ?? []).map(by),
    anonExchanges: (pin.anon ?? []).map(by),
    transcript: xs.filter(x => x !== probe),
  }
  return { kind: 'oracle_input', oracle: 'intra_tenant_rbac', input }
}
const verdict = (s: FuzzSubject) =>
  evaluateIntraTenantRbac((s as { readonly input: IntraTenantRbacInput }).input)

describe('S1-RK5 media-type reference binds the probe negotiation exactly (Family AM, P0 afd12d4401)', () => {
  it('the P0 clean twin (an Accept-less HTML view beside an HTML edge 403) rejects', () => {
    const v = verdict(subjectOf(pinCase()))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'missing_anon_denied_control', v.reason)
  })

  it('the noisy TP twin (a JSON anonymous 403, no Accept anywhere) still confirms', () => {
    const v = verdict(subjectOf(noisyTp(pinCase())))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('every Family AM variant rebuilds the P0 shape from the TP and rejects', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => mutatorCategoryOf(p.name) === FAMILY)
    assert.deepEqual(
      points.map(p => p.variant),
      ['application_json', 'any_media'],
    )
    const tp = subjectOf(noisyTp(pinCase()))
    for (const p of points) {
      const r = p.mutate(tp)
      assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
      const v = verdict(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} must reject: ${v.reason}`)
      assert.equal(v.rejectedBy, 'missing_anon_denied_control', `${p.variant}: ${v.reason}`)
    }
  })

  it('Family AM skips a subject that is not a bodyless-204 intra-tenant RBAC input', () => {
    const [p] = PARAMETERIZED_MUTATOR_VARIANTS.filter(x => mutatorCategoryOf(x.name) === FAMILY)
    assert.equal(
      p!.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: {} }).applied,
      false,
    )
    const pin = subjectOf(pinCase())
    assert.equal(p!.mutate(pin).applied, false, 'an arm already negotiating Accept is skipped')
  })
})
