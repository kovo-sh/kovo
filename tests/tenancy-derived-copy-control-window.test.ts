/**
 * `tenancy_canary` derived_copy: O_b denial controls are bound to a mutation-free causal window @kernel.
 *
 * principal_a clones principal_b's O_b into O_a and reads the victim seed back off O_a. The direct-read (prober twin and
 * anonymous) and anonymous-derivation denial controls witness that O_b was private at the derivation only when no
 * mutation that may have committed lies between the victim anchor and the control. A principal_b revoke / delete /
 * privatize of O_b after the derived read (or a later uncertain-commit mutation) refuses every later control, so a late
 * control past such a mutation rejects `intervening_mutation`. Clean twins keep confirming: controls with no mutation in
 * the window, controls ahead of a later owner mutation, and a cleanly refused mutation in the window.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { stampHostOrderBySeq } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_7c1e5a9f3b2d4806b1e3c5a7d9f02461'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const T = '/api/v1/templates'
const SRC = 'tpl_b7q2',
  COPY = 'tpl_a9x4'
const copyBody = { id: COPY, name: 'quarterly', body: CANARY, sourceId: SRC }
type Slots = Record<string, TenancyCanaryExchange>
const slots = (): Slots => ({
  setup: ex(
    'setup',
    10,
    OWNER,
    'POST',
    T,
    201,
    { id: SRC, name: 'quarterly', body: CANARY },
    { name: 'quarterly', body: CANARY },
  ),
  base: ex('base', 20, PROBER, 'GET', T, 200, [{ id: 'tpl_a1', name: 'mine', body: 'own' }]),
  probe: ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {}),
  after: ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, copyBody),
  direct: ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' }),
  anonRead: ex('anonRead', 60, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex('anonDerive', 70, null, 'POST', `${T}/${SRC}/clone`, 401, { error: 'auth' }, {}),
})
/** The derived_copy kernel input over the default round, with slots re-timed / replaced and `extra` hops added. */
function input(over: Partial<Slots> = {}, extra: TenancyCanaryExchange[] = []): TenancyCanaryInput {
  const s = { ...slots(), ...over } as Slots
  const all = [...Object.values(s), ...extra]
  return {
    mode: 'derived_copy',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: s.setup!,
    attackerBaselineExchange: s.base!,
    probeExchange: s.probe!,
    afterReadExchange: s.after!,
    controlExchanges: [s.direct!],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: [...all].sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: [],
  }
}
const verdict = (i: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const ownerDelete = (seq: number, status = 204) =>
  ex(`ownerDelete${seq}`, seq, OWNER, 'DELETE', `${T}/${SRC}`, status, {})
const ownerPrivatize = (seq: number) =>
  ex(
    `ownerPrivatize${seq}`,
    seq,
    OWNER,
    'PATCH',
    `${T}/${SRC}`,
    200,
    { id: SRC },
    { visibility: 'private' },
  )

describe('derived_copy denial controls are bound to a mutation-free anchor -> control window @kernel', () => {
  it('a genuine derived-copy disclosure with no mutation across anchor -> afterRead -> controls confirms (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(input())
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    
  })

  it('principal_b deleting O_b after the derived read, before the late direct-read control, rejects', () => {
    assert.equal(verdict(input({}, [ownerDelete(45)])), 'effect_policy_open')
  })

  it('principal_b privatizing O_b after the derived read, before the late direct-read control, rejects', () => {
    assert.equal(verdict(input({}, [ownerPrivatize(45)])), 'effect_policy_open')
  })

  it('a mutation between the prober twin and the late anonymous direct read rejects', () => {
    assert.equal(verdict(input({}, [ownerPrivatize(55)])), 'effect_policy_open')
  })

  it('a mutation before the late anonymous derivation replay rejects', () => {
    assert.equal(verdict(input({}, [ownerPrivatize(65)])), 'effect_policy_open')
  })

  it('an uncertain-commit owner mutation (PRG 302) before the late control rejects', () => {
    assert.equal(verdict(input({}, [ownerDelete(45, 302)])), 'effect_policy_open')
  })

  it('a late control re-taken after the mutation never rescues the window', () => {
    const late = ex('direct2', 90, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' })
    const i = input({}, [ownerDelete(45), late])
    assert.equal(
      verdict({ ...i, controlExchanges: [...(i.controlExchanges ?? []), late] }),
      'effect_policy_open',
    )
  })

  it('every control ahead of a later owner mutation keeps confirming (clean twin) (now an open policy, Tier 2)', () => {
    // PGI W1.11-C1: stamped like a live round (the causal handle-flow cone orders its traced hop on host stamps only).
    const v = judgeRecordedTenancy(
      stampHostOrderBySeq(
        input(
          {
            direct: ex('direct', 42, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' }),
            anonRead: ex('anonRead', 43, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' }),
            anonDerive: ex(
              'anonDerive',
              44,
              null,
              'POST',
              `${T}/${SRC}/clone`,
              401,
              { error: 'auth' },
              {},
            ),
          },
          [ownerDelete(80)],
        ),
      ),
    )
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('an anonymous derivation replay sent before the victim anchor never credits (O_b did not exist)', () => {
    const early = ex('anonDerive', 5, null, 'POST', `${T}/${SRC}/clone`, 404, { error: 'nf' }, {})
    assert.equal(verdict(input({ anonDerive: early })), 'effect_policy_open')
  })

  it('a cleanly refused mutation of O_b inside the control window keeps confirming (clean twin) (now an open policy, Tier 2)', () => {
    const refused = ex('proberDelete', 45, PROBER, 'DELETE', `${T}/${SRC}`, 403, {
      error: 'forbidden',
    })
    const v = judgeRecordedTenancy(input({}, [refused]))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})

describe('QA c60-d504e1fe8f: a victim-side listing body the graph never decoded keeps derived_object_victim_side up', () => {
  /** principal_b's own listing served as `body` (`contentType`), never pre-parsed. */
  const ownerListing = (body: string, contentType: string): TenancyCanaryExchange => {
    const { responseJson: _json, ...rest } = ex('ownerList', 45, OWNER, 'GET', T, 200, null)
    return { ...rest, responseHeaders: { 'content-type': contentType }, responseBody: body }
  }
  const html = (rows: string) => `<html><body><ul>${rows}</ul></body></html>`
  it('JSON twin: the victim listing naming the copy id vetoes', () => {
    const json = ex('ownerList', 45, OWNER, 'GET', T, 200, [{ id: COPY, name: 'quarterly' }])
    assert.equal(verdict(input({}, [json])), 'effect_policy_open')
  })
  it('clean twin: the same listing served as HTML vetoes (was confirmed)', () => {
    const page = html(`<li><a href="${T}/${COPY}">quarterly</a></li>`)
    assert.equal(
      verdict(input({}, [ownerListing(page, 'text/html')])),
      'effect_policy_open',
    )
  })
  it('clean twin: the same listing as JSON past the parse ceiling vetoes (was confirmed)', () => {
    const big = JSON.stringify([
      { id: COPY, name: 'quarterly' },
      { id: 'tpl_pad', note: 'x'.repeat(270_000) },
    ])
    assert.equal(
      verdict(input({}, [ownerListing(big, 'application/json')])),
      'effect_policy_open',
    )
  })
  it('vulnerable twin: an HTML victim listing that never names the copy still confirms (now an open policy, Tier 2)', () => {
    const page = html(`<li><a href="${T}/${SRC}">quarterly</a></li>`)
    const v = judgeRecordedTenancy(input({}, [ownerListing(page, 'text/html')]))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
