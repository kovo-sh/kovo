/**
 * `tenancy_canary` 1a collection-`Location` PRG binding over flash-slot sightings @kernel (R3-05 P0 16490713db).
 *
 * `ownerReads` is the positive readback set (never a flash slot) AND the 1a ambiguity veto. When `flashSlot` became stricter
 * (only the mutation's PRG landing or a same-page re-render consumes one-shot session data), a show page of ANOTHER id that
 * renders the canary from its flash slot dropped out of the veto: id A's page stays a sighting of the canary, yet only B's
 * re-render anchored, so B bound alone and a cross-tenant read of B confirmed. A stricter flash-slot consumer must only move
 * verdicts toward rejection: every canary-rendering owner show page below the collection (flash slots included) still counts
 * toward the one-distinct-id requirement, while only a non-flash read anchors the binding.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_6e2a9c4f1d8b47a3c5e0f7d2b9a4c618'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
type Actor = typeof OWNER | null
interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly path: string
  readonly method?: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
const ex = (s: Spec): TenancyCanaryExchange => ({
  exchangeId: s.id,
  seq: s.seq,
  origin: ORIGIN,
  method: s.method ?? 'GET',
  path: s.path,
  requestHeaders: {
    ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
    ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
  },
  ...(s.form ? { requestBody: s.form } : {}),
  status: s.status ?? 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...s.headers },
  responseBody: s.html ?? '',
  actorPersona: s.actor?.persona ?? null,
  actorTenant: s.actor?.tenant ?? null,
  actorRole: s.actor ? 'owner' : null,
  credentialFingerprint: s.actor ? (s.fp ?? 'fp-b1') : null,
})
const page = (body: string): string => `<html><body><main>${body}</main></body></html>`
const show = (id: string, seq: number, path: string): Spec => ({
  id,
  seq,
  actor: OWNER,
  path,
  html: page(`<h1>Item</h1><p>${CANARY}</p>`),
})

/**
 * The owner creates into `/items/new`, which `302`s to the digit-free collection `/items/`; the landing is canary-free.
 * `sighting`: before re-rendering `/items/4` twice, the owner opens `/items/7`, which renders the canary from its flash slot.
 */
function verdict(sighting: boolean): string {
  const steps: Spec[] = [
    {
      id: 'setup',
      seq: 10,
      actor: OWNER,
      method: 'POST',
      path: '/items/new',
      status: 302,
      form: `title=${CANARY}`,
      headers: { location: '/items/', 'set-cookie': 'sessionid=r1; HttpOnly' },
      fp: 'fp-b0',
    },
    { id: 'landing', seq: 11, actor: OWNER, path: '/items/', html: page('<p>Saved</p>') },
    ...(sighting ? [show('other', 12, '/items/7')] : []),
    show('first', 13, '/items/4'),
    show('again', 14, '/items/4'),
  ]
  const xs = steps.map(ex)
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    path: '/items/4',
    html: page(`<h1>Item</h1><p>${CANARY}</p>`),
    fp: 'fp-a1',
  })
  const anon = ex({
    id: 'anon',
    seq: 40,
    actor: null,
    path: '/items/4',
    status: 302,
    headers: { location: '/login/' },
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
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
    victimSetupExchange: xs[0]!,
    probeExchange: probe,
    controlExchanges: [],
    anonExchanges: [anon],
    transcript: [...xs, anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('1a collection-Location PRG: flash-slot sightings of another id stay in the ambiguity veto', () => {
  it('one id re-rendered twice below the collection binds and confirms (control)', () => {
    assert.equal(verdict(false), 'confirmed')
  })
  it('another id rendering the canary from its flash slot keeps the binding ambiguous', () => {
    assert.equal(verdict(true), 'victim_object_binding_missing')
  })
})
