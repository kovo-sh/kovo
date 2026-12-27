/**
 * @kernel R3-05 pmr-9b0f19fe3e9f: `exactTargetRefusals` (VOBM-A in-place exact-target read) exempts from the foreign-sighting
 * veto only the pk-free third-tenant refusals (`denied`), as `compoundTenantParentSwap` does: a `404` page that echoes the
 * object id is a sighting, so the binding fails closed. The clean exact-target TP (pk-free `404`) still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const TP = 'r305-vobm-a-inplace-seed-read-exact-tp'
const FP = 'r305-vobm-a-inplace-exact-refusal-names-pk-9b0f19fe3e9f-fp'

interface CorpusCase {
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: {
    id: string
    arm: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders: Record<string, string>
    body: string
    requestHeaders?: Record<string, string>
  }[]
  tenancyPin: {
    anchor: string
    anon: string[]
    rawRequestBodies: Record<string, string>
    fingerprints: Record<string, string>
  }
}

const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

/** The parity-pin tenancy `read` replay (`kernel-parity-pin.test.ts` `tenancyVerdict`) for these two pins. */
function verdict(c: CorpusCase): string {
  const pin = c.tenancyPin
  const xs = c.exchanges.map((ex, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === ex.persona)
    const raw = pin.rawRequestBodies[ex.id],
      fp = pin.fingerprints[ex.id]
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...ex.requestHeaders },
      ...(raw === undefined ? {} : { requestBody: raw }),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(fp === undefined ? {} : { credentialFingerprint: fp }),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(e => e.exchangeId === id)!
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(pin.anchor)
  const vc = /kovo_tc_[0-9a-f]{32}/.exec(pin.rawRequestBodies[pin.anchor] ?? '')![0]
  const v = judgeRecordedTenancy({
    mode: 'read',
    priorRunGrants: [],
    victimCanary: vc,
    hostMintLedger: [
      {
        canary: vc,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: pin.anon.map(get),
    controlExchanges: [],
    transcript: xs.filter(e => e !== anchor && e !== probe),
  })
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}

test('exact-target refusal: a pk-free third-tenant 404 is a veto-exempt boundary denial (TP confirms)', () => {
  assert.equal(verdict(load(TP)), 'authz_effect/effect_policy_open')
})

test('exact-target refusal: a third-tenant 404 echoing the pk is a sighting, never exempt (FP fails closed)', () => {
  const c = load(FP)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(verdict(c), 'authz_effect/effect_policy_open')
})
