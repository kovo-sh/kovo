/**
 * @kernel R3-05 P0 kernel-r305-dj-wire-anchor-s-418c64582fd9-p0-a48e71ab86: an in-place owner write that names the
 * prober's host-attested tenant ref or persona handle may hand the row to the prober (an audience change), so the
 * third-tenant refusal no longer tells a leak from an entitlement. The VOBM-A in-place leg (`htmlSeedReadBinding`, the
 * 303-back-to-itself shape) refuses it; the unchanged write still confirms (vulnerable twin). DJ-DBOP S3: the planted
 * `POST <row>/update` bridge (`dbPlantedInPlaceHtmlReadId`) is deleted, so only the 303 shape binds over HTTP.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const MISSING = 'tenancy_canary/victim_object_binding_missing'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
/** The host `DbPlant` custody handle: the planted pk rides the record page's terminal path segment. */
const CUSTODY = { carrier: { plane: 'path', index: 3, terminal: true } } as const

interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: CorpusEx[]
  tenancyPin: {
    mode: 'read'
    anchor: string
    anon: string[]
    rawRequestBodies: Record<string, string>
    fingerprints: Record<string, string>
    plantedRow: { table: string; pk: string }
  }
}

const load = (): CorpusCase =>
  JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r305-dj-wire-anchor-s3-legacy-plant-fp.json'),
      'utf8',
    ),
  ) as CorpusCase

function verdict(c: CorpusCase, custody: boolean): string {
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
  const vc = CANARY_RE.exec(pin.rawRequestBodies[pin.anchor] ?? '')![0]
  const plantedRow = (
    custody ? { ...pin.plantedRow, ...CUSTODY } : pin.plantedRow
  ) as HostCanaryMintRecord['plantedRow']
  const v = evaluateTenancyCanary({
    mode: pin.mode,
    priorRunGrants: [],
    victimCanary: vc,
    hostMintLedger: [
      {
        canary: vc,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
        plantedRow,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: pin.anon.map(get),
    controlExchanges: [],
    transcript: xs.filter(e => e !== anchor && e !== probe),
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

/** The owner's 303-back-to-itself in-place write additionally sends `extra` (a form pair) in its request body. */
const writing = (extra: string): CorpusCase => {
  const c = structuredClone(load())
  c.tenancyPin.rawRequestBodies.setup += extra
  c.exchanges.find(e => e.id === 'setup')!.pathAndQuery = '/groups/tenant-a/records/5'
  return c
}

test(`in-place write naming the prober's tenant ref or handle never binds (303 PATCH back to the row page)`, () => {
  // Vulnerable twin: the unchanged write (no prober identity) still confirms.
  assert.equal(verdict(writing(''), true), 'confirmed')
  assert.equal(verdict(writing('&record%5Bnote%5D=hello'), true), 'confirmed')
  // The write reassigns the row to tenant B (its host-attested tenant ref), in any case or escape spelling.
  assert.equal(verdict(writing('&record%5Btenant_id%5D=tenant-b'), true), MISSING)
  assert.equal(verdict(writing('&record%5Bgroup%5D=Tenant%2DB'), true), MISSING)
  // The write names B's persona handle (an owner / assignee field).
  assert.equal(verdict(writing('&record%5Bowner%5D=member_b'), true), MISSING)
})
// The deleted planted bridge's `POST <row>/update` shape: no HTTP leg binds a pre-existing planted row any more.
test('the planted POST <row>/update in-place write never binds over HTTP (DJ-DBOP S3)', () => {
  const c = load()
  assert.equal(verdict(c, true), MISSING)
})
