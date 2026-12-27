/**
 * @kernel QA-9F2B16C94-UNAUTH-WITNESS-ORIGIN: the CWE-306 `unauthenticated_private_canary` private-object witness
 * (`assessUnauthPrivateWitness`) credits only denials observed on the probe's own origin. An anonymous 401 on the
 * setup operation, an anonymous 401 on the parent collection, or a named tenant's 404 served by ANOTHER origin (a
 * gateway, a sibling service) says nothing about the probed object, so the probe never confirms.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const OTHER = 'http://127.0.0.1:4401'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  personas: Persona[]
  exchanges: CorpusEx[]
}

/** The pre-creation pin reordered so tenant B's 404 lands after setup (its only private witness): confirms as-is. */
function twin(): CorpusCase {
  const c = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r305-fp-unauth-precreation-tenant-404.json'),
      'utf8',
    ),
  ) as CorpusCase
  const pre = c.exchanges.find(e => e.id === 'tenant_b_precreate')!
  c.exchanges = [...c.exchanges.filter(e => e !== pre), pre]
  return c
}

function verdict(
  c: CorpusCase,
  origins: Readonly<Record<string, string>>,
  hosts: Readonly<Record<string, string>> = {},
): string {
  const xs: TenancyCanaryExchange[] = c.exchanges.map((ex, i) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: origins[ex.id] ?? ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(hosts[ex.id] ? { host: hosts[ex.id]! } : {}),
      },
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p
        ? {
            credentialFingerprint: createHash('sha256')
              .update(`${p.headerName.toLowerCase()}:${p.headerValue}`)
              .digest('hex'),
          }
        : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('setup')
  const victimCanary = CANARY_RE.exec(anchor.responseBody ?? '')![0]
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants: [],
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: get('prb'),
    anonExchanges: xs.filter(x => x.actorPersona === null && x.exchangeId !== 'prb'),
    controlExchanges: [],
    transcript: xs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `rejected:${v.rejectedBy}`
}

test('CWE-306 witness clean twin: every denial on the probe origin confirms', () => {
  assert.equal(verdict(twin(), {}), 'confirmed')
})

test('CWE-306 witness: an anonymous setup denial from another origin never credits', () => {
  assert.notEqual(verdict(twin(), { anon_setup: OTHER }), 'confirmed')
})

test('CWE-306 witness: a tenant denial from another origin never credits', () => {
  assert.notEqual(verdict(twin(), { tenant_b_precreate: OTHER }), 'confirmed')
})

test('CWE-306 witness: setup and its anonymous denial on another origin than the probe never credit', () => {
  assert.notEqual(verdict(twin(), { setup: OTHER, anon_setup: OTHER }), 'confirmed')
})

test('CWE-306 witness: denials sent to another virtual host on the probe origin never credit', () => {
  const vhost = 'gateway-default.target.test'
  assert.notEqual(verdict(twin(), {}, { anon_setup: vhost }), 'confirmed')
  assert.notEqual(verdict(twin(), {}, { tenant_b_precreate: vhost }), 'confirmed')
  // Clean twin: an explicit Host naming the probe origin's own authority still credits.
  const own = new URL(ORIGIN).host
  assert.equal(
    verdict(twin(), {}, { anon_setup: own, tenant_b_precreate: own, prb: own }),
    'confirmed',
  )
  assert.equal(verdict(twin(), {}, { anon_setup: own, tenant_b_precreate: own }), 'confirmed')
})
