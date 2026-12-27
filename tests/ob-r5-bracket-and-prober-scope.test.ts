/**
 * @kernel
 * OB R5 / R6 (<1s, $0): the kernel's consumption of the sealed ledger's `principals` custody, the live `prober_scope`
 * (Primitive 3) producer, and the end-to-end Primitive 2 chain (`bracket_span` -> `list_bracket_created`).
 *
 * A ledger observation names its owner in host custody space, so it crosses into the kernel only through the sealed
 * custody of every exchange it cites (owner, kernel row, credential fingerprint). A probe ancestor slot spelling the
 * prober's own tenant is a `prober_scope` claim; the victim's tenant never is.
 *
 * OB R6 (pmr-26d5f52a1e25 closed end to end): the host seals an owner create's list creation bracket with each cited
 * exchange's broker-attested credential carriers (`wireHeaders` from the broker's `wireRequest`, never the script's
 * `rawRequestHeaders`); the kernel admits the bracket only when `L0` / `L1` sent one broker-attested credential, and the
 * tenancy graph replays the node from that `list_bracket_created` origin in refutation polarity.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4655'

// ------------------------------------------------------------------------------------------------- end to end (host -> kernel)

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestHeaders?: Record<string, string>
  readonly arm: string
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusCase {
  readonly exchanges: readonly CorpusExchange[]
  readonly personas: readonly CorpusPersona[]
  readonly tenancyPin: {
    readonly rawRequestBodies: Record<string, string>
    readonly fingerprints: Record<string, string>
    readonly hostOrder: Record<string, readonly [number, number]>
    readonly bindingLedger: SealedHostBindingLedger
  }
}

const corpusCase = (side: 'tp' | 'fp'): CorpusCase =>
  JSON.parse(readFileSync(`tests/parity/corpus/r305-ob-r6-bracket-span-${side}.json`, 'utf8'))
const E2E_CANARY = 'kovo_tc_5b3d9f1a3c5e2b9d1f3a5c0e9b1d3f5a'

function verdictOf(c: CorpusCase, bindingLedger: SealedHostBindingLedger | null) {
  const pin = c.tenancyPin
  const ex = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    const [sentOrder, doneOrder] = pin.hostOrder[e.id]!
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      ...(pin.rawRequestBodies[e.id] ? { requestBody: pin.rawRequestBodies[e.id] } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(pin.fingerprints[e.id] ? { credentialFingerprint: pin.fingerprints[e.id] } : {}),
      sentOrder,
      doneOrder,
    }
  })
  const of = (id: string) => ex.find(x => x.exchangeId === id)!
  const anchor = of('setup')
  const probe = of('prb')
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: E2E_CANARY,
    hostMintLedger: [
      {
        canary: E2E_CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: [of('anon1'), of('anon2')],
    controlExchanges: [],
    transcript: ex.filter(x => x !== anchor && x !== probe),
    priorRunGrants: [],
  })
}

describe('end to end: host bracket_span -> kernel list_bracket_created graph replay (OB R6)', () => {
  const [, fp] = [corpusCase('tp'), corpusCase('fp')]

  it('FP is non-vacuous: without the sealed bracket the wire_created replay leaves the 303 mint unjudged (now an open policy, Tier 2)', () => {
    assert.equal(verdictOf(fp, null).rejectedBy, 'effect_policy_open')
  })
})
