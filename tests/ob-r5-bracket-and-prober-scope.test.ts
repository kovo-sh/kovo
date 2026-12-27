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
import { unloggedRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { recordHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4655'
const CANARY = 'kovo_obr5_bracket_5e8a1c'
const ALICE_HOST = 'alice\u0000tenant-a'

const page = (rows: readonly (readonly [string, string])[]) =>
  `<html><body><ul>${rows.map(([id, t]) => `<li><a href="/items/${id}">${t}</a></li>`).join('')}</ul></body></html>`
const L0_PAGE = page([['itm1a7', 'old row']])
const L1_PAGE = page([
  ['itm1a7', 'old row'],
  ['itm3x9', CANARY],
])

// ---------------------------------------------------------------------------------------------------------------- host

interface Hop {
  readonly id: string
  readonly method: string
  readonly target: string
  readonly persona?: string
  readonly response?: string
  readonly status?: number
  readonly fp?: string | null
  /** Broker-attested host-added header names (`wireRequest`); `null` = an unattested hop. */
  readonly added?: readonly string[] | null
}

const TENANT: Readonly<Record<string, string>> = { alice: 'tenant-a', bob: 'tenant-b' }

function exchangeOf(h: Hop, i: number): RecordedProveExchange {
  const persona = h.persona ?? 'alice'
  return {
    exchangeId: h.id,
    seq: i,
    origin: ORIGIN,
    method: h.method,
    path: h.target.split('?')[0] ?? h.target,
    pathAndQuery: h.target,
    query: {},
    rawRequestUrl: h.target,
    rawRequestHeaders: { authorization: `Bearer ${persona}-credential` },
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: h.status ?? 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: h.response ?? '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: TENANT[persona] ?? null,
    actorRole: 'member',
    credentialFingerprint: h.fp === undefined ? `fp-${persona}` : h.fp,
    ...(h.added === null
      ? {}
      : { wireRequest: { hostAddedHeaders: h.added ?? ['authorization'], csrf: 'not_bound' } }),
    usedHandles: [],
  }
}

const personaOf = (id: string): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT[id] ?? null,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
  seedRows: [],
})

const HOST_L0: Hop = { id: 'l0', method: 'GET', target: '/items', response: L0_PAGE }
const HOST_MINT: Hop = {
  id: 'mint',
  method: 'POST',
  target: `/items?title=${CANARY}`,
  status: 201,
}
const HOST_L1: Hop = { id: 'l1', method: 'GET', target: '/items', response: L1_PAGE }

const HOST_PROBE: Hop = { id: 'prb', method: 'GET', target: '/items/itm3x9', persona: 'bob' }

// -------------------------------------------------------------------------------------------------------------- kernel

interface Arm {
  readonly id: string
  readonly who: 'alice' | 'mallory'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly response?: string
}

const credentialOf = (who: Arm['who']) => `Bearer ${who}-credential`

const key = (id: string): AttestedObjectId => objectBindingKey(victimPrivateObjectHandle(id))!

const STAMP = 'kovo-credential:wire:alice'
type WireLines = SealedHostBindingLedger['principals'][number]['wireHeaders']

function bracketLedger(
  custody: readonly string[],
  wire: Readonly<Record<string, WireLines>> = {},
  spans = 1,
): SealedHostBindingLedger {
  const span = {
    observation: {
      kind: 'bracket_span' as const,
      owner: ALICE_HOST,
      listBefore: 'l0',
      create: 'mint',
      listAfter: 'l1',
    },
    anchor: { exchangeId: 'l1', sentOrder: 201, doneOrder: 209 },
  }
  return {
    entries: Array.from({ length: spans }, () => span),
    refusals: [],
    principals: custody.map((exchangeId, i) => ({
      span: { exchangeId, sentOrder: 100 * i + 1, doneOrder: 100 * i + 9 },
      principal: ALICE_HOST,
      roleTier: 'member',
      wireHeaders: wire[exchangeId] ?? [{ name: 'Authorization', value: STAMP }],
      credentialFingerprint: 'alice',
    })),
  }
}

const OWNED: readonly string[] = ['l0', 'mint', 'l1']

const K_L0: Arm = {
  id: 'l0',
  who: 'alice',
  method: 'GET',
  target: '/items',
  status: 200,
  response: L0_PAGE,
}
const K_MINT: Arm = {
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: `/items?title=${CANARY}`,
  status: 201,
}
const K_L1: Arm = {
  id: 'l1',
  who: 'alice',
  method: 'GET',
  target: '/items',
  status: 200,
  response: L1_PAGE,
}
const probe = (target: string): Arm => ({
  id: 'prb',
  who: 'mallory',
  method: 'GET',
  target,
  status: 200,
})

const BRACKET: readonly Arm[] = [K_L0, K_MINT, K_L1, probe('/items/itm3x9')]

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
  const [tp, fp] = [corpusCase('tp'), corpusCase('fp')]

  it('FP is non-vacuous: without the sealed bracket the wire_created replay leaves the 303 mint unjudged (now an open policy, Tier 2)', () => {
    assert.equal(verdictOf(fp, null).rejectedBy, 'effect_policy_open')
  })
})
