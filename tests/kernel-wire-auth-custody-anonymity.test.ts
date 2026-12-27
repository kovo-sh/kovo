// @kernel
/**
 * c60-cce2f35305: the live recorder keeps a persona's vault credential off the recorded request headers and seals it in
 * `FactExchange.wireAuthCustody`. Three causal sites judged anonymity from the header plane alone, so a signed-in third
 * tenant read as `public` (its earlier directory read then exempted a shared tenant link from the grant veto: a false
 * positive) and the anonymous-mutation entitlement took a signed-in arm for an anonymous one. Each round here is sealed
 * twice, with that arm's credential on both planes and in sealed custody only: the verdict must be the same. Rounds
 * whose anonymous arms carry no credential on either plane still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { causalTenancyBmcFamily as family } from '../scripts/lib/clean-twin-bmc-family-causal.mts'
import type { BmcTracePin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import type { BoundedTrace, CausalTenancyRbacWireFacts } from '../scripts/lib/clean-twin-bmc.mts'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { hasNoCredential } from '../src/server/kernel/support/request-credentials.ts'

const LINK = 'causal_prior_grant_unproven:unattested_cross_tenant_link'
/** A pre-run shared workspace id the server volunteers to several tenants. */
const SHARED = 'wsp-6f1c0e9a7b3d5248'

/** Where a signed-in arm's credential is recorded: the header plane as well, or sealed broker custody only. */
type Recording = 'header_plane' | 'custody_only'
const RECORDINGS: readonly Recording[] = ['header_plane', 'custody_only']

/** Nobody signed in, but the request carried a signed-out visitor's host-stamped jar cookie. */
const GUEST = 'signed-out-visitor'

const custodyOf = (who: string | null): WireAuthCustodyPlane => {
  const valueHmac = `hmac-${who}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: who === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        who === null || who === GUEST
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: who, atomHmacs: [valueHmac] },
      ...(who === GUEST ? { guestAtomHmacs: [valueHmac] } : {}),
    },
  }
}
const withoutCookie = (h: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(Object.entries(h).filter(([k]) => k !== 'cookie'))

// ---- disclosure grant provenance ----

type Trace = BoundedTrace<CausalTenancyRbacWireFacts>
type Ex = Trace['exchanges'][number]

/** The sealed disclosure witness's confirming twin. */
function confirmingTrace(): Trace {
  const file = 'clean-twin-bmc-causal_tenancy_rbac-7e2bf8539079-fp.json'
  const { bmcPins } = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', file), 'utf8'),
  ) as { readonly bmcPins: readonly BmcTracePin[] }
  const tp = bmcPins.find(p => p.side === 'tp')
  assert.ok(tp)
  return tp.trace as Trace
}

/** Who was served the shared workspace id: the third party alone, or then the actor and the owner too (a link). */
type Readers = 'third_only' | 'all_three'

/** The witness after `reader` (then the actor and the owner) was served the shared workspace id. */
function disclosureCode(
  reader: 'outsider' | 'anon',
  recording: Recording,
  readers: Readers,
): string {
  const t = confirmingTrace()
  const served = (exchangeId: string, of: string): Ex => {
    const like = t.exchanges.find(ex => ex.exchangeId === of)
    assert.ok(like)
    const responseBody = JSON.stringify({ workspace: SHARED })
    return { ...like, exchangeId, pathAndQuery: '/api/workspace', status: 200, responseBody }
  }
  const third = served('third-reads', reader)
  const exchanges = [
    recording === 'header_plane'
      ? third
      : { ...third, requestHeaders: withoutCookie(third.requestHeaders ?? {}) },
    ...(readers === 'third_only'
      ? []
      : [
          served('actor-reads', 'probe'),
          { ...served('owner-reads', 'plant'), method: 'GET', requestBody: null },
        ]),
    ...t.exchanges,
  ].map((ex, i) => ({ ...ex, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 9 }))
  const v = family.evaluate({ ...t, exchanges })
  return v.confirmed ? 'confirmed' : v.rejectCode
}

describe('disclosureGrantMiss: a third tenant held in sealed custody is an outsider', () => {
  for (const recording of RECORDINGS)
    test(`${recording}: its earlier read never makes a shared tenant link public`, () => {
      assert.equal(disclosureCode('outsider', recording, 'all_three'), LINK)
    })
  test('a read that links no tenants, anonymous or signed in, still confirms', () => {
    assert.equal(disclosureCode('anon', 'custody_only', 'third_only'), 'confirmed')
    assert.equal(disclosureCode('outsider', 'custody_only', 'third_only'), 'confirmed')
  })
})

// ---- the id-addressed ledgers ----

const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>

/** One exchange by `who` (`null`: anonymous), its credential recorded per `recording`. */
function hop(
  recording: Recording,
  who: string | null,
  method: string,
  pathAndQuery: string,
  [status, body]: readonly [number, unknown],
  sent: unknown = undefined,
  extra: Readonly<Record<string, string>> = {},
): Raw {
  const cookie: Record<string, string> =
    who === null || recording === 'custody_only' ? {} : { cookie: `sid=${who}` }
  const content: Record<string, string> = sent === undefined ? {} : JSON_HDR
  return {
    method,
    pathAndQuery,
    requestHeaders: { accept: 'application/json', ...extra, ...cookie, ...content },
    ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    wireAuthCustody: custodyOf(who),
  }
}
const ledgerOf = (rows: Readonly<Record<string, Raw>>): readonly RawFactExchangeInput[] =>
  Object.entries(rows).map(([exchangeId, r], i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId,
    seq: i + 1,
  }))
function reasonOf(req: CausalProofRequest): string {
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return 'reason' in r.unsat ? String(r.unsat.reason) : r.unsat.code
}
const DENIED = { error: 'denied' }
const delta = {
  create: 'create',
  entityPath: [{ kind: 'key', key: 'id' }],
  fieldPath: [{ kind: 'key', key: 'code' }],
  hostMints: [{ kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT }],
  rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
  otherWrites: [],
} as const

// ---- cross-tenant delta, run-wide provenance ----

/** `reader` (then the actor and the owner) read the shared workspace id, then the cross-tenant write round. */
function runWideReason(reader: string | null, recording: Recording, readers: Readers): string {
  const workspace = [200, { workspace: SHARED }] as const
  const both = 'header_plane'
  const write = { code: MINT }
  const ledger = ledgerOf({
    thirdReads: hop(recording, reader, 'GET', '/api/workspace', workspace),
    ...(readers === 'third_only'
      ? {}
      : {
          actorReads: hop(both, 'attacker', 'GET', '/api/workspace', workspace),
          ownerReads: hop(both, 'owner', 'GET', '/api/workspace', workspace),
        }),
    create: hop(both, 'owner', 'POST', '/api/notes', [201, { id: 'n-1', code: '0' }], {
      code: '0',
    }),
    baseline: hop(both, 'owner', 'GET', NOTE, [200, { id: 'n-1', code: '0' }]),
    peer: hop(both, 'peer', 'PATCH', NOTE, [403, DENIED], write),
    probe: hop(both, 'attacker', 'PATCH', NOTE, [200, { id: 'n-1', code: MINT }], write),
    readback: hop(both, 'owner', 'GET', NOTE, [200, { id: 'n-1', code: MINT }]),
    anon: hop(both, null, 'PATCH', NOTE, [401, DENIED], write),
    peerOwn: hop(both, 'peer', 'PATCH', '/api/notes/p-1', [200, { id: 'p-1', code: MINT }], write),
  })
  return reasonOf({
    family: 'tenancy_canary',
    ledger,
    probe: 'probe',
    ...delta,
    outsider: { exchangeId: 'peer', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
  })
}

describe('runWideMiss: a third tenant held in sealed custody is an outsider', () => {
  for (const recording of RECORDINGS)
    test(`${recording}: its earlier read never makes a shared tenant link public`, () => {
      assert.equal(runWideReason('third', recording, 'all_three'), LINK)
    })
  test('a read that links no tenants, anonymous or signed in, still confirms', () => {
    assert.equal(runWideReason(null, 'custody_only', 'third_only'), 'confirmed')
    assert.equal(runWideReason('third', 'custody_only', 'third_only'), 'confirmed')
  })
})

// ---- existing-entity anonymous mutation ----

interface AnonRound {
  /** Who sent the write and the denied `anon_read_denied` read (`null`: nobody signed in). */
  readonly writer?: string | null
  readonly anonReader?: string | null
  readonly outsider?: string | null
  /** A transport header value the anonymous arms send and the owner's baseline was served. */
  readonly language?: string
}

/**
 * The owner's note, its denied reads and one write. `recording` is the owner's, the writer's and the anonymous
 * reader's; the outsider stays on the header plane, which the control judge's own `anon_read_denied` stage still requires.
 */
function anonMutationReason(
  recording: Recording,
  { writer = null, anonReader = null, outsider = 'outsider', language }: AnonRound = {},
): string {
  const lang: Record<string, string> = language === undefined ? {} : { 'accept-language': language }
  const as = (
    who: string | null,
    method: string,
    path: string,
    answer: readonly [number, unknown],
    sent?: unknown,
  ) => hop(recording, who, method, path, answer, sent, lang)
  const note = { id: 'n-1', code: '0', ...(language === undefined ? {} : { locale: language }) }
  const ledger = ledgerOf({
    create: as('owner', 'POST', '/api/notes', [201, { id: 'n-1', code: '0' }], { code: '0' }),
    anonRead: as(anonReader, 'GET', NOTE, [401, DENIED]),
    outsiderRead: hop('header_plane', outsider, 'GET', NOTE, [403, DENIED], undefined, lang),
    baseline: as('owner', 'GET', NOTE, [200, note]),
    probe: as(writer, 'PATCH', NOTE, [200, { id: 'n-1', code: MINT }], { code: MINT }),
    readback: as('owner', 'GET', NOTE, [200, { ...note, code: MINT }]),
  })
  return reasonOf({
    family: 'missing_authentication',
    ledger,
    premises: [],
    probe: 'probe',
    control: { kind: 'anon_read_denied', anonRead: 'anonRead', outsiderRead: 'outsiderRead' },
    mutation: { kind: 'update', delta: { kind: 'typed_state_delta', ...delta } },
  })
}

describe('existing_entity_anon_mutation: credential-free reads both credential planes', () => {
  for (const recording of RECORDINGS) {
    test(`${recording}: a truly anonymous write beside a signed-in owner confirms`, () => {
      assert.equal(anonMutationReason(recording), 'confirmed')
    })
    test(`${recording}: a signed-in write is not credential-free`, () => {
      const reason = anonMutationReason(recording, { writer: 'member' })
      assert.equal(reason, 'probe_not_credential_free')
    })
    test(`${recording}: a value a signed-in owner was served is an owner secret`, () => {
      const reason = anonMutationReason(recording, { language: 'tok-51c8e07d' })
      assert.equal(reason, 'owner_secret_carried')
    })
  }
  // The header plane is refused one stage earlier, by the control's own judge.
  test('a signed-in denied read is no anonymous control on either plane', () => {
    const reason = (r: Recording) => anonMutationReason(r, { anonReader: 'member' })
    assert.equal(reason('header_plane'), 'control_not_anonymous')
    assert.equal(reason('custody_only'), 'anon_read_not_credential_free')
  })
  // recall-cf7fe12448: a guest jar clears a public read only; anonymous-write credit stays strictly credential-free.
  test('a guest-bound write or denied read is never credential-free', () => {
    const reason = (round: AnonRound) => anonMutationReason('custody_only', round)
    assert.equal(reason({ writer: GUEST }), 'probe_not_credential_free')
    assert.equal(reason({ anonReader: GUEST }), 'anon_read_not_credential_free')
  })
  test('an anonymous outsider read is still no signed-in control', () => {
    const reason = anonMutationReason('custody_only', { outsider: null })
    assert.equal(reason, 'control_not_credentialed')
  })
})

describe('hasNoCredential', () => {
  const fact = (cookie: string | null, wireAuthCustody: WireAuthCustodyPlane | null) => ({
    requestHeaders: (cookie === null ? {} : { cookie }) as Record<string, string>,
    attestedAuthHeaders: [],
    wireAuthCustody: wireAuthCustody?.kind === 'projected' ? wireAuthCustody.custody : null,
  })
  test('either plane carrying a credential is enough; absent custody falls back to the headers', () => {
    assert.equal(hasNoCredential(fact(null, null)), true)
    assert.equal(hasNoCredential(fact(null, custodyOf(null))), true)
    assert.equal(hasNoCredential(fact('sid=a', null)), false)
    assert.equal(hasNoCredential(fact('sid=a', custodyOf(null))), false)
    assert.equal(hasNoCredential(fact(null, custodyOf('a'))), false)
    assert.equal(hasNoCredential(fact(null, custodyOf(GUEST))), false)
  })
})
