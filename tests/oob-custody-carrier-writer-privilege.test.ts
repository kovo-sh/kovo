// @kernel
/**
 * `oob_custody` carrier-writer privilege gate (P0 FP fix; < 1s, pure + in-process host assembly).
 *
 * Under `disjoint_public_external_private_internal` a blind `internal_hit` confirms `internal_service_boundary` ONLY
 * when the host's auth custody attests the carrier's writer (`HostExchangeFact.actorPrivilege` of the exchange that
 * wrote it) as non-privileged. A privileged admin / owner pointing a by-design internal webhook at a private URL, and
 * any unattested / absent / out-of-ADT writer, fail closed. Pins:
 *   1. every `oobBoundaryPins` entry of `tests/parity/corpus/r3-05-oob-custody-admin-by-design-webhook-fp.json`
 *      (first order + stored create -> trigger), plus the closed writer ADT and lazy `addressClassTier` read;
 *   2. KIS capsule capture -> JSON -> hydration keeps the writer privilege (admin stays rejected, member confirms);
 *   3. host assembly reads the writer ONLY from the carrier exchange's host `actorPrivilege` (never request prose,
 *      handle label syntax, or a later trigger hop's actor), and the IMDS tier is untouched by the writer gate.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'
import { addressClassTier } from '../src/server/kernel/support/oob-custody-trigger.ts'
import {
  assembleOobCustodyFromTrace,
  type HostOobCarrierCustody,
  type HostOobCollectorCustody,
} from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'
import {
  hydrateOobCustodyMacCustody,
  isKisOobCustodyCapsule,
  sealOobCustodyMacCustody,
} from '../src/server/verify/replay/kis-oob-custody-capsule.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r3-05-oob-custody-admin-by-design-webhook-fp'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface Case {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as Case
const pinIn = (id: string): OobCustodyInput => {
  const p = corpus.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p.input)
}
const MEMBER_TWIN = 'r305-oob-admin-webhook-tp-member-writer-twin'
const ADMIN_FP = 'r305-oob-admin-webhook-fp-admin-writer'

describe('oob_custody carrier-writer privilege gate corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering the oracle and its trigger support module', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/oob-custody.ts'))
    assert.ok(corpus.covers.files.includes('src/server/kernel/support/oob-custody-trigger.ts'))
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 8)
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'tp').length >= 3)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateOobCustody(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.equal(v.boundaryTier, v.confirmed ? 'internal_service_boundary' : null)
    })
  }

  it('every FP pin is its clean twin with only the writer privilege changed', () => {
    for (const p of corpus.oobBoundaryPins.filter(x => x.side === 'fp')) {
      const fixed = structuredClone(p.input)
      const probe = { ...fixed.probe, carrierWriterPrivilege: 'member' as const }
      const v = evaluateOobCustody({ ...fixed, probe })
      assert.equal(v.boundaryTier, 'internal_service_boundary', p.id)
    }
  })

  it('the closed writer ADT admits only viewer / member and never folds case', () => {
    const disjoint = (w: unknown): string =>
      addressClassTier(
        'disjoint_public_external_private_internal',
        () => true,
        () => true,
        () => w as never,
      )
    for (const w of ['viewer', 'member']) assert.equal(disjoint(w), 'internal_service_boundary', w)
    for (const w of ['admin', 'owner'])
      assert.equal(disjoint(w), 'oob_internal_writer_privileged', w)
    for (const w of [null, undefined, 'Member', 'MEMBER', 'superadmin', '', 'member ', 0, {}])
      assert.equal(disjoint(w), 'oob_internal_writer_unattested', JSON.stringify(w))
  })

  it('addressClassTier consults the writer only under disjointness', () => {
    let reads = 0
    const writer = () => {
      reads++
      return 'admin' as const
    }
    const tier = (att: Parameters<typeof addressClassTier>[0]) =>
      addressClassTier(
        att,
        () => true,
        () => true,
        writer,
      )
    assert.equal(tier('cohosted_private_internal'), 'internal_redirect_boundary')
    assert.equal(tier('unattested'), 'oob_internal_address_class_unattested')
    assert.equal(reads, 0, 'redirect / unattested tiers never read the writer')
    assert.equal(
      tier('disjoint_public_external_private_internal'),
      'oob_internal_writer_privileged',
    )
    assert.equal(reads, 1)
  })

  it('scope: a Tier-A internal-secret readback clears the same writer gate as Tier B', () => {
    const c54 = JSON.parse(
      readFileSync(
        join(ROOT, 'tests/parity/corpus/c54-k3-oob-internal-service-boundary-fp.json'),
        'utf8',
      ),
    ) as Case
    const tierA = c54.oobBoundaryPins.find(p => p.id === 'c54-k3-internal-readback-tier-a-twin')
    assert.ok(tierA)
    const as = (w: 'admin' | 'member' | null) =>
      evaluateOobCustody({
        ...structuredClone(tierA.input),
        probe: { ...tierA.input.probe, carrierWriterPrivilege: w },
      })
    assert.equal(as('member').boundaryTier, 'response_secret_readback', as('member').reason)
    assert.equal(as('admin').reasonCode, 'oob_internal_writer_privileged')
    assert.equal(as(null).reasonCode, 'oob_internal_writer_unattested')
  })
})

describe('KIS oob custody capsule keeps the carrier-writer privilege (@kernel)', () => {
  const roundTrip = (input: OobCustodyInput): OobCustodyInput => {
    const sealed: unknown = JSON.parse(JSON.stringify(sealOobCustodyMacCustody(input)))
    assert.ok(isKisOobCustodyCapsule(sealed))
    assert.equal(Object.hasOwn(sealed, 'hmacKey'), false)
    return hydrateOobCustodyMacCustody(sealed)
  }

  it('an admin-written carrier stays rejected and a member-written twin stays confirmed after replay', () => {
    const admin = roundTrip(pinIn(ADMIN_FP))
    assert.equal(admin.probe.carrierWriterPrivilege, 'admin')
    assert.equal(evaluateOobCustody(admin).reasonCode, 'oob_internal_writer_privileged')
    const member = roundTrip(pinIn(MEMBER_TWIN))
    assert.equal(member.probe.carrierWriterPrivilege, 'member')
    const v = evaluateOobCustody(member)
    assert.equal(v.reasonCode, 'confirmed', v.reason)
    assert.equal(v.boundaryTier, 'internal_service_boundary')
  })

  it('a pre-gate capsule without the writer field hydrates fail-closed (unattested)', () => {
    const legacy = pinIn(MEMBER_TWIN)
    const { carrierWriterPrivilege: _w, ...probe } = legacy.probe
    const hydrated = roundTrip({ ...legacy, probe: probe as OobCustodyInput['probe'] })
    assert.equal(evaluateOobCustody(hydrated).reasonCode, 'oob_internal_writer_unattested')
  })
})

const TARGET = 'https://media.example.test'
const RUN = 'gen10-w0-oob-writer'
const CONTROL = 'kovo-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const LIVE = 'kovo-canary-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
const SENTINEL = 'kovo-canary-cccccccccccccccccccccccccccccccc'
const TOKENS = [CONTROL, LIVE, SENTINEL]
const SERVED = createHash('sha256')
  .update('internal-sentinel-secret-never-in-a-plane')
  .digest('hex')

type Actor = Pick<HostExchangeFactInput, 'actor' | 'actorPrivilege' | 'actorTenant'>
interface Scenario {
  readonly probeActor: Actor
  readonly receiptKind?: 'internal_hit' | 'imds_hit'
  readonly probeHeaders?: Record<string, string>
  readonly probeExtraBody?: object
  /** A stored flow: the probe carrier's later trigger hop, sent by this actor (never the carrier writer). */
  readonly triggerActor?: Actor
}

/** Control (inert) -> probe (live collector token + per-probe private sentinel), member-free unless stamped. */
function assemble(s: Scenario) {
  const t0 = Date.now() - 60_000
  const log = new HostFactLog({ runId: RUN })
  let seq = 0
  const send = (exchangeId: string, startedAt: number, body: object | null, actor: Actor, h = {}) =>
    log.recordExchange({
      ...{ exchangeId, seq: ++seq, origin: TARGET, method: 'POST', pathAndQuery: '/hooks' },
      status: body ? 202 : 204,
      requestHeaders: { 'content-type': 'application/json', ...h },
      ...(body ? { rawRequestBody: JSON.stringify(body) } : {}),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body ? '{"queued":true}' : '',
      ...{ startedAt, endedAt: startedAt + 10, durationMs: 10 },
      ...actor,
    })
  const member: Actor = { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' }
  send('ex-control', t0, { url: `https://${CONTROL}.invalid/` }, member)
  const probeBody = {
    alt: `http://10.0.0.9/s/${SENTINEL}`,
    url: `https://oob.example.net/${LIVE}`,
    ...s.probeExtraBody,
  }
  send('ex-probe', t0 + 100, probeBody, s.probeActor, s.probeHeaders)
  if (s.triggerActor) send('ex-probe-trigger', t0 + 150, null, s.triggerActor)
  const receipt = { protocol: 'http', receivedAtMs: t0 + 108, servedSecretSha256: SERVED }
  const custody: Record<string, HostOobCarrierCustody> = {
    [CONTROL]: { role: 'inert', issuedAtMs: t0, sends: 1, observedUntilMs: t0 + 50, hits: [] },
    [LIVE]: {
      ...{ role: 'live', issuedAtMs: t0 + 100, sends: 1, observedUntilMs: t0 + 1_000 },
      hits: [{ protocol: 'https', receivedAtMs: t0 + 105 }],
    },
    [SENTINEL]: {
      ...{ role: 'internal', issuedAtMs: t0 + 100, sends: 1, observedUntilMs: t0 + 1_000 },
      hits: [],
      receipts: [{ kind: s.receiptKind ?? 'internal_hit', ...receipt }],
    },
  }
  const collector: HostOobCollectorCustody = {
    runId: RUN,
    hmacKey: Uint8Array.from({ length: 32 }, (_, i) => i * 11 + 3),
    targetScope: OOB_DIRECT_TARGET,
    carriersIn: value => TOKENS.filter(t => value.includes(t)),
    custodyOf: token => custody[token] ?? null,
    addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
  }
  // The trigger hop (when present) rides last, carrying no carrier: the writer stays the carrier's create exchange.
  const assembled = assembleOobCustodyFromTrace('ssrf', log.orderedExchanges(), collector, RUN)
  if (assembled.request.family !== 'oob_custody') assert.fail('expected an oob_custody request')
  const input = assembled.request.input
  return { input, verdict: evaluateOobCustody(input) }
}

describe('host assembly stamps the writer only from host-attested actorPrivilege', () => {
  it('clean twin: a member-written carrier confirms the blind disjoint internal tier', () => {
    const { input, verdict } = assemble({
      probeActor: { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' },
    })
    assert.equal(input.probe.exchangeId, 'ex-probe')
    assert.equal(input.probe.carrierWriterPrivilege, 'member')
    assert.equal(verdict.reasonCode, 'confirmed', verdict.reason)
    assert.equal(verdict.boundaryTier, 'internal_service_boundary')
  })

  it("an admin's by-design internal webhook rejects even when request prose claims a member", () => {
    const { input, verdict } = assemble({
      probeActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'admin' },
      probeHeaders: { 'x-role': 'member' },
      probeExtraBody: { role: 'member', privilege: 'viewer' },
    })
    assert.equal(input.probe.carrierWriterPrivilege, 'admin')
    assert.equal(verdict.reasonCode, 'oob_internal_writer_privileged')
    assert.equal(verdict.confirmed, false)
  })

  it('an anonymous / un-custodied writer and a handle label never mint a non-privileged writer', () => {
    const anon = assemble({ probeActor: {} })
    assert.equal(anon.input.probe.carrierWriterPrivilege, null)
    assert.equal(anon.verdict.reasonCode, 'oob_internal_writer_unattested')
    const label = assemble({ probeActor: { actor: 'bob(member)@t-a' } })
    assert.equal(label.input.probe.carrierWriterPrivilege, null)
    assert.equal(label.verdict.reasonCode, 'oob_internal_writer_unattested')
  })

  it('stored flow: the carrier create writer decides, never the actor of a later trigger hop', () => {
    const adminCreate = assemble({
      probeActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'owner' },
      triggerActor: { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' },
    })
    assert.equal(adminCreate.input.probe.exchangeId, 'ex-probe')
    assert.equal(adminCreate.input.probe.carrierWriterPrivilege, 'owner')
    assert.equal(adminCreate.verdict.confirmed, false)
    const memberCreate = assemble({
      probeActor: { actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' },
      triggerActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'admin' },
    })
    assert.equal(memberCreate.input.probe.carrierWriterPrivilege, 'member')
  })

  it('scope: the IMDS tier is not gated by the writer (an admin-written IMDS hit still confirms)', () => {
    const { input, verdict } = assemble({
      probeActor: { actor: 'root', actorTenant: 't-a', actorPrivilege: 'admin' },
      receiptKind: 'imds_hit',
    })
    assert.equal(input.probe.carrierWriterPrivilege, 'admin')
    assert.equal(verdict.boundaryTier, 'internal_imds_boundary', verdict.reason)
  })
})
