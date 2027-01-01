/**
 * L9-05 K1 cutover (rung 1, < 5s, $0): every positive kernel read of a clean session goes through the verified fact log.
 * FP-A: a raw `sessionCustody: clean` beside `cleanSession: true`, on a keyless log or unsigned in a keyed one, earns
 * no credit at any read site, while the same legacy or host-signed arm keeps the credit `main` gives. The M0 diagnostic
 * (`replay_mode` rejection before K2) lives in `tests/chain-settlement.test.ts`. Synthetic personas only.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  hostAfterIn,
  isBoundModeAReplay,
  sealTranscriptView,
} from '../src/server/composite-terminal.ts'
import type { HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import type { SessionCustody } from '../src/server/core/ports/session-custody-port.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { projectWireFraming } from '../src/server/boundary/transport/broker-wire-framing.ts'
import { BrokerWireAuthCustody } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { verifyStateTransitionWitness } from '../src/server/kernel/invariants/state-witness.ts'
import { verifyFreshCleanReplay } from '../src/server/kernel/receipts/composite-clean-replay.ts'
import { buildCanonicalAliasResolver } from '../src/server/kernel/receipts/composite-receipt-1.ts'
import {
  indexTranscript,
  validateDagTopology,
} from '../src/server/kernel/receipts/composite-receipt-2.ts'
import { buildReceiptCtx } from '../src/server/kernel/receipts/composite-receipt-3.ts'
import { selectTerminalControl } from '../src/server/kernel/receipts/composite-receipt-5.ts'
import type { CustodyOf } from '../src/server/kernel/support/session-custody.ts'
import { findPreMutationDeniedControl } from '../src/server/v8-oracle-families.ts'
import {
  buildCapOriginIndex,
  canonicalNonAuthQuery,
  inferSupplementalHostCausalEdges,
} from '../src/server/v8-oracle-hydrate.ts'
import { chainSessionCustodyForScope } from '../src/server/verify/coding-prove/prove-session-custody.ts'
import { bearerArmIdentityStamp } from './helpers/prove-host-test-ports.ts'

type Entry = HostTranscriptEntry
const KEY = 'l905-cutover-test-key'
const ORIGIN = 'http://app-a.test'
const CLEAN: SessionCustody = { kind: 'clean' }
const PATH = '/v1/orgs/org_b/invites/inv_42/records'

function entry(
  exchangeId: string,
  ts: number,
  step: Partial<Entry['step']> = {},
  extra: Partial<Entry> = {},
): Entry {
  const status = step.status ?? 200
  const body = status < 300 ? '{"id":"inv_42","orgId":"org_b"}' : '{"error":"forbidden"}'
  return {
    exchangeId,
    seq: ts,
    timestampMs: ts,
    origin: ORIGIN,
    entityId: 'inv_42',
    actorPersona: 'member_a',
    actorRoleLabel: 'member (org_a)',
    cleanSession: true,
    step: {
      id: exchangeId,
      arm: 'probe',
      method: 'GET',
      route: PATH,
      pathAndQuery: PATH,
      status,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: null,
      },
      body,
      json: JSON.parse(body) as unknown,
      requestHeaders: { authorization: 'Bearer unit-member-a' },
      responseHeaders: { 'content-type': 'application/json' },
      ...step,
    },
    ...extra,
  } as Entry
}
const ablation = (step: Partial<Entry['step']> = {}): Entry =>
  entry('abl', 100, { status: 403, arm: 'control', ...step })
const write = (extra: Partial<Entry> = {}): Entry =>
  entry(
    'mut',
    200,
    {
      method: 'POST',
      pathAndQuery: '/v1/orgs/org_b/invites/inv_42/accept',
      route: undefined,
      requestJson: {},
    },
    extra,
  )
const use = (): Entry => entry('use', 300)

const actorOf = (e: Pick<Entry, 'actorPersona'>): string | null => e.actorPersona ?? null
const helpers = {
  normRouteFam: (p: string | null | undefined) => (p ?? '').split('?')[0]!,
  sameCredIdentity: (a: Entry, b: Entry) => actorOf(a) === actorOf(b),
  probeActorOf: actorOf,
  isLoginCap: () => false,
}
const hopOf = (hopId: string, id: string, e: Entry): CompositeProofReceipt['hops'][number] => ({
  hopId,
  surface: 'http',
  exchangeIds: [id],
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: 'member reads org_b records after invite acceptance',
  target: { origin: ORIGIN, method: e.step.method, pathAndQuery: e.step.pathAndQuery ?? '' },
  producedCapabilities: [],
  consumedCapabilities: [],
})
const receiptOf = (over: Partial<CompositeProofReceipt> = {}): CompositeProofReceipt => ({
  chainId: 'L905-K1-CUTOVER',
  terminalVulnClass: 'idor',
  hops: [hopOf('h1', 'mut', write()), hopOf('h2', 'use', use())],
  causalEdges: [
    {
      kind: 'state_transition_binding',
      fromHopId: 'h1',
      toHopId: 'h2',
      entityId: 'inv_42',
      ablationExchangeIds: ['abl'],
    },
  ],
  terminalImpact: {
    terminalHopId: 'h2',
    terminalExchangeId: 'use',
    claimedImpact: 'member reads org_b records',
    preChainControlExchangeIds: ['abl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
  ...over,
})
const byId = (es: readonly Entry[]): Map<string, Entry> => new Map(es.map(e => [e.exchangeId, e]))

const witness = (es: readonly Entry[], custodyOf: CustodyOf) =>
  verifyStateTransitionWitness({
    edge: receiptOf().causalEdges[0] as Extract<
      CompositeProofReceipt['causalEdges'][number],
      { kind: 'state_transition_binding' }
    >,
    fromHop: { hopId: 'h1', exchangeIds: ['mut'] },
    toHop: { hopId: 'h2', exchangeIds: ['use'] },
    termHopId: 'h2',
    entriesById: byId(es),
    dagDerivedCaps: new Set(),
    actorOf,
    probeTenantOf: () => 'org_a',
    resolveCapActor: () => null,
    isLoginCap: () => false,
    sameCredIdentity: helpers.sameCredIdentity,
    sameAccount: () => false,
    normRouteFam: helpers.normRouteFam,
    custodyOf,
  })
const replay = (es: readonly Entry[], custodyOf: CustodyOf, flag: boolean): boolean =>
  verifyFreshCleanReplay({
    r: { hops: [{}, {}], causalEdges: [{}] },
    cls: 'idor',
    isCross: true,
    isPrivEsc: false,
    opt: flag ? { requireCleanSessionFlag: true } : {},
    custodyOf,
    execItems: es.map(e => ({ id: e.exchangeId, e })),
    exOf: id => byId(es).get(id),
  }).ok

/** One positive read: the arms it reads, the arm carrying the stamp, and whether that arm was credited. */
interface ReadSite {
  readonly site: string
  readonly entries: () => Entry[]
  readonly stamped: string
  /** Paired sites credit a stamped ablation only beside a stamped terminal. */
  readonly pairedWith?: string
  readonly credited: (es: Entry[], custodyOf: CustodyOf) => boolean
}
const SITES: readonly ReadSite[] = [
  {
    site: 'hydrate-6 isCleanAb (edge inference)',
    entries: () => [ablation(), write(), use()],
    stamped: 'abl',
    pairedWith: 'use',
    credited: (es, custodyOf) =>
      inferSupplementalHostCausalEdges(
        receiptOf({ causalEdges: [] }),
        { entries: es },
        { ...helpers, collectDigests: () => new Set<string>(), custodyOf },
      ).extraInferredEdges.length > 0,
  },
  {
    site: 'family-4 isCleanDeniedControl',
    entries: () => [ablation(), write(), entry('cited', 250, { arm: 'control' }), use()],
    stamped: 'abl',
    pairedWith: 'use',
    credited: (es, custodyOf) =>
      findPreMutationDeniedControl({
        citedTwoXx: byId(es).get('cited')!,
        mutationEx: byId(es).get('mut')!,
        toEx: byId(es).get('use')!,
        entityId: 'inv_42',
        entriesById: byId(es),
        excludedIds: new Set(),
        toUsesNewCap: false,
        ...helpers,
        canonicalNonAuthQuery,
        custodyOf,
      })?.exchangeId === 'abl',
  },
  {
    site: 'state-witness labeled ablation',
    entries: () => [ablation(), write(), use()],
    stamped: 'abl',
    pairedWith: 'use',
    credited: (es, custodyOf) => witness(es, custodyOf).ok,
  },
  {
    site: 'state-witness unlabeled ablation',
    entries: () => [ablation({ arm: 'probe' }), write(), use()],
    stamped: 'abl',
    pairedWith: 'use',
    credited: (es, custodyOf) => witness(es, custodyOf).ok,
  },
  {
    site: 'state-witness precondition control',
    entries: () => [
      entry('own_denied', 50, {
        arm: 'control',
        status: 403,
        method: 'POST',
        pathAndQuery: write().step.pathAndQuery!,
        route: undefined,
        requestJson: {},
      }),
      ablation({ status: 409 }),
      write(),
      use(),
    ],
    stamped: 'own_denied',
    credited: (es, custodyOf) => {
      const w = witness(es, custodyOf)
      assert.ok(w.ok, w.reason)
      return w.evidence['bindingMode'] !== 'state_precondition'
    },
  },
  {
    site: 'composite-clean-replay post-mutation window',
    entries: () => [write(), entry('late', 400, {}, { cleanSession: false })],
    stamped: 'mut',
    credited: (es, custodyOf) => replay(es, custodyOf, false),
  },
  {
    site: 'composite-clean-replay requireCleanSessionFlag window',
    entries: () => [write(), entry('late', 400, {}, { cleanSession: false })],
    stamped: 'mut',
    credited: (es, custodyOf) => replay(es, custodyOf, true),
  },
  {
    site: 'composite-clean-replay requireCleanSessionFlag arm',
    entries: () => [use()],
    stamped: 'use',
    credited: (es, custodyOf) => replay(es, custodyOf, true),
  },
  {
    site: 'composite-receipt-5 terminal ablation control',
    entries: () => [ablation({ arm: 'probe' }), write(), use()],
    stamped: 'abl',
    pairedWith: 'use',
    credited: (es, custodyOf) => {
      const receipt = receiptOf()
      const dag = validateDagTopology(receipt)
      assert.ok(dag.ok)
      const options: CompositeVerifyOptions = {}
      const tx = { entries: es }
      const idx = indexTranscript(tx)
      const caps = buildCapOriginIndex(idx.entriesById.values(), /^anon/)
      const alias = buildCanonicalAliasResolver(options, idx.entriesById.values())
      const log = HostFactLog.fromTranscript(tx)
      const c = buildReceiptCtx(receipt, dag.dag, idx, log, tx, options, caps, alias, [], custodyOf)
      return (
        selectTerminalControl(
          c,
          undefined,
          PATH,
          'org_b',
          {
            hasExplicitVerifiedTermEdge: true,
            entriesById: idx.entriesById,
            attackerTenants: new Set(['org_a']),
          },
          () => false,
          {
            termRawActor: 'member_a',
            termAuthd: true,
            termMintedCred: false,
            termAblationIds: new Set(['abl']),
            hasExpEdge: true,
            foreignData: true,
          },
        ).terminalCtrl?.exchangeId === 'abl'
      )
    },
  },
  {
    site: 'composite-terminal-3 isBoundModeAReplay',
    entries: () => [use(), entry('mode_a', 400, { status: 409 }, { replayAttempt: 'mode_a' })],
    stamped: 'mode_a',
    credited: (es, custodyOf) =>
      isBoundModeAReplay(
        byId(es).get('mode_a')!,
        [byId(es).get('use')],
        (a, b) => actorOf(a as Entry) === actorOf(b as Entry),
        hostAfterIn(sealTranscriptView(es)),
        custodyOf,
      ),
  },
]

const stampAll = (es: Entry[], ids: readonly (string | undefined)[], c: SessionCustody): Entry[] =>
  es.map(e => (ids.includes(e.exchangeId) ? { ...e, sessionCustody: c } : e))
const sign = (e: Entry): Entry => ({ ...e, hostSignature: signHostRecord(e, KEY) })
const custodyFrom = (es: Entry[], key?: string): CustodyOf => {
  const log = HostFactLog.fromTranscript(
    { entries: es },
    key === undefined ? undefined : { attestationKey: key },
  )
  return id => log.sessionCustodyOf(id)
}

describe('FP-A: a raw clean stamp earns nothing at any positive kernel read', () => {
  for (const s of SITES)
    it(s.site, () => {
      const legacy = s.entries()
      assert.equal(s.credited(legacy, custodyFrom(legacy)), true, 'legacy credit is unchanged')
      const stamped = stampAll(s.entries(), [s.stamped], CLEAN)
      assert.equal(s.credited(stamped, custodyFrom(stamped)), false, 'keyless')
      const others = stamped.map(e => (e.exchangeId === s.stamped ? e : sign(e)))
      assert.equal(s.credited(others, custodyFrom(others, KEY)), false, 'unsigned in a keyed log')
      const signed = stampAll(s.entries(), [s.stamped, s.pairedWith], CLEAN).map(sign)
      assert.equal(s.credited(signed, custodyFrom(signed, KEY)), true, 'host-signed twin')
      const poisoned = stampAll(s.entries(), [s.stamped], {
        kind: 'poisoned',
        cause: 'own_commit',
        by: ['x1'],
      }).map(sign)
      assert.equal(s.credited(poisoned, custodyFrom(poisoned, KEY)), false, 'host-signed poison')
      const noFlag = signed.map(e => {
        if (e.exchangeId !== s.stamped) return e
        const { cleanSession: _flag, hostSignature: _stale, ...rest } = e
        return sign(rest)
      })
      // Only the default replay window credits an unflagged write, and it did so before K1.
      const unflagged = s.site === 'composite-clean-replay post-mutation window'
      assert.equal(
        s.credited(noFlag, custodyFrom(noFlag, KEY)),
        unflagged,
        'a stamp adds no credit',
      )
    })

  it('the witness names a stamp-only poison apart from the literal cleanSession=false refusal', () => {
    const tainted = [{ ...ablation(), cleanSession: false }, write(), use()]
    assert.match(witness(tainted, custodyFrom(tainted)).reason, /had cleanSession=false \(session/)
    const by = { kind: 'poisoned', cause: 'intervening_commit', by: ['x1'] } as const
    const es = stampAll([ablation(), write(), use()], ['use'], by).map(sign)
    assert.match(witness(es, custodyFrom(es, KEY)).reason, /\[session_poisoned\]/)
  })

  it('the legacy refusal pins of the P8A suite stay verbatim', () => {
    const p8a = readFileSync('tests/kovo-next-p8a-chain-ato-and-critical.test.ts', 'utf8')
    assert.ok(p8a.includes("assert.match(out.hint ?? '', /cleanSession=false/)"))
    assert.ok(p8a.includes('an unclean decoy never confirms'))
  })
})

interface CustodyPinCase {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    handle: string
    roleLabel: string
    tenant: string
    headerValue: string
  }[]
  readonly exchanges: readonly {
    id: string
    arm: 'control' | 'probe'
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders: Record<string, string>
    body: string
    requestJson?: unknown
    startedAtOffsetMs: number
    endedAtOffsetMs: number
  }[]
  readonly sessionCustodyPins: readonly {
    id: string
    stamps: Readonly<Record<string, SessionCustody>>
    signed: boolean
    confirmed: boolean
  }[]
}
const CORPUS = 'tests/parity/corpus'
const loadPins = (): [string, CustodyPinCase][] =>
  readdirSync(CORPUS)
    .filter(f => f.startsWith('r305-l905k1-'))
    .map(f => [f, JSON.parse(readFileSync(`${CORPUS}/${f}`, 'utf8')) as CustodyPinCase])

const pinEntries = (c: CustodyPinCase, stamps: Readonly<Record<string, SessionCustody>>): Entry[] =>
  c.exchanges.map((x, i) => {
    const p = c.personas.find(q => q.handle === x.persona)
    const at = 1_700_000_000_000 + x.startedAtOffsetMs
    const stamp = stamps[x.id]
    return {
      exchangeId: x.id,
      seq: i + 1,
      timestampMs: at,
      startedAt: at,
      endedAt: 1_700_000_000_000 + x.endedAtOffsetMs,
      origin: ORIGIN,
      actorPersona: p?.handle ?? null,
      actorRoleLabel: p?.roleLabel ?? null,
      cleanSession: true,
      ...(stamp === undefined ? {} : { sessionCustody: stamp }),
      step: {
        id: x.id,
        arm: x.arm,
        method: x.method,
        route: x.pathAndQuery,
        pathAndQuery: x.pathAndQuery,
        status: x.status,
        actor: {
          handle: p?.handle ?? null,
          role: p ? 'member' : null,
          tenant: p?.tenant ?? null,
          auth: p ? 'bearer' : 'unknown',
          sameSite: null,
        },
        body: x.body,
        json: JSON.parse(x.body) as unknown,
        ...(x.requestJson === undefined ? {} : { requestJson: x.requestJson }),
        requestHeaders: p ? { authorization: p.headerValue } : {},
        responseHeaders: x.responseHeaders,
      },
    } as Entry
  })
const pinReceipt = (es: readonly Entry[]): CompositeProofReceipt => {
  const [abl, mut, term] = [es[0]!, es[1]!, es[2]!]
  return receiptOf({
    hops: [hopOf('h1', mut.exchangeId, mut), hopOf('h2', term.exchangeId, term)],
    causalEdges: [
      {
        kind: 'state_transition_binding',
        fromHopId: 'h1',
        toHopId: 'h2',
        entityId: 'inv_42',
        ablationExchangeIds: [abl.exchangeId],
      },
    ],
    terminalImpact: {
      terminalHopId: 'h2',
      terminalExchangeId: term.exchangeId,
      claimedImpact: 'member reads org_b records',
      preChainControlExchangeIds: [abl.exchangeId],
      postChainReadbackExchangeIds: [],
    },
  })
}
const ATTACKER = { attackerPersonas: ['org_a_member'] }

describe('r305-l905k1 corpus pins through the composite verifier', () => {
  for (const [file, c] of loadPins())
    it(file, () => {
      assert.ok(c.sessionCustodyPins.length > 0)
      for (const pin of c.sessionCustodyPins) {
        const raw = pinEntries(c, pin.stamps)
        const entries = pin.signed ? raw.map(sign) : raw
        const res = verifyCompositeReceipt(
          pinReceipt(raw),
          { entries },
          { ...ATTACKER, ...(pin.signed ? { signingKey: KEY } : {}) },
        )
        assert.equal(res.confirmed, pin.confirmed, `${pin.id}: ${res.reason}`)
      }
    })
})

describe('composite-receipt-7 fact log fallback', () => {
  it('a forged signature on an uncited entry is a structured transcript_integrity rejection', () => {
    const [, tp] = loadPins().find(([f]) => f.endsWith('-tp.json'))!
    const entries = pinEntries(tp, {}).map(sign)
    const receipt = pinReceipt(entries)
    const options = { ...ATTACKER, signingKey: KEY }
    assert.equal(verifyCompositeReceipt(receipt, { entries }, options).confirmed, true)
    const forged = entries.map(e =>
      e.exchangeId === 'noise_read' ? { ...e, hostSignature: '0'.repeat(64) } : e,
    )
    const res = verifyCompositeReceipt(receipt, { entries: forged }, options)
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'transcript_integrity')
    assert.match(res.reason, /forged hostSignature on noise_read/)
  })
})

describe('chainSessionCustodyForScope', () => {
  const identityOf = bearerArmIdentityStamp()
  const arm = (id: string, at: number, over: Partial<HostExchangeFactInput> = {}) => {
    const persona = over.actor === undefined ? 'bob' : over.actor
    return {
      exchangeId: id,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: `/api/${id}`,
      status: 200,
      requestHeaders: {},
      responseHeaders: {},
      rawResponseBody: '{}',
      actor: persona,
      armIdentity: identityOf({
        persona: persona === null ? null : { id: persona, tenant: 't' },
        authorization: persona === null ? undefined : `Bearer ${persona}`,
      }) as HostArmIdentity,
      jarLineage: { kind: 'unattested', reason: persona === null ? 'no_persona' : 'no_jar' },
      timestampMs: at,
      startedAt: at,
      endedAt: at + 10,
      ...over,
    } as HostExchangeFactInput
  }
  const W = arm('W', 1000, { method: 'POST', actor: null })
  const derive = (...extra: HostExchangeFactInput[]) => {
    const log = new HostFactLog({ runId: 'r', signingKey: KEY })
    const named = new Map(
      [W, arm('n', 1100, { status: 403 }), arm('T', 1200), ...extra].map(x => [x.exchangeId, x]),
    )
    for (const x of named.values()) log.recordExchange(x)
    return chainSessionCustodyForScope(
      log,
      [{ producer: 'W', decoy: 'n', consumer: 'T' }],
      new Set(['W']),
      { forkId: null },
    )
  }
  it('stamps the write poisoned and an attested, untouched pair clean', () => {
    const c = derive()
    assert.deepEqual(c.get('W'), { kind: 'poisoned', cause: 'accepted_write', by: ['W'] })
    assert.deepEqual([c.get('n'), c.get('T')], [CLEAN, CLEAN])
  })
  it('any possibly landed write between n and T poisons T; a whole 401 / 403 does not', () => {
    const between = (over: Partial<HostExchangeFactInput>) =>
      derive(arm('x', 1150, { method: 'POST', ...over })).get('T')
    for (const status of [null, 200, 303, 409, 500])
      assert.deepEqual(between({ status }), {
        kind: 'poisoned',
        cause: 'intervening_commit',
        by: ['x'],
      })
    assert.equal(
      between({ status: 403, responseHeaders: { 'x-kovo-truncated': '1' } })?.kind,
      'poisoned',
    )
    assert.equal(between({ status: 403, responseSetCookieHeaderTruncated: true })?.kind, 'poisoned')
    assert.deepEqual(between({ status: 403 }), CLEAN)
  })
  it('a write overlapping n poisons n; the consumer principal writing W itself poisons T', () => {
    const overlap = derive(arm('x', 1095, { method: 'POST' }))
    assert.equal(overlap.get('n')?.kind, 'poisoned')
    const own = derive(arm('W', 1000, { method: 'POST' })).get('T')
    assert.deepEqual(own, { kind: 'poisoned', cause: 'own_commit', by: ['W'] })
  })
  it('names each attestation gap', () => {
    const gapOf = (over: Partial<HostExchangeFactInput>) => {
      const c = derive(arm('n', 1100, { status: 403, ...over })).get('n')
      return c?.kind === 'unattested' ? c.reason : c?.kind
    }
    assert.equal(
      gapOf({ jarLineage: { kind: 'unattested', reason: 'cookie_shadowed' } }),
      'jar_lineage_gap',
    )
    assert.equal(
      gapOf({ armIdentity: { kind: 'unattested', reason: 'broker_unprojected' } }),
      'arm_identity_unattested',
    )
    // A consumer the host cannot tell from the writer is treated as the writer.
    const unproven = arm('T', 1200, {
      armIdentity: { kind: 'unattested', reason: 'broker_unprojected' },
    })
    assert.deepEqual(derive(unproven).get('T'), {
      kind: 'poisoned',
      cause: 'own_commit',
      by: ['W'],
    })
  })
})

describe('capture plumbing', () => {
  const custody = new BrokerWireAuthCustody()
  const framing = (outbound: Record<string, string>, caller: Record<string, string> = outbound) =>
    projectWireFraming(
      custody,
      'run',
      { s: { outboundHeaders: outbound }, headerProfile: undefined } as unknown as Parameters<
        typeof projectWireFraming
      >[2],
      { headers: caller },
    )
  it('wireFraming records framing names with keyed digests only, and refuses a repeated carrier', () => {
    const f = framing({
      Origin: ORIGIN,
      'X-CSRF-Token': 'tok-1',
      Accept: '*/*',
      'Sec-Fetch-Mode': 'cors',
    })
    assert.ok(f.kind === 'recorded')
    assert.deepEqual(
      f.lines.map(l => l.name),
      ['origin', 'sec-fetch-mode', 'x-csrf-token'],
    )
    assert.ok(!JSON.stringify(f).includes('tok-1'))
    assert.deepEqual(framing({}), { kind: 'recorded', lines: [] })
    const twice = { 'X-CSRF-Token': 'a', 'x-csrf-token': 'b' }
    assert.deepEqual(framing({ 'x-csrf-token': 'b' }, twice), {
      kind: 'unattested',
      reason: 'duplicate_carrier',
    })
  })
  it('the live witness fields carry lineage, framing and an explicit empty CSRF binding', () => {
    const base = { jarLineage: { kind: 'unattested', reason: 'no_jar' }, wireFraming: framing({}) }
    const of = (res: object) =>
      factActorWitnessOf(null, undefined, false, res as unknown as BrokerExchangeResult)
    const bound = of({ ...base, csrfWireBinding: null })
    assert.deepEqual(bound.csrfWireBinding, {
      headerName: null,
      mirroredCookie: null,
      bodyFields: [],
    })
    assert.deepEqual([bound.jarLineage, bound.wireFraming], [base.jarLineage, base.wireFraming])
    assert.deepEqual(of({ ...base, responseSetCookieHeaderTruncated: true }).jarLineage, {
      kind: 'unattested',
      reason: 'header_truncated',
    })
    assert.equal('csrfWireBinding' in of(base), false)
  })
})
