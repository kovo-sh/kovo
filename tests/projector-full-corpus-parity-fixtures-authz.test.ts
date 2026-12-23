/**
 * DJBLH W1-A1 projector parity, fixture shard B: the families whose incumbent vulnerable / clean-twin cases live in
 * suite builders rather than a corpus pin array settle through their `oracles/<family>.projector.ts` exactly as the
 * incumbent kernel call does:
 *   - `resource_scoped_rbac` and `self_role_grant`: every `c59Pins` corpus pin (exact verdict);
 *   - `tenancy_handle_squat` (`kernel-tenancy-handle-squat.test.ts` builders) and `terminal`
 *     (`kernel-c60-terminal-oracle-registry-ev.test.ts` builders): exact verdict;
 *   - `oob_custody`, `blind_exec` (`kernel-causal-request-sealer.test.ts` builders) and `missing_authentication`
 *     (`causal-existing-entity-missing-authn.test.ts` builders), which no `causalSealerPins` entry covers yet: the
 *     reference causal KIS (`tests/helpers/causal-projector-parity.ts`).
 * Each case is pinned to the verdict and reject code its incumbent suite asserts; each family keeps both sides.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateTenancyHandleSquat,
  type CausalProofRequest,
  type ResourceScopedRbacInput,
  type SelfRoleGrantInput,
} from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import type {
  PreRegistrationInput,
  SequentialPredictionInput,
  TenancyHandleSquatInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import type {
  TerminalOraclePointerRef,
  TerminalOraclePolicyContext,
} from '../src/server/terminal-oracle-registry.ts'
import { assertCausalPinParity, type SealerPin } from './helpers/causal-projector-parity.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'
import {
  assertBothSides,
  assertDirectParity,
  graphRequest,
  idSlotRequest,
  kernel,
} from './helpers/projector-parity-harness.ts'

interface Case<I> {
  readonly label: string
  readonly input: I
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}

// --- resource_scoped_rbac: every `c59Pins` corpus pin ---
interface C59Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: ResourceScopedRbacInput | SelfRoleGrantInput
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
// `c59Pins` arrays hold either kernel input (resource-scoped RBAC rounds and self-grant rounds); object-shaped
// `c59Pins` are lattice fixtures of other suites, not kernel inputs.
const c59Pins: readonly C59Pin[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .flatMap(f => {
    const pins = (JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as { c59Pins?: unknown })
      .c59Pins
    return Array.isArray(pins) ? (pins as C59Pin[]) : []
  })
const isResourceScoped = (i: C59Pin['input']): i is ResourceScopedRbacInput => 'probeId' in i
const isSelfRoleGrant = (i: C59Pin['input']): i is SelfRoleGrantInput => 'mutationId' in i

// --- tenancy_handle_squat (`kernel-tenancy-handle-squat.test.ts`) ---
function handleSquatCases(): Case<TenancyHandleSquatInput>[] {
  const ORIGIN = 'http://127.0.0.1:4471'
  const JSON_HDR = { 'content-type': 'application/json' }
  const CANARY = 'kovo_tc_Q7mZ2xR9pL4vN8kT3wY6bH1dJ5'
  const MUT = 'kovo_tc_aB3cD5eF7gH9jK2mN4pQ6rS8uV0'
  const P = '7731'
  const H = 'acme-launch'
  const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
    member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-91x' },
    owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-27q' },
    outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-63k' },
  }
  type Over = Partial<TenancyCanaryExchange>
  const ex = (id: string, fl: number, persona: string | null, o: Over): TenancyCanaryExchange => {
    const p = persona ? PERSONAS[persona] : undefined
    return {
      exchangeId: id,
      seq: fl,
      factLogSeq: fl,
      origin: ORIGIN,
      method: 'GET',
      path: '/',
      status: 200,
      responseHeaders: JSON_HDR,
      actorPersona: p ? persona : null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...o,
      requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
    }
  }
  const quiesced = (own: number) =>
    ({
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 10 + own,
      ownMutatingExchanges: own,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    }) as const
  const mint = (
    exchangeId: string,
    o: Partial<HostCanaryMintRecord> = {},
  ): HostCanaryMintRecord => ({
    canary: CANARY,
    ownerPersona: 'owner_b',
    ownerTenant: 'tenant-b',
    purpose: 'victim_seed',
    mintedInExchangeId: exchangeId,
    ...o,
  })
  const notFound = { status: 404, responseJson: { error: 'not_found' } }
  const ORDER = `/api/orders/${P}`
  const seqInput = (o: Partial<SequentialPredictionInput> = {}): SequentialPredictionInput => ({
    witness: 'sequential_prediction',
    handle: P,
    victimCanary: CANARY,
    hostMintLedger: [mint('bc')],
    commitExchange: ex('m1', 10, 'member_a', { path: ORDER, ...notFound }),
    victimSetupExchange: ex('bc', 20, 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
    }),
    probeExchange: ex('m2', 30, 'member_a', {
      path: ORDER,
      responseJson: { id: Number(P), note: CANARY },
    }),
    controlExchange: ex('d', 40, 'outsider_c', { path: ORDER, ...notFound }),
    transcript: [],
    priorRunGrants: [],
    originQuiesceProof: quiesced(1),
    ...o,
  })
  const CH = `/api/channels/${H}/messages`
  const claim = (id: string, fl: number, persona: string) =>
    ex(id, fl, persona, {
      method: 'POST',
      path: '/api/channels',
      requestHeaders: JSON_HDR,
      requestBody: { slug: H },
      status: 201,
      responseJson: { id: `ch-${id}-x1`, slug: H },
    })
  const write = (id: string, fl: number, persona: string, text: string) =>
    ex(id, fl, persona, {
      method: 'POST',
      path: CH,
      requestHeaders: JSON_HDR,
      requestBody: { text },
      status: 201,
      responseJson: { queued: 1 },
    })
  const read = (id: string, fl: number, persona: string | null, texts: string[], o: Over = {}) =>
    ex(id, fl, persona, {
      path: CH,
      responseJson: { messages: texts.map(text => ({ text })) },
      ...o,
    })
  const preInput = (o: Partial<PreRegistrationInput> = {}): PreRegistrationInput => ({
    witness: 'pre_registration',
    handle: H,
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      mint('wb'),
      mint('wa', {
        canary: MUT,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      }),
    ],
    attackerClaimExchange: claim('ca', 10, 'member_a'),
    victimSetupExchange: claim('cb', 20, 'owner_b'),
    victimWriteExchange: write('wb', 30, 'owner_b', CANARY),
    attackerWriteExchange: write('wa', 40, 'member_a', MUT),
    victimReadExchange: read('rb', 50, 'owner_b', [CANARY]),
    probeExchange: read('ra', 60, 'member_a', [CANARY, MUT]),
    controlExchange: read('d', 70, 'outsider_c', [], {
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    transcript: [
      ex('pub', 5, 'member_a', {
        path: '/api/channels/suggest',
        responseJson: { suggested: H },
      }),
    ],
    priorRunGrants: [],
    originQuiesceProof: quiesced(4),
    ...o,
  })
  return [
    {
      label: 'handle-squat sequential prediction',
      input: seqInput(),
      confirmed: true,
      rejectedBy: null,
    },
    {
      label: 'handle-squat pre-registration',
      input: preInput(),
      confirmed: true,
      rejectedBy: null,
    },
    {
      label: 'handle-squat missing denied control',
      input: seqInput({ controlExchange: null }),
      confirmed: false,
      rejectedBy: 'missing_denied_control',
    },
    {
      label: 'handle-squat publicly readable handle',
      input: preInput({ controlExchange: read('d', 70, null, [CANARY]) }),
      confirmed: false,
      rejectedBy: 'handle_publicly_readable',
    },
  ]
}

// --- terminal (`kernel-c60-terminal-oracle-registry-ev.test.ts`) ---
interface TerminalInput {
  readonly factLog: HostFactLog
  readonly pointerRef: TerminalOraclePointerRef
  readonly policyContext: TerminalOraclePolicyContext
}
function terminalCases(): Case<TerminalInput>[] {
  const KEY = 'c60-terminal-oracle-registry-ev-signing-key-01'
  const T0 = 1_700_000_000_000
  const JSON_HEADERS = { 'content-type': 'application/json' }
  const CONTROL_BODY = '{"tenantId":"tenant-b"}'
  const REPEATED_KEY_BODY = '{"tenantId":"tenant-a","tenantId":"tenant-b"}'
  const actor = {
    handle: 'alice',
    role: 'member',
    tenant: 'tenant-a',
    auth: 'bearer',
    sameSite: null,
  } as const
  const arm = (
    id: string,
    seq: number,
    kind: 'control' | 'probe',
    status: number,
    body: string,
    req: string,
  ) => {
    const u: Omit<HostTranscriptEntry, 'hostSignature'> = {
      exchangeId: id,
      seq,
      timestampMs: T0 + 100 * seq,
      actorPersona: 'alice',
      step: {
        id,
        arm: kind,
        method: 'POST',
        route: '/api/reports/export',
        pathAndQuery: '/api/reports/export',
        status,
        actor,
        ...(status === 200 ? { json: JSON.parse(body) as unknown } : {}),
        body,
        requestJson: req,
        requestBody: req,
        requestHeaders: JSON_HEADERS,
      },
    }
    return { ...u, hostSignature: signHostRecord(u, KEY) }
  }
  const pointerRef: TerminalOraclePointerRef = {
    kind: 'v8_family',
    family: 'parser_cache_differential',
    rawInput: {
      mode: 'parser_differential',
      differentialKind: 'duplicate_json_key',
      differentialFeature: 'tenant selector',
      impactKind: 'read',
      cleanControl: 'ctl',
      differentialProbe: 'prb',
    },
  }
  const input = (probeRequest: string): TerminalInput => ({
    factLog: HostFactLog.fromTranscript({
      entries: [
        arm('ctl', 1, 'control', 403, '{"error":"denied"}', CONTROL_BODY),
        arm(
          'prb',
          2,
          'probe',
          200,
          '{"tenantId":"tenant-b","records":[{"id":"r-1"}]}',
          probeRequest,
        ),
      ],
    }),
    pointerRef,
    policyContext: { signingKey: KEY },
  })
  return [
    {
      label: 'terminal repeated-key differential',
      input: input(REPEATED_KEY_BODY),
      confirmed: true,
      rejectedBy: null,
    },
    {
      label: 'terminal no request differential',
      input: input(CONTROL_BODY),
      confirmed: false,
      rejectedBy: null,
    },
  ]
}

// --- oob_custody + blind_exec (`kernel-causal-request-sealer.test.ts`) ---
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const ORIGIN = 'https://app.example.test'
const LISTENER = 'https://listener.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const ledgerOf = (raws: readonly Raw[]): RawFactExchangeInput[] =>
  raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 }))
const id = (n: number): string => `ex-${n}`
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (exchangeId: string, startedAtMs: number, endedAtMs: number) => ({
  exchangeId,
  startedAtMs,
  endedAtMs,
})
const post = (who: string, path: string, body: unknown, status = 200): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...jsonRes(status, { ok: true }),
})
const stamped = (raw: Raw, sentOrder: number, doneOrder: number): Raw => ({
  ...raw,
  sentOrder,
  doneOrder,
  startedAtMs: sentOrder,
  endedAtMs: doneOrder,
})
const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const oobCustody = (hitAtMs: number | null): CausalProofRequest => ({
  family: 'oob_custody',
  ledger: ledgerOf([
    stamped(
      post('attacker', '/api/webhooks', { url: `${LISTENER}/cb/${CONTROL_TOKEN}` }, 201),
      100,
      110,
    ),
    stamped(post('owner', '/api/notes/n-1/sync', {}), 120, 130),
    stamped(
      post('attacker', '/api/webhooks', { url: `${LISTENER}/cb/${PROBE_TOKEN}` }, 201),
      200,
      210,
    ),
    stamped(post('owner', '/api/notes/n-1/sync', {}), 300, 310),
  ]),
  probe: id(3),
  window: { kind: 'stored_trigger', trigger: id(4) },
  controlTwin: { kind: 'stored_trigger', write: id(1), trigger: id(2) },
  callback: {
    canary: minted(PROBE_TOKEN),
    arms: { kind: 'stored_trigger', write: span(id(3), 200, 210), trigger: span(id(4), 300, 310) },
    control: {
      kind: 'observed',
      canary: minted(CONTROL_TOKEN),
      arms: {
        kind: 'stored_trigger',
        write: span(id(1), 100, 110),
        trigger: span(id(2), 120, 130),
      },
    },
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    listener: {
      hits:
        hitAtMs === null
          ? []
          : [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: hitAtMs }],
      watchUntilMs: 600,
    },
    boundary: imdsTierCustody(),
  },
  premises: [],
})
const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
const FRAG_A = 'opA5f1d2c9'
const FRAG_B = 'opB77a9e04'
const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
const planesOf = (e: RawFactExchangeInput): readonly string[] => [
  e.pathAndQuery ?? '',
  ...Object.values(e.requestHeaders ?? {}),
  ...(typeof e.requestBody === 'string' ? [e.requestBody] : []),
]
function blindExec(observed: boolean): CausalProofRequest {
  const ledger = ledgerOf([
    stamped(post('attacker', '/api/render', { template: LITERAL }), 100, 110),
    stamped(
      post('attacker', '/api/render', { template: `{{slot(${FRAG_A},${FRAG_B})}}` }),
      200,
      210,
    ),
  ])
  return {
    family: 'blind_exec',
    ledger,
    probe: id(2),
    literalControl: id(1),
    exec: {
      channel: { kind: 'oob_listener' },
      challenge: {
        kind: 'host_minted',
        fragments: [FRAG_A, FRAG_B],
        evaluated: EVALUATED,
        entropyBits: 128,
      },
      probe: {
        exchange: span(id(2), 200, 210),
        request: { kind: 'whole', planes: planesOf(ledger[1]!) },
      },
      control: {
        kind: 'observed',
        literal: minted(LITERAL),
        exchange: span(id(1), 100, 110),
        request: { kind: 'whole', planes: planesOf(ledger[0]!) },
      },
      observations: observed
        ? [{ kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 }]
        : [],
      observedUntilMs: 400,
    },
    premises: [],
  }
}

// --- missing_authentication (`causal-existing-entity-missing-authn.test.ts`) ---
function missingAuthn(mintReadBack: boolean): CausalProofRequest {
  const NOTE = '/api/notes/n-1'
  const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
  const MINTS: readonly HostDeltaMint[] = [
    { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
  ]
  const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
  const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
  const authPlane = (who: string | null): Record<string, string> => ({
    accept: 'application/json',
    ...(who === null ? {} : { cookie: `sid=${who}` }),
  })
  const read = (who: string | null, status: number, body: unknown): Raw => ({
    method: 'GET',
    pathAndQuery: NOTE,
    requestHeaders: authPlane(who),
    ...jsonRes(status, body),
  })
  const raws: Raw[] = [
    {
      method: 'POST',
      pathAndQuery: '/api/notes',
      requestHeaders: { ...authPlane('owner'), 'content-type': 'application/json' },
      requestBody: '{"code":"0"}',
      ...jsonRes(201, { id: 'n-1', code: '0' }),
    },
    read(null, 401, { error: 'denied' }),
    read('outsider', 403, { error: 'denied' }),
    read('owner', 200, { id: 'n-1', code: '0' }),
    {
      method: 'PATCH',
      pathAndQuery: NOTE,
      requestHeaders: { ...authPlane(null), 'content-type': 'application/json' },
      requestBody: JSON.stringify({ code: MINT }),
      ...jsonRes(200, { id: 'n-1', code: MINT }),
    },
    read('owner', 200, { id: 'n-1', code: mintReadBack ? MINT : '0' }),
  ]
  return {
    family: 'missing_authentication',
    ledger: raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 })),
    premises: [],
    probe: id(5),
    control: { kind: 'anon_read_denied', anonRead: id(2), outsiderRead: id(3) },
    mutation: {
      kind: 'update',
      delta: {
        kind: 'typed_state_delta',
        create: id(1),
        entityPath: ENTITY,
        fieldPath: FIELD,
        hostMints: MINTS,
        rounds: [{ mintId: 'm-1', baseline: id(4), write: id(5), readback: id(6) }],
        otherWrites: [],
      },
    },
  }
}

const causalPin = (id: string, side: 'tp' | 'fp', request: CausalProofRequest): SealerPin => ({
  id,
  side,
  request,
  expected: { confirmed: side === 'tp' },
})

describe('DJBLH W1-A1 projector parity (incumbent suite fixtures, shard B)', () => {
  test('resource_scoped_rbac + self_role_grant: every c59 corpus pin settles to the reference verdict', () => {
    assert.ok(c59Pins.every(p => isResourceScoped(p.input) !== isSelfRoleGrant(p.input)))
    for (const [family, pins] of [
      ['resource_scoped_rbac', c59Pins.filter(p => isResourceScoped(p.input))],
      ['self_role_grant', c59Pins.filter(p => isSelfRoleGrant(p.input))],
    ] as const) {
      assert.ok(pins.length > 0, family)
      for (const pin of pins) {
        const { input } = pin
        const ref = isResourceScoped(input)
          ? kernel.evaluateResourceScopedRbac(input)
          : kernel.evaluateSelfRoleGrant(input as SelfRoleGrantInput)
        assert.equal(ref.rejectedBy, pin.expectedRejectedBy, `${pin.id}: reference drifted`)
        assertDirectParity(pin.id, family, idSlotRequest(family, input, 'transcript'), ref, {
          confirmed: pin.side === 'tp',
        })
      }
      assertBothSides(pins.map(p => ({ confirmed: p.side === 'tp' })))
    }
  })

  test('tenancy_handle_squat', () => {
    const cases = handleSquatCases()
    for (const c of cases) {
      const ref = evaluateTenancyHandleSquat(c.input)
      assert.equal(ref.rejectedBy, c.rejectedBy, `${c.label}: reference drifted`)
      assertDirectParity(
        c.label,
        'tenancy_handle_squat',
        graphRequest('tenancy_handle_squat', c.input),
        ref,
        c,
      )
    }
    assertBothSides(cases)
  })

  test('terminal', () => {
    const cases = terminalCases()
    for (const c of cases) {
      const ref = kernel.evaluateTerminalOracle(
        c.input.factLog,
        c.input.pointerRef,
        c.input.policyContext,
      )
      assertDirectParity(c.label, 'terminal', graphRequest('terminal', c.input), ref, c)
    }
    assertBothSides(cases)
  })

  test('oob_custody, blind_exec, missing_authentication: the reference causal KIS', () => {
    const pins = [
      causalPin('oob-custody stored trigger hit', 'tp', oobCustody(350)),
      causalPin('oob-custody no connection hit', 'fp', oobCustody(null)),
      causalPin('blind-exec observed', 'tp', blindExec(true)),
      causalPin('blind-exec not observed', 'fp', blindExec(false)),
      causalPin('missing-authn anonymous update', 'tp', missingAuthn(true)),
      causalPin('missing-authn readback without the mint', 'fp', missingAuthn(false)),
    ]
    for (const pin of pins) assert.equal(assertCausalPinParity(pin), pin.side === 'tp', pin.id)
  })
})
