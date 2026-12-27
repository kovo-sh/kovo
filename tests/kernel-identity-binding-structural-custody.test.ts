// @kernel
/**
 * C55-K2 (<1s, $0): `identity_binding` / `auth_state_machine` without lexical wordlists.
 *
 * The consent / recon-verb / binding-route regex stems are gone; both oracles decide on structural wire / canary custody:
 *  - binding: F mints the rotated credential R uses, or submits an untraced artifact after which the selector-free
 *    self-read's identity is displaced from the attacker to the victim (`binding_not_identity_flow`);
 *  - consent: a non-attacker act is a host-ledger canary mint, an inert (argument-free, non-redirecting) read, or a
 *    self-scoped write; a redirect, an argument-carrying read or a write submitting an untraced code / address vetoes.
 * The settlement routes an explicit `identity_binding` call (the advertised `auth_state_machine` mode) to the
 * identity-binding kernel, with the host canary ledger (`mintedCanaries`) in the fact graph.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph,
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import * as identityBindingModule from '../src/server/kernel/oracles/identity-binding.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { roundMintedCanaries } from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'
import { settle as settleAuthStateMachine } from '../src/server/verify/coding-prove/projector/builders/auth-state-machine.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'

const HERE = dirname(fileURLToPath(import.meta.url))
const C = 'kovo_c55k2_5d2e8b1f7a3c9e60'
const TOK: Readonly<Record<string, string>> = {
  mallory: 'Bearer att-tok-c55k2-7f3e9a2c4b1d',
  alice: 'Bearer vic-tok-c55k2-2b8d4e6f1a9c',
}
type Ex = RawFactExchangeInput
function ex(
  id: string,
  seq: number,
  persona: string,
  method: string,
  path: string,
  status: number,
  req?: unknown,
  res?: unknown,
  extra: Partial<Ex> = {},
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status,
    requestHeaders: { authorization: TOK[persona] ?? 'Bearer unknown-000000000' },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}
const MINT: MintedCanaryInput = {
  value: C,
  persona: 'alice',
  mintExchangeId: 'mint',
  mintSeq: 1,
  objectId: 'u_alice_c5',
}
const CLAIM: IdentityBindingClaim = {
  canary: C,
  attackerPrincipal: 'mallory',
  victimPrincipal: 'alice',
  credentialOwner: 'mallory',
  bindingExchangeId: 'bind',
  selfReadExchangeId: 'read',
  idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
  // Host custody of the victim principal (its vault JWT `sub`): the only identity that may displace R's self.
  victimIdentifiers: ['u_alice_c5'],
}
const ib = (exs: readonly Ex[]) =>
  evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: [MINT] }),
    claim: CLAIM,
  })
const seqd = (exs: readonly Ex[]): Ex[] => exs.map((e, i) => ({ ...e, seq: i + 1 }))

const mintEx = () =>
  ex('mint', 1, 'alice', 'PATCH', '/me', 200, { bio: C }, { id: 'u_alice_c5', bio: C })
const ctlEx = () =>
  ex('ctl', 2, 'mallory', 'GET', '/me', 200, undefined, { id: 'u_mallory_c5', bio: 'hi' })
/** Wording-free binding step: neither path nor op carries any retired binding vocabulary. */
const bindEx = (extra: Partial<Ex> = {}) =>
  ex('bind', 3, 'mallory', 'POST', '/v2/ops', 200, { ref: 'or_77c1a9e2' }, { ok: true }, extra)
const readEx = (extra: Partial<Ex> = {}) =>
  ex('read', 4, 'mallory', 'GET', '/me', 200, undefined, { id: 'u_alice_c5', bio: C }, extra)
const tp = (): Ex[] => [mintEx(), ctlEx(), bindEx(), readEx()]
const withVictimAct = (act: Ex) => ib(seqd([mintEx(), act, ctlEx(), bindEx(), readEx()]))
const expectReject = (
  res: { confirmed: boolean; rejectedBy: string | null; reason: string },
  by: string,
) => {
  assert.equal(res.confirmed, false, `expected ${by}`)
  assert.equal(res.rejectedBy, by, res.reason)
}

describe('C55-K2 kernel: wordlists retired', () => {
  test('identity-binding exports no consent / recon wordlist classifiers', () => {
    assert.equal('isConsentShaped' in identityBindingModule, false)
    assert.equal('isRecon' in identityBindingModule, false)
    assert.equal(typeof identityBindingModule.isInertRead, 'function')
  })
})

describe('C55-K2 identity_binding: structural post-setup binding', () => {
  test('TP: wording-free binding step carrying a wire argument confirms', () => {
    const res = ib(tp())
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  })
  test('FP: argument-free step (write or binding-vocabulary GET) binds nothing', () => {
    expectReject(
      ib([mintEx(), ctlEx(), bindEx({ requestBody: null, requestJson: undefined }), readEx()]),
      'binding_not_identity_flow',
    )
    const vocab = ex('bind', 3, 'mallory', 'GET', '/oauth/link', 200, undefined, { ok: true })
    expectReject(ib([mintEx(), ctlEx(), vocab, readEx()]), 'binding_not_identity_flow')
  })
  test('TP twin: an argument-free step that mints the rotated session R uses confirms', () => {
    const rot = 'rot-sid-c55k2-5d1a9e7c3b80'
    const bind = bindEx({
      requestBody: null,
      requestJson: undefined,
      responseHeaders: { 'set-cookie': `sid=${rot}` },
    })
    const res = ib([mintEx(), ctlEx(), bind, readEx({ requestHeaders: { cookie: `sid=${rot}` } })])
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  })
  test('TP: claiming an untraced DNS-name principal address binds; a DNS name the attacker was issued does not', () => {
    const claim = (extra: Partial<Ex> = {}) =>
      bindEx({
        requestJson: { domain: 'tenant-a.test' },
        requestBody: '{"domain":"tenant-a.test"}',
        ...extra,
      })
    const res = ib([mintEx(), ctlEx(), claim(), readEx()])
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
    const seen = ex('ctl', 2, 'mallory', 'GET', '/me', 200, undefined, {
      id: 'u_mallory_c5',
      org: 'tenant-a.test',
    })
    expectReject(ib([mintEx(), seen, claim(), readEx()]), 'binding_not_identity_flow')
  })
  test('only the root self-read displaces: a nested envelope fails closed even with an attested tenant swap', () => {
    const run = (
      ctlWs: Record<string, unknown>,
      readWs: Record<string, unknown>,
      wrap: (o: Record<string, unknown>) => Record<string, unknown> = o => ({ workspace: o }),
      mintRoot: Record<string, unknown> = readWs,
    ) =>
      evaluateIdentityBindingOracle({
        graph: buildEvidenceFactGraph({
          exchanges: [
            ex('mint', 1, 'alice', 'PATCH', '/account/ws', 200, { note: C }, mintRoot, {
              tenant: 'org_alice',
            }),
            ex('ctl', 2, 'mallory', 'GET', '/account/ws', 200, undefined, wrap(ctlWs), {
              tenant: 'org_mallory',
            }),
            bindEx({ tenant: 'org_mallory' }),
            readEx({
              pathAndQuery: '/account/ws',
              tenant: 'org_mallory',
              responseJson: wrap(readWs),
              responseBody: JSON.stringify(wrap(readWs)),
            }),
          ],
          mintedCanaries: [{ ...MINT, objectId: String(mintRoot['id']), tenant: 'org_alice' }],
        }),
        claim: CLAIM,
      })
    const own = { id: 'u_mallory_c5', org_id: 'org_mallory', note: 'own' }
    const vic = { id: 'u_alice_c5', org_id: 'org_alice', note: C }
    // R3-05 c55-k2 review #5: the root swap confirms; the same swap nested (envelope or feed item, any depth) is
    // wire-identical to a tenant-labelled item a follow or a victim-opened join surfaces, so it fails closed.
    const res = run(own, vic, o => o)
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
    // R3-05 c55-k2 review #8: a root workspace (session context) swap shows no host-attested principal identity.
    const ws = { id: 'ws_a_91', org_id: 'org_alice', note: C }
    expectReject(
      run({ id: 'ws_m_47', org_id: 'org_mallory', note: 'own' }, ws, o => o),
      'binding_not_identity_flow',
    )
    expectReject(run(own, vic), 'binding_not_identity_flow')
    expectReject(
      run(own, vic, o => ({ latest: o })),
      'binding_not_identity_flow',
    )
    expectReject(
      run(own, vic, o => ({ home: { workspace: o } })),
      'binding_not_identity_flow',
    )
    // The attacker identifier and tenant still named elsewhere in R: the self was not displaced.
    expectReject(
      run(own, { ...vic, via: ['u_mallory_c5', 'org_mallory'] }, o => o),
      'binding_not_identity_flow',
    )
  })
})

describe('C55-K2 identity_binding: wording-free consent custody', () => {
  test('victim write submitting an untraced code or principal address vetoes; self-scoped write confirms', () => {
    expectReject(
      withVictimAct(ex('v', 0, 'alice', 'POST', '/q/9', 200, { v: 'ZK41-QP77' }, { ok: true })),
      'victim_consent_present',
    )
    expectReject(
      withVictimAct(
        ex('v', 0, 'alice', 'PUT', '/q/9', 200, { to: 'someone@corp.test' }, { ok: true }),
      ),
      'victim_consent_present',
    )
    const form = ex(
      'v',
      0,
      'alice',
      'POST',
      '/q/9',
      200,
      undefined,
      { ok: true },
      {
        requestBody: 'to=someone%40corp.test',
        requestHeaders: {
          authorization: TOK.alice!,
          'content-type': 'application/x-www-form-urlencoded',
        },
      },
    )
    expectReject(withVictimAct(form), 'victim_consent_present')
    const twin = withVictimAct(
      ex('v', 0, 'alice', 'PATCH', '/me', 200, { theme: 'dark' }, { ok: true }),
    )
    assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
  })
  test('a code issued to the victim on the wire is traced (self-scoped redemption confirms)', () => {
    const issued = ex('iss', 0, 'alice', 'GET', '/q', 200, undefined, { v: 'ZK41-QP77' })
    const redeem = ex('v', 0, 'alice', 'POST', '/q/9', 200, { v: 'ZK41-QP77' }, { ok: true })
    const res = ib(seqd([mintEx(), issued, redeem, ctlEx(), bindEx(), readEx()]))
    assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  })
  test('argument-carrying or redirecting victim read vetoes; inert victim read confirms', () => {
    expectReject(
      withVictimAct(ex('v', 0, 'alice', 'GET', '/q?c=wdjbmjht', 200, undefined, { ok: true })),
      'victim_consent_present',
    )
    expectReject(withVictimAct(ex('v', 0, 'alice', 'GET', '/q', 302)), 'victim_consent_present')
    const twin = withVictimAct(ex('v', 0, 'alice', 'GET', '/q', 200, undefined, { items: [] }))
    assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
  })
  test('a foreign write is host-ledger setup only when it is the recorded mint of its own actor', () => {
    const forged = { ...MINT, persona: 'carol' }
    const graph = buildEvidenceFactGraph({
      exchanges: tp(),
      mintedCanaries: [MINT, { ...forged, value: 'kovo_other_c5_9a8b7c6d' }],
    })
    assert.equal(evaluateIdentityBindingOracle({ graph, claim: CLAIM }).confirmed, true)
  })
})

describe('C55-K2 auth_state_machine: wording-free consent and confounders', () => {
  const ATT = TOK.mallory!
  const base = () =>
    ex('base', 11, 'mallory', 'GET', '/v2/vault', 403, undefined, { error: 'forbidden' })
  const ctl = () =>
    ex('ctl', 12, 'mallory', 'POST', '/v2/ops', 403, { k: 'x1' }, { error: 'forbidden' })
  const step = () =>
    ex('step', 13, 'mallory', 'POST', '/v2/ops', 200, { k: 'x1', lift: true }, { ok: true })
  const read = () =>
    ex('read', 14, 'mallory', 'GET', '/v2/vault', 200, undefined, { plan: 'enterprise' })
  const run = (exs: readonly Ex[]) =>
    evaluateAuthStateMachineOracle({
      graph: buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: [] }),
      claim: {
        attackerPrincipal: 'mallory',
        baselineExchangeId: 'base',
        transitionExchangeId: 'step',
        controlExchangeId: 'ctl',
        readbackExchangeId: 'read',
        flawedParameter: 'lift',
      },
    })
  const chain = () => [base(), ctl(), step(), read()]
  test('TP and wording-free foreign vetoes', () => {
    assert.equal(run(chain()).confirmed, true)
    expectReject(
      run([ex('v', 1, 'alice', 'GET', '/q?c=wdjbmjht', 200, undefined, { ok: true }), ...chain()]),
      'victim_consent_present',
    )
    expectReject(
      run([ex('v', 1, 'alice', 'POST', '/q/9', 200, { v: 'ZK41-QP77' }, { ok: true }), ...chain()]),
      'victim_consent_present',
    )
    const inert = run([ex('v', 1, 'alice', 'GET', '/q', 200, undefined, { items: [] }), ...chain()])
    assert.equal(inert.confirmed, true, `${inert.rejectedBy}: ${inert.reason}`)
  })
  test('R3-05 review #3: a victim approving a letters-only code the attacker was issued consents', () => {
    const pair = ex(
      'pair',
      1,
      'mallory',
      'POST',
      '/v2/pair',
      200,
      { c: 'cli' },
      { uc: 'WDJB-MJHT' },
    )
    const approve = ex('v', 2, 'alice', 'POST', '/q/9', 200, { v: 'WDJB-MJHT' }, { ok: true })
    expectReject(run([pair, approve, ...chain()]), 'victim_consent_present')
    const self = ex('v', 2, 'alice', 'POST', '/q/9', 200, { v: 'WDJB-XXXX' }, { ok: true })
    // R3-05 c55-k2 review #4: once the attacker opened the pairing, any victim act may answer it (argument-free accept).
    expectReject(run([pair, self, ...chain()]), 'victim_consent_present')
    const twin = run([{ ...self, seq: 1 }, { ...pair, seq: 2 }, ...chain()])
    assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
  })
  test('an argument-carrying attacker GET in the window confounds; an inert attacker read does not', () => {
    const at = (path: string) => ex('x', 0, 'mallory', 'GET', path, 200, undefined, { ok: true })
    const shifted = (x: Ex) =>
      [base(), x, ...[ctl(), step(), read()]].map((e, i) => ({ ...e, seq: i + 1 }))
    expectReject(run(shifted(at('/q?go=1'))), 'confounding_transition_in_window')
    const inert = run(shifted({ ...at('/q'), requestHeaders: { authorization: ATT } }))
    assert.equal(inert.confirmed, true, `${inert.rejectedBy}: ${inert.reason}`)
  })
  test('a per-request correlation header is no argument; a one-off extra header on a read confounds', () => {
    const hdr = (e: Ex, v: string): Ex => ({
      ...e,
      requestHeaders: { ...e.requestHeaders, 'x-request-id': v },
    })
    const x = ex('x', 0, 'mallory', 'GET', '/q', 200, undefined, { ok: true })
    const exs = [base(), x, ctl(), step(), read()].map((e, i) => ({ ...e, seq: i + 1 }))
    const correlated = run(exs.map((e, i) => hdr(e, `rq-${e.exchangeId}-k7m2p${i}`)))
    assert.equal(correlated.confirmed, true, `${correlated.rejectedBy}: ${correlated.reason}`)
    const oneOff = exs.map(e => (e.exchangeId === 'x' ? hdr(e, 'g7k2-m9p4') : e))
    expectReject(run(oneOff), 'confounding_transition_in_window')
  })
})

describe('C55-K2 rejecting FP parity pin', () => {
  for (const id of [
    'c55-k2-identity-binding-untargeted-binding-fp',
    'r305-c55k2-identity-binding-visible-principal-follow-fp',
    'r305-c55k2-identity-binding-client-nonce-follow-fp',
    'r305-c55k2-identity-binding-content-only-displacement-fp',
    'r305-c55k2-identity-binding-short-code-handoff-fp',
    'r305-c55k2-identity-binding-argument-free-accept-fp',
    'r305-c55k2-nested-self-envelope-unattested-swap-fp',
    'r305-c55k2-tenant-labelled-feed-item-follow-fp',
    'r305-c55k2-nested-self-read-item-fails-closed-fp',
    'r305-c55k2-rolling-session-follow-fp',
    'r305-c55k2-root-latest-item-follow-fp',
    'r305-c55k2-self-route-mint-witness-fp',
    'r305-c55k2-session-context-switch-fp',
    'r305-c55k2-attested-principal-displacement-fp',
    'r305-c55k2-shared-context-principal-ref-fp',
    'r305-c55k2-session-selected-principal-fp',
    'r305-pmr0824-identity-binding-walk-budget-fp',
    'r305-pmr0824-identity-binding-attacker-ident-walk-fp',
  ])
    test(`${id}: rejecting cases reject, TP twins confirm`, () => {
      const doc = JSON.parse(
        readFileSync(join(HERE, 'parity', 'corpus', `${id}.json`), 'utf8'),
      ) as {
        id: string
        side: string
        expected: { confirmed: boolean }
        identityBinding: {
          cases: {
            id: string
            expected: { confirmed: boolean; rejectedBy?: string }
            claim: IdentityBindingClaim
            mintedCanaries: MintedCanaryInput[]
            exchanges: Ex[]
          }[]
        }
      }
      assert.equal(doc.id, id)
      assert.equal(doc.side, 'fp')
      assert.equal(doc.expected.confirmed, false)
      assert.ok(doc.identityBinding.cases.some(c => c.expected.confirmed))
      assert.ok(doc.identityBinding.cases.some(c => !c.expected.confirmed))
      for (const c of doc.identityBinding.cases) {
        const graph = buildEvidenceFactGraph({
          exchanges: c.exchanges,
          mintedCanaries: c.mintedCanaries,
        })
        const res = evaluateIdentityBindingOracle({ graph, claim: c.claim })
        assert.equal(
          res.confirmed,
          c.expected.confirmed,
          `${c.id}: ${res.rejectedBy} ${res.reason}`,
        )
        if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
      }
    })
})

// ---------------------------------------------------------------- settlement wiring (host canary ledger)
const ORIGIN = 'http://127.0.0.1:4255'
const HANDLE = '__KOVO_MINT_c55k2__'
interface Hop {
  role?: string
  persona: 'alice' | 'mallory'
  method: string
  path: string
  body: string
  status: number
  response: string
  handles?: string[]
}
/** The run fact log bound with vault login custody (`deriveVaultAuthCustodyFacts` shape: principal digests only). */
const custodyLog = (principals: readonly string[]): HostFactLog =>
  new HostFactLog({
    authCustodyFacts: freezeObservedAuthCustodyFacts({
      verifiedLoginTargets: [],
      idpOrigins: [],
      attestedPrincipalValues: principals.map(attestPrincipalValue),
      authLifecycleNamespaces: [],
      publicRoutes: [],
    }),
  })
const ATTESTED = ['u_alice_c5', 'u_mallory_c5']
function round(
  hops: readonly Hop[],
  factLog: HostFactLog = custodyLog(ATTESTED),
): { core: ProveHostCore; state: RoundState } {
  const exchanges = hops.map((h, i) => ({
    exchangeId: `ib-ex-${i + 1}`,
    seq: i + 1,
    origin: ORIGIN,
    method: h.method,
    path: h.path,
    pathAndQuery: h.path,
    query: {},
    requestHeaders: { authorization: TOK[h.persona]! },
    requestBody: h.body,
    requestJson: h.body ? JSON.parse(h.body) : null,
    status: h.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: h.response,
    responseJson: h.response ? JSON.parse(h.response) : null,
    actorPersona: h.persona,
    actorTenant: h.persona,
    actorRole: 'member',
    credentialFingerprint: `fp-${h.persona}`,
    ...(h.role ? { roleTag: h.role } : {}),
    usedHandles: h.handles ?? [],
  }))
  const core = testProveHostCore({
    runId: 'run-c55-k2',
    targetOrigin: ORIGIN,
    kernel: createProveHostKernel(),
    evidence: { kind: 'recorded', factLog, recordedIds: new Set<string>() },
  })
  const canaries = [{ handle: HANDLE, kind: 'victimCanary', plaintext: C }]
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries,
    bindings: newProveRoundBindings({}),
    seq: 100,
  } as unknown as RoundState
  return { core, state }
}
const HOPS: readonly Hop[] = [
  {
    persona: 'alice',
    method: 'PATCH',
    path: '/me',
    body: JSON.stringify({ bio: C }),
    status: 200,
    response: JSON.stringify({ id: 'u_alice_c5', bio: C }),
    handles: [HANDLE],
  },
  {
    role: 'baseline',
    persona: 'mallory',
    method: 'GET',
    path: '/me',
    body: '',
    status: 200,
    response: JSON.stringify({ id: 'u_mallory_c5', bio: 'hi' }),
  },
  {
    role: 'probe',
    persona: 'mallory',
    method: 'POST',
    path: '/v2/ops',
    body: JSON.stringify({ ref: 'or_77c1a9e2' }),
    status: 200,
    response: '{"ok":true}',
  },
  {
    role: 'afterRead',
    persona: 'mallory',
    method: 'GET',
    path: '/me',
    body: '',
    status: 200,
    response: JSON.stringify({ id: 'u_alice_c5', bio: C }),
  },
]
const settle = (hops: readonly Hop[], factLog?: HostFactLog) => {
  const { core, state } = round(hops, factLog)
  const r = settleAuthStateMachine({
    prepared: { kind: 'transcript' },
    envelope: sealRoundEnvelope(core, state),
    core,
    state,
    input: { oracle: 'identity_binding', script: '' },
  })
  assert.ok(r, 'multi-step round settles')
  return r
}

describe('C55-K2 settlement: identity_binding under the auth_state_machine route', () => {
  test('host canary ledger binds each victim canary to the first exchange that carried its handle', () => {
    const { state } = round(HOPS)
    assert.deepEqual(roundMintedCanaries(state), [
      { value: C, persona: 'alice', mintExchangeId: 'ib-ex-1', mintSeq: 1 },
    ])
  })
  test('a victim canary sent by another persona routes to the identity-binding kernel and confirms', () => {
    const r = settle(HOPS)
    assert.equal(r.confirmed, true, JSON.stringify(r))
    const receipt = (r as { receipt?: Readonly<Record<string, unknown>> }).receipt
    assert.equal(receipt?.['oracle'], 'identity_binding')
    assert.deepEqual(receipt?.['exchangeIds'], ['ib-ex-1', 'ib-ex-3', 'ib-ex-4'])
  })
  test('R3-05 review #8: without host login custody of the displacing identity the settlement fails closed', () => {
    for (const log of [custodyLog(['u_mallory_c5']), custodyLog(['org_alice'])]) {
      const r = settle(HOPS, log)
      assert.equal(r.confirmed, false)
      assert.equal(r.reasonCode, 'binding_not_identity_flow', JSON.stringify(r))
    }
  })
  test('a host custody gap (unobserved / digest-free custody, unbound fact log) is never a refutation', () => {
    const unbound = round(HOPS)
    const core: ProveHostCore = {
      ...unbound.core,
      evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
    }
    const gaps = [
      [settle(HOPS, new HostFactLog()), 'principal_custody_unattested'],
      [settle(HOPS, custodyLog([])), 'principal_custody_unattested'],
      [
        settleAuthStateMachine({
          prepared: { kind: 'transcript' },
          envelope: sealRoundEnvelope(core, unbound.state),
          core,
          state: unbound.state,
          input: { oracle: 'identity_binding', script: '' },
        }),
        'fact_log_unbound',
      ],
    ] as const
    for (const [r, code] of gaps) {
      assert.equal(r?.confirmed, false)
      assert.equal(r?.reasonCode, code, JSON.stringify(r))
      assert.notEqual(classifyKernelRejectCode(code), 'refuted', code)
    }
  })
  test('an argument-free binding step is rejected by the kernel through the settlement', () => {
    const hops = HOPS.map(h => (h.role === 'probe' ? { ...h, body: '' } : h))
    const r = settle(hops)
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'binding_not_identity_flow', JSON.stringify(r))
  })
  test('a missing binding step fails closed with an actionable identity-binding diagnostic', () => {
    const r = settle(HOPS.filter(h => h.role !== 'probe'))
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'missing_identity_binding_steps', JSON.stringify(r))
  })
})

describe('identity_binding: JSON walks fail closed over the registered kernel walk budget', () => {
  const issue = ex(
    'issue',
    1,
    'mallory',
    'POST',
    '/v2/pair',
    200,
    { start: true },
    { code: 'ZXQWRT' },
  )
  const submit = (codes: readonly unknown[]) =>
    ex('submit', 2, 'alice', 'POST', '/v2/pair/accept', 200, { codes }, { ok: true })
  const handed = (d: Ex): boolean => {
    const graph = buildEvidenceFactGraph({ exchanges: [issue, d], mintedCanaries: [] })
    return identityBindingModule.handedCode(graph, graph.exchangesById.get('submit')!, 'mallory')
  }
  test('a short code handed past any fixed array prefix is still seen', () => {
    const pad = Array.from({ length: 64 }, (_, i) => `pad${i}`)
    assert.equal(handed(submit(['ZXQWRT'])), true)
    assert.equal(handed(submit([...pad, 'ZXQWRT'])), true)
    assert.equal(handed(submit(pad)), false)
  })
  test('a request JSON beyond the walk budget vetoes as a possible hand-off, classified as a host gap', () => {
    const over = submit(Array.from({ length: 5000 }, (_, i) => i))
    assert.equal(handed(over), true)
    const graph = buildEvidenceFactGraph({ exchanges: [issue, over], mintedCanaries: [] })
    assert.equal(identityBindingModule.codesUnwalkable(graph.exchangesById.get('submit')!), true)
    assert.equal(identityBindingModule.codesUnwalkable(graph.exchangesById.get('issue')!), false)
  })
  test('a victim JSON body beyond the walk budget rejects before any identity judgement', () => {
    const big = ex(
      'mint',
      1,
      'alice',
      'PATCH',
      '/me',
      200,
      { bio: C, pad: Array.from({ length: 5000 }, (_, i) => i) },
      { id: 'u_alice_c5', bio: C },
    )
    const res = ib([big, ctlEx(), bindEx(), readEx()])
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'json_walk_budget_exhausted', res.reason)
    assert.equal(classifyKernelRejectCode('json_walk_budget_exhausted'), 'inconclusive')
  })
})
