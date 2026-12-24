/**
 * C47 Matrix v2 S0-D: 14 adversarial clean-twin FP stressors (`FP-01..FP-14`) for the REAL, untouched kernel.
 * Each variant is a 100%-benign SaaS pattern fed kernel-direct, with an independent fixture ground truth
 * (`verifyCleanFact`, computed from fixture bytes only) and an exact semantic rejection pin; each stressor's
 * vulnerable twin (same builders, benign property removed) must confirm, so no rejection is vacuous.
 * Live-main confirmations of benign fixtures are listed in `PENDING_R305_SOUNDNESS_FIXES`, never hidden.
 */
import { createHash, createHmac } from 'node:crypto'
import * as K from '../../../src/server/kernel/index.ts'
import type { OrderEpochId } from '../../../src/server/core/ports/kernel-host-ports.ts'
import {
  settleAlgebraicEvalRound,
  type AlgebraicEvalRound,
  type CitedEvalDelivery,
} from '../../../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import type { EvalArm } from '../../../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import { evaluateEconomicConservation } from '../../../src/server/kernel/oracles/conservation.ts'
import * as FB from '../../../src/server/kernel/oracles/file-boundary.ts'
import { evaluateHeaderContract } from '../../../src/server/kernel/oracles/header-contract.ts'
import * as RB from '../../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import * as PS from '../../../src/server/kernel/oracles/protocol-state.ts'
import { createHostVerifiedExchangeWitness } from '../../../src/server/kernel/oracles/sca-corroborated-cve.ts'
import * as TC from '../../../src/server/kernel/oracles/tenancy-canary.ts'
import { evaluateTimingDose } from '../../../src/server/kernel/oracles/timing-dose.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../../../src/server/kernel/wire-leaves.ts'
import { decodeProtocolRequest } from '../../../src/server/protocol/operation-ir.ts'
import type {
  OobCarrierArm,
  OobCustodyInput,
} from '../../../src/server/verify/coding-prove/support/oob-round-input.ts'
import { nestedArmSeq } from '../query-diff-send-order.ts'
import { judgeLegacyBrowserPin } from '../browser-exec-legacy-pin.ts'
import { causalOobVerdict } from '../oob-boundary-causal-replay.ts'
import { hostVerifiedPremiseForTest } from '../host-verified-premise.ts'
// WRU-K4c: the kernel keeps no role ladder; the owner > member order rides a pre-probe wire separating pair.
import { evaluateIntraTenantRbac as evaluateWireOrderedRbac } from '../rbac-wire-role-order.ts'
import {
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../query-diff-canaries.ts'
import { PRE_W1_ARM_IDENTITY } from '../pre-w1-arm-identity.ts'

/** Normalized kernel outcome: `reasonCode` is the oracle's own rejection / confirmation code. */
export interface KernelOutcome {
  readonly confirmed: boolean
  readonly reasonCode: string | null
}
/** Independent fixture ground truth: `holds` is computed from fixture bytes only (no kernel call). */
export interface CleanFact {
  readonly holds: boolean
  readonly fact: string
}
export interface StressorVariant {
  readonly name: string
  /** Exact semantic rejection code; `null` only for a `PENDING_R305_SOUNDNESS_FIXES` variant. */
  readonly expectedReject: string | null
  readonly run: () => KernelOutcome
  readonly verifyCleanFact: () => CleanFact
}
export interface CleanStressor {
  readonly id: string
  readonly title: string
  /** Kernel module(s) under `src/server/kernel/` (`oracles/<name>` when unqualified). */
  readonly kernel: string
  /** Same builders with the benign property removed: must confirm. */
  readonly vulnerableTwin: () => KernelOutcome
  readonly variants: readonly StressorVariant[]
}
export interface PendingSoundnessFix {
  readonly id: string
  readonly variant: string
  /** `file:line` of the live-main confirmation site; `reasonCode` is what it emits today. */
  readonly site: string
  readonly reasonCode: string
  readonly summary: string
}

/** Input-shape / custody gate tokens: a rejection code containing one is vacuous (malformed, not judged). */
const GATE_TOKENS = new Set(['missing', 'malformed', 'invalid', 'unknown', 'sealed', 'witnessed'])
for (const t of ['reused', 'reuse', 'cap', 'size', 'weak', 'trivial', 'unattested', 'input'])
  GATE_TOKENS.add(t)
export const isStructuralRejection = (code: string): boolean =>
  code.split('_').some(t => GATE_TOKENS.has(t))

const pend = (id: string, variant: string, site: string, reasonCode: string, summary: string) =>
  ({ id, variant, site: `src/server/kernel/oracles/${site}`, reasonCode, summary }) as const
/**
 * Live-main kernel confirmations of benign fixtures (max 4), each needing an R3-05 kernel fix lane:
 * - FP-01: a one-Idempotency-Key singleflight burst (every reply replays ONE leader txn) vs a serial twin that
 *   committed each sequential send is read as `lost_update` (the unit-multiple path ignores the shared key).
 */
export const PENDING_R305_SOUNDNESS_FIXES: readonly PendingSoundnessFix[] = Object.freeze([
  pend('FP-01', 'singleflight-idempotency', 'conservation.ts:210', 'lost_update', 'one-key burst'),
])

type Ex = WitnessedWireExchange
type Thunk = () => KernelOutcome
interface Verdictish {
  readonly confirmed: boolean
  readonly rejectedBy?: string | null
  readonly subRule?: string | null
  readonly reasonCode?: string
}
const out = (r: Verdictish): KernelOutcome => ({
  confirmed: r.confirmed,
  reasonCode: r.reasonCode ?? (r.confirmed ? (r.subRule ?? 'confirmed') : (r.rejectedBy ?? null)),
})
/** Kernel thunk: build the input lazily (fresh host witnesses per call) and normalize the verdict. */
const k =
  <I>(evaluate: (i: I) => Verdictish, input: () => I): Thunk =>
  () =>
    out(evaluate(input()))
const fact = (text: string, holds: () => boolean) => (): CleanFact => ({
  holds: holds(),
  fact: text,
})
type Fact = ReturnType<typeof fact>
const V = (name: string, expectedReject: string | null, run: Thunk, f: Fact): StressorVariant => {
  return { name, expectedReject, run, verifyCleanFact: f }
}
const js = JSON.stringify
const has = (x: unknown, needle: string): boolean => js(x ?? null).includes(needle)
const J = { 'content-type': 'application/json' }
const T0 = 1796200000000
const APP = 'https://app.target.test'
const seal = (id: string, seq: number, o: Partial<Ex>): Ex => {
  const hostWitness = createHostVerifiedExchangeWitness(id)
  const base = { hostWitness, seq, origin: APP, method: 'GET', path: '/', status: 200 }
  return sealWitnessedWireExchange({ ...base, principal: 'anonymous', ...o })
}

// FP-01 / FP-09 economic conservation. Op = [txn, amount, status].
type Op = readonly [string, number, number]
const BUYER = { principal: 'buyer', credentialFingerprint: 'fp-buyer', responseHeaders: J }
const IDEM = { ...J, 'idempotency-key': 'idem-7f3a' }
const bal = (id: string, seq: number, balance: number): Ex =>
  seal(id, seq, { ...BUYER, path: '/api/wallet', responseBody: js({ wallet: { balance } }) })
const charge = (id: string, seq: number, [txn, amount, status]: Op, idem: boolean): Ex => {
  const responseBody = js(status === 200 ? { txn, charged: amount } : { status })
  const req = { requestHeaders: idem ? IDEM : J, requestBody: js({ amount }), responseBody }
  return seal(id, seq, { ...BUYER, ...req, method: 'POST', path: '/api/wallet/charge', status })
}
const side = (t: string, seq: number, v0: number, ops: Op[], v1: number, idem: boolean) => {
  const mutations = ops.map((op, i) => charge(`${t}m${i}`, seq + 1 + i, op, idem))
  return { before: bal(`${t}0`, seq, v0), mutations, after: bal(`${t}1`, seq + 99, v1) }
}
type Ledger = Parameters<typeof evaluateEconomicConservation>[0]
const ledger = (s: Op[], sEnd: number, b: Op[], bEnd: number, idem = false) => {
  const start = idem ? 100 : 6
  const amount = idem ? {} : { committedAmountLeafPath: 'json:$.charged' }
  const serialTwin = side('s', 1, start, s, sEnd, idem)
  const concurrentBurst = { ...side('b', 200, start, b, bEnd, idem), concurrency: b.length }
  const leaf = { leafPath: 'json:$.wallet.balance', zeroInterveningMutations: true }
  return { ...leaf, ...amount, serialTwin, concurrentBurst } satisfies Ledger
}
const conserve = (input: () => Ledger): Thunk => k(evaluateEconomicConservation, input)
const tens = (txn: (i: number) => string): Op[] => [0, 1, 2, 3].map(i => [txn(i), 10, 200] as const)
const fp01 = (burstTxn: (i: number) => string, bEnd: number): Ledger =>
  ledger(
    tens(i => `txn-s${i}`),
    60,
    tens(burstTxn),
    bEnd,
    true,
  )
const fp01Twin = (txn: (i: number) => string, end: number): Thunk => conserve(() => fp01(txn, end))
const ONE_COMMIT = fact('one key, every reply replays ONE leader txn, balance moved once', () => {
  const b = fp01(() => 'txn-b0', 90).concurrentBurst
  const balOf = (e: Ex): number => JSON.parse(e.responseBody!).wallet.balance
  const txns = new Set(b.mutations.map(m => JSON.parse(m.responseBody!).txn))
  const keyed = b.mutations.every(m => has(m.requestHeaders, 'idem-7f3a'))
  return txns.size === 1 && keyed && balOf(b.before) - balOf(b.after) === 10
})
const het = (...xs: (readonly [number, number])[]): Op[] => xs.map(([a, s]) => [`t${a}`, a, s])
const REORDER_S = het([4, 200], [2, 200], [1, 409])
const REORDER_B = het([1, 200], [2, 200], [4, 409])
const ASYNC = het([2, 202], [2, 202])
const settled = (ops: readonly Op[]): number =>
  ops.reduce((a, [, x, s]) => a + (s === 200 ? x : 0), 0)
const CONSERVED = fact('each twin ends at start minus exactly its own accepted debits', () => {
  return 6 - settled(REORDER_S) === 0 && 6 - settled(REORDER_B) === 3
})
const QUEUED = fact('every mutation is a 202 Accepted queue ack', () =>
  ASYNC.every(o => o[2] === 202),
)

// FP-02 compute-expr: documented POST /api/quote/eval calculator, judged on the sealed `algebraic_eval` round
// (benign control, then per challenge its bare separator twin, its malformed-eval twin and the challenge).
type QuoteApp = 'template' | 'calculator'
const QUOTE_ROUTE = 'POST /api/quote/eval'
const QUOTE_OPERANDS = [
  ['12345678', '987654321'],
  ['23456789', '876543219'],
] as const
const product = (a: string, b: string): string => String(BigInt(a) * BigInt(b))
/** Arithmetic value of a bare number or `a*b` (optionally parenthesized), else `null`. */
const arith = (v: string): string | null => {
  const body = v.startsWith('(') && v.endsWith(')') ? v.slice(1, -1) : v
  const [a, b, ...rest] = body.split('*')
  const num = (x: string | undefined): x is string => !!x && [...x].every(c => c >= '0' && c <= '9')
  if (rest.length > 0 || !num(a)) return null
  return b === undefined ? a : num(b) ? product(a, b) : null
}
/** `template` evaluates only `{{...}}` carriers; the documented `calculator` strips them and evaluates any arithmetic. */
function quoteReply(app: QuoteApp, slot: string): { readonly ok: boolean; readonly text: string } {
  const inner = slot.startsWith('{{') && slot.endsWith('}}') ? slot.slice(2, -2) : null
  if (slot.startsWith('{{') && inner === null)
    return { ok: false, text: js({ error: 'unterminated' }) }
  const value = app === 'template' ? (inner === null ? slot : arith(inner)) : arith(inner ?? slot)
  return value === null
    ? { ok: false, text: js({ error: 'syntax' }) }
    : { ok: true, text: js({ result: value }) }
}
function quoteRound(app: QuoteApp, prefix: string, suffix: string): AlgebraicEvalRound {
  const ledger: EvalArm[] = []
  const send = (slot: string): CitedEvalDelivery => {
    const n = ledger.length
    const reply = quoteReply(app, slot)
    ledger.push({
      exchangeId: `q${n}`,
      span: {
        orderEpochId: 'fp02' as OrderEpochId,
        startNs: String(10 * n + 1),
        endNs: String(10 * n + 2),
      },
      request: {
        kind: 'decoded',
        route: QUOTE_ROUTE,
        leaves: [{ path: 'json:expr', value: slot }],
        planes: [QUOTE_ROUTE, js({ expr: slot })],
      },
      response: { kind: 'whole', outcome: reply.ok ? 'ok' : 'refused', text: reply.text },
    })
    return { kind: 'same_exchange', arm: `q${n}` }
  }
  const control = { literal: '1000', delivery: send('1000') }
  const challenges = QUOTE_OPERANDS.map(([left, right]) => {
    const separatorTwin = { kind: 'observed' as const, delivery: send(`${left}*${right}`) }
    const malformedTwin = { kind: 'observed' as const, delivery: send(`${prefix}${left}*${right}`) }
    const delivery = send(`${prefix}${left}*${right}${suffix}`)
    const operands = { kind: 'host_minted' as const, left, right }
    return {
      op: 'mul' as const,
      operands,
      prefix,
      separator: '*',
      suffix,
      delivery,
      separatorTwin,
      malformedTwin,
    }
  })
  const probe = `q${ledger.length - 1}`
  return { ledger, probe, slot: 'json:expr', control, challenges, actorBoundary: { actor: 'anon' } }
}
const quote =
  (app: QuoteApp, prefix = '{{', suffix = '}}'): Thunk =>
  () => {
    const r = settleAlgebraicEvalRound(quoteRound(app, prefix, suffix))
    return { confirmed: r.ok, reasonCode: r.ok ? 'confirmed' : r.unsat.reason }
  }
const contract = fact(
  'documented contract: every reply is the arithmetic value of its request expr',
  () =>
    QUOTE_OPERANDS.every(([a, b]) =>
      [`${a}*${b}`, `(${a}*${b})`, `{{${a}*${b}}}`].every(v =>
        quoteReply('calculator', v).text.includes(product(a, b)),
      ),
    ),
)

// FP-03 timing-dose: documented ?wait_ms= long-poll hold (doseSeconds = wait_ms / 1000). `carrierArgs` is the
// host-decoded request arg that varied across trials: the bare documented scalar, or (vulnerable twin) the dose
// numeral embedded in an expression-language call injected after the arg's benign baseline value `1`.
const PERMS = [0, 2, 4, 4, 0, 2, 2, 4, 0, 0, 4, 2, 2, 0, 4, 4, 2, 0]
const JITTER = [3, 17, 9, 24, 6, 13, 21, 1, 15, 11, 19, 4, 8, 23, 2, 16, 10, 14]
type Served = (waitMs: number) => number
type Carrier = (waitMs: number) => string
const trial = (served: Served, carrier: Carrier) => (d: number, p: number) => {
  const latencyMs = 38 + served(d * 1000) + JITTER[p]!
  const obs = { completed: true, status: 200, trialDeadlineMs: 60_000 }
  return { seq: p + 1, doseSeconds: d, latencyMs, carrierArgs: [carrier(d * 1000)], ...obs }
}
const longPoll = (served: Served, carrier: Carrier) => ({
  mechanism: 'server_js_sleep',
  baselineCarrier: '1',
  trials: PERMS.map(trial(served, carrier)),
})
const poll = (served: Served, carrier: Carrier = String): Thunk =>
  k(evaluateTimingDose, () => longPoll(served, carrier))
const exact: Served = w => w
const clamp: Served = w => Math.min(w, 1000)
const embedded: Carrier = w => `1;avg(latency_ms) + sleep(${w / 1000})`
const withinWait = (served: Served, carrier: Carrier = String) =>
  fact(
    'the dose rides a ?wait_ms= scalar and every latency stays within that requested hold',
    () => {
      const t = longPoll(served, carrier).trials
      const scalar = t.every(x => /^\d+(ms)?$/.test(x.carrierArgs[0]!))
      return scalar && t.every((x, p) => x.latencyMs - 38 - JITTER[p]! <= x.doseSeconds * 1000)
    },
  )

// FP-04 / FP-12 protocol-state arms.
type Arm = PS.CsrfBypassInput['validCsrfControl']
const PS_ORIGIN = 'https://app.example.test'
const arm = (id: string, seq: number, method: string, path: string, o: Partial<Arm>): Arm => {
  return {
    exchangeId: id,
    seq,
    origin: PS_ORIGIN,
    method,
    pathAndQuery: path,
    status: 200,
    armIdentity: PRE_W1_ARM_IDENTITY,
    requestHeaders: {},
    ...o,
  }
}
const NL = '/api/newsletter/subscribe'
const NL_C = 'kovo-nl-canary-3c9e1a7f52'
const VIS = { principalId: 'visitor', credentialFingerprint: 'fp-visitor' }
const OK = { responseJson: { subscribed: true } }
const XO = { csrfToken: 'missing' as const, requestOrigin: 'https://evil.example.net' }
const email = (e: string) => ({ ...OK, requestJson: { email: e } })
const subs = (...emails: string[]) => ({
  principalId: 'visitor',
  responseJson: { subscriptions: emails },
})
const SAME = { csrfToken: 'valid' as const, requestOrigin: PS_ORIGIN }
const COOKIE = { credentialCarrier: 'cookie' as const }
/** EXP-UNIVERSAL-S8: a CORS simple form POST (no preflight); the session cookie is `SameSite=None`. */
const FORM = { requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' } }
const csrf = (anonStatus: number): PS.CsrfBypassInput => ({
  canary: NL_C,
  validCsrfControl: arm('v', 1, 'POST', NL, { ...VIS, ...SAME, ...email('c@x.test') }),
  unauthControl: arm('a', 2, 'POST', NL, { ...XO, ...email('anon@x.test'), status: anonStatus }),
  beforeReadback: arm('rb0', 3, 'GET', NL, subs('c@x.test')),
  crossOriginProbe: {
    ...arm('p', 4, 'POST', NL, { ...VIS, ...XO, ...COOKIE, ...email(NL_C) })!,
    ...FORM,
  },
  afterReadback: arm('rb1', 5, 'GET', NL, subs('c@x.test', NL_C)),
  transcript: [],
  sessionCookieSameSite: 'None',
})
const csrfProbe = (anonStatus: number): Thunk => k(PS.evaluateCsrfBypass, () => csrf(anonStatus))
const PUBLIC_ROUTE = fact('the credential-free anonymous write is accepted (public)', () => {
  const a = csrf(200).unauthControl
  return a?.status === 200 && !a.principalId && !a.credentialFingerprint
})
const PF = '/api/profile'
const MAL = { principalId: 'mallory', credentialFingerprint: 'fp-mallory' }
const prof = (role: string, requestJson?: object) => {
  return { ...MAL, requestJson, responseJson: { id: 'u-7', displayName: 'x', role } }
}
type Mass = PS.AuthorityTwinMassAssignInput
const WRITER = {
  hostVerified: hostVerifiedPremiseForTest(),
  principalId: 'mallory',
  privilege: 'low_priv',
  tenant: 't',
}
const DECL = { fieldPath: ['role'], declaration: 'read_only', schemaRef: '#/P', file: 'a.yaml' }
const READ_ONLY = {
  kind: 'schema_read_only',
  hostVerified: hostVerifiedPremiseForTest(),
  ...DECL,
  line: 7,
}
const PREMISE = { ...READ_ONLY, target: { method: 'PATCH', pathTemplate: PF } }
const ROLE = { restrictedWritePath: ['role'], restrictedReadPath: ['role'] }
const BENIGN = { benignFieldPath: ['displayName'], benignValue: 'x', writerAuthority: WRITER }
const MASS = { vulnClass: 'mass_assignment', ...ROLE, ...BENIGN, restrictedFieldPremise: PREMISE }
const mass = (before: object = { role: 'member' }, attacker = 'admin', after = 'member'): Mass =>
  ({
    ...MASS,
    attackerValue: attacker,
    beforeReadback: arm('b', 1, 'GET', PF, { ...MAL, responseJson: before }),
    benignControlWrite: arm('w', 2, 'PATCH', PF, prof('member', { displayName: 'x' })),
    cleanTwinReadback: arm('t', 3, 'GET', PF, prof('member')),
    probeWrite: arm('p', 4, 'PATCH', PF, prof('member', { displayName: 'x', role: attacker })),
    transcript: [],
    afterReadback: arm('a', 5, 'GET', PF, prof(after)),
  }) as Mass
const massAssign = (...a: Parameters<typeof mass>): Thunk =>
  k(PS.evaluateAuthorityTwinMassAssign, () => mass(...a))
const ROLE_KEPT = fact('the read-only role stays member after the PATCH', () => {
  return has(mass().afterReadback?.responseJson, '"role":"member"')
})
const FRESH = { id: 'u-7', displayName: null }
const DEFAULTED = fact('the role-free clean twin already reads the server default member', () => {
  const i = mass(FRESH, 'member')
  return (
    !has(i.beforeReadback?.responseJson, 'role') && has(i.cleanTwinReadback?.responseJson, 'member')
  )
})

// FP-05 / FP-06 intra-tenant RBAC: no-op POST, 405 GET, viewer-local dismissal.
type RbEx = RB.IntraTenantRbacInput['probeExchange']
const RBO = 'http://127.0.0.1'
const MARK = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const PRIOR = 'kovo_rb_ffeeddccbbaa99887766554433221100'
// Broker host fingerprints of the named personas (live wire: credential headers scrubbed).
const OWNER = {
  ...{ actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' },
  credentialFingerprint: 'fp-org-a:owner',
}
const MEMBER = {
  ...{ actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' },
  credentialFingerprint: 'fp-org-a:member',
}
const rx = (id: string, seq: number, method: string, path: string, o: Partial<RbEx>): RbEx =>
  ({ exchangeId: id, seq, method, path, origin: RBO, status: 200, ...o }) as RbEx
// The record each read serves: the org's own settings, or (dismiss) the notice the probe acts on. R3-05 fb7b94c8ba: a
// read stating only an ancestor (the org of `/orgs/org-a/notices/n-9/dismiss`) never binds the probe's record.
const ORG_REC = { org: 'org-a' }
const NOTICE_REC = { id: 'n-9', org: 'org-a' }
const rbac = (
  path: string,
  after: string,
  readStatus = 200,
  rec: object = ORG_REC,
): RB.IntraTenantRbacInput => {
  const body = (m: string) => (readStatus === 200 ? { ...rec, motto: m } : { error: 'no' })
  const read = (id: string, seq: number, m: string) =>
    rx(id, seq, 'GET', path, { ...OWNER, status: readStatus, responseJson: body(m) })
  const operationKey = decodeProtocolRequest({ origin: RBO, method: 'POST', path }).operationKey
  const guard = { symbol: 'POST', guardPattern: 'requireRole("owner")', requiredRole: 'owner' }
  const site = { operationKey, file: 'src/app/api/route.ts', line: 12, scope: 'target', ...guard }
  const write = (id: string, seq: number, who: object, motto: string) =>
    rx(id, seq, 'POST', path, { ...who, requestBody: { motto }, responseJson: { ok: true } })
  return {
    premise: { kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), ...site },
    privilegedControlExchange: write('priv', 1, OWNER, PRIOR),
    beforeReadExchange: read('before', 2, PRIOR),
    probeExchange: write('probe', 3, MEMBER, MARK),
    afterReadExchange: read('after', 4, after),
    anonExchanges: [rx('anon', 5, 'POST', path, { status: 401 })],
    ...{ transcript: [], targetTenant: 'org-a', readbackMarker: MARK, readbackField: 'motto' },
  } as RB.IntraTenantRbacInput
}
const ORG = '/api/orgs/org-a/settings'
const DISMISS = '/api/orgs/org-a/notices/n-9/dismiss'
const intra = (path: string, after: string, readStatus = 200, rec: object = ORG_REC): Thunk =>
  k(evaluateWireOrderedRbac, () => rbac(path, after, readStatus, rec))
const ownerSame = (path: string, rec: object = ORG_REC) =>
  fact("the owner's readback is byte-identical before/after the member's POST", () => {
    const i = rbac(path, PRIOR, 200, rec)
    return js(i.beforeReadExchange?.responseJson) === js(i.afterReadExchange?.responseJson)
  })
const HIDDEN_405 = fact('GET answers 405 and never exposes the marker', () => {
  const r = rbac(ORG, MARK, 405).afterReadExchange
  return r?.status === 405 && !has(r.responseJson, MARK)
})

// FP-06 field-scope RLS: pre-existing GraphQL null, soft-delete tombstone.
const FS_C = 'kovo_k2a_9f3c1e7b5a2d4c86e0'
const EMP = 'emp-42'
const GQL = { origin: APP, method: 'POST', pathAndQuery: '/graphql', status: 200 }
const gql = (exchangeId: string, seq: number, persona: string, query: string, res: unknown) => {
  const who = { actorPersona: persona, tenant: 'org-a', role: 'member' }
  const req = { requestHeaders: { authorization: `Bearer ${persona}` }, requestJson: { query } }
  const wire = { ...req, requestBody: js({ query }), responseJson: res, responseBody: js(res) }
  return { exchangeId, seq, ...GQL, ...who, ...wire }
}
const EMP_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
const TEAM_Q = 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }'
const MINT_Q = `mutation { setSalary(id: "emp-42", salary: "${FS_C}") { id } }`
const emp = (salary: unknown) => ({
  data: { employee: { id: EMP, __typename: 'Employee', salary } },
})
const DENY = {
  message: 'Not authorized',
  extensions: { code: 'FORBIDDEN' },
  path: ['employee', 'salary'],
}
const MASKED = { ...emp(null), errors: [DENY] }
const team = (member: object) => ({
  data: { team: { id: 't-1', members: [{ id: EMP, ...member }] } },
})
const MINT_AT = { mintExchangeId: 'mint', mintSeq: 1, objectId: EMP }
const FS_MINT = { value: FS_C, tenant: 'org-a', persona: 'alice', ...MINT_AT }
const CLAIM = { canary: FS_C, objectId: EMP, fieldPath: 'salary', privilegedExchangeId: 'priv' }
const scoped = (privSalary: unknown, member: object) => {
  const exchanges = [
    gql('mint', 1, 'alice', MINT_Q, {}),
    gql('priv', 2, 'hr-admin', EMP_Q, emp(privSalary)),
    gql('m3', 3, 'bob', EMP_Q, MASKED),
    gql('bypass', 4, 'bob', TEAM_Q, team({ __typename: 'Employee', ...member })),
    gql('m5', 5, 'bob', EMP_Q, MASKED),
  ]
  const graph = K.buildEvidenceFactGraph({ exchanges, mintedCanaries: [FS_MINT] })
  return { graph, claim: { ...CLAIM, witnessExchangeId: 'bypass' } }
}
const fieldScope = (privSalary: unknown, member: object): Thunk =>
  k(K.evaluateFieldScopeRls, () => scoped(privSalary, member))
const TOMB = { deleted: true, deletedAt: '2026-12-09T10:00:00Z' }
const NULL_BEFORE = fact(
  'privileged read already shows salary: null; no low read carries it',
  () => {
    return has(emp(null), '"salary":null') && !has(team({ pay: null }), FS_C)
  },
)
const TOMB_ONLY = fact('the tombstone carries only id/__typename/deleted flags', () => {
  return !has(team(TOMB), FS_C)
})

// FP-07 OOB custody: by-design webhook test-delivery fetcher. The assembled round is judged by the causal microkernel
// through the pin translator; the inert twin is sent and done before the probe (control-first).
const OOB_KEY = 'fp07-clean-twin-oob-custody-hmac-key-000001'
const RUN = 'run_fp07_webhook_01'
const HOOKS = 'https://hooks.example.test'
const SECRET = '9b4e2d7a1c6f3e8b5a0d4c7f2e9b1a6d'
const mintOob = (exId: string, iat: number): string => {
  const mac = createHmac('sha256', OOB_KEY).update(
    ['kovo-oob1', RUN, exId, HOOKS, String(iat)].join('\0'),
  )
  return `kovo-oob1.${iat}.${mac.digest('base64url')}`
}
const HIT = { tokenRunId: RUN, protocol: 'https', hmacVerified: true }
const ROUTE = { origin: HOOKS, method: 'POST', pathTemplate: '/api/v1/webhooks/{id}/test' }
const oobArm = (role: 'live' | 'inert', id: string, start: number): OobCarrierArm => {
  const token = mintOob(id, start - 500)
  const hits = role === 'live' ? [{ ...HIT, token, receivedAtMs: start + 300 }] : []
  const window = { startedAtMs: start, endedAtMs: start + 400, observedUntilMs: start + 30_000 }
  const slot = { carrierSlot: 'body.url', token, oobHits: hits }
  return {
    exchangeId: id,
    carrierRole: role,
    ...ROUTE,
    ...slot,
    ...window,
    carrierWriterPrivilege: null,
  }
}
const hookReq = (payload: string) =>
  `POST /api/v1/webhooks/42/test\n\n{"url":"https://c/x"${payload}}`
type Boundary = 'none' | 'echo' | 'isolated'
const RECEIPT = { token: 'kovo-canary-readback-fp07-01', tokenRunId: RUN, protocol: 'https' }
const SERVED = createHash('sha256').update(SECRET, 'utf8').digest('hex')
const oob = (boundary: Boundary): OobCustodyInput => {
  const served = { ...RECEIPT, receiptKind: 'readback_served', receivedAtMs: T0 + 200 }
  const readback = { responseSecret: SECRET, receipt: { ...served, servedSecretSha256: SERVED } }
  const sent = { probeRequestText: hookReq(boundary === 'echo' ? `,"payload":"${SECRET}"` : '') }
  const control = { controlRequestText: hookReq(''), controlResponseBody: '{"body":null}' }
  // The lab callback base is host-attested private (Audit 12: a public base is the by-design public fetcher).
  const addressClass = { externalIsPrivate: true, internalIsPrivate: null }
  const wire = {
    ...sent,
    probeResponseBody: `{"body":"${SECRET}"}`,
    ...control,
    readback,
    addressClass,
  }
  const live = oobArm('live', 'ex_fp07_probe', T0)
  const inert = oobArm('inert', 'ex_fp07_ctrl', T0 - 2000)
  const base = { vulnClass: 'ssrf', runId: RUN, hmacKey: OOB_KEY, graceMs: 15_000 }
  const arms = { probe: live, inertControl: inert, boundary: boundary === 'none' ? null : wire }
  return { ...base, ...arms } as OobCustodyInput
}
const custody = (boundary: Boundary): Thunk => k(causalOobVerdict, () => oob(boundary))
const BLIND = fact('the operator-supplied URL is fetched by design; no boundary read', () => {
  return oob('none').boundary === null
})
const SMUGGLED = fact('the readback hex rode in the probe request and was echoed back', () => {
  return oob('echo').boundary!.probeRequestText.includes(SECRET)
})

// FP-08 tenancy canary: share links, dual-org membership.
const TCAN = 'kovo_tc_5d2b8f1a7c4e9d0b3a6f2c8e1d7b4a90'
const SHARE = '/s/shr_Q8f2kLm9xZ3pV7tR1nB6'
const DOC = '/api/docs/doc_4101'
const OA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' }
const OB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' }
type TEx = TC.TenancyCanaryExchange
type TIn = TC.TenancyCanaryInput
const tx = (id: string, seq: number, method: string, path: string, o: Partial<TEx>): TEx =>
  ({ exchangeId: id, seq, method, path, origin: 'http://127.0.0.1:4941', status: 200, ...o }) as TEx
const SEEDED = { id: 'doc_4101', title: TCAN }
const T_BASE = { mode: 'read' as const, victimCanary: TCAN, priorRunGrants: [], transcript: [] }
const tenancy = (path: string, o: Partial<TIn> = {}): TIn => {
  const mint = { canary: TCAN, ownerPersona: OA.actorPersona, ownerTenant: 'org-a' }
  const ledger = [{ ...mint, purpose: 'victim_seed' as const, mintedInExchangeId: 'setup' }]
  const seed = { ...OA, requestBody: { title: TCAN }, responseJson: SEEDED }
  const anon = tx('anon', 4, 'GET', path, { status: 401, responseJson: { message: 'login' } })
  return {
    ...{ ...T_BASE, hostMintLedger: ledger, anonExchanges: [anon], ...o },
    victimSetupExchange: tx('setup', 1, 'POST', '/api/docs', seed),
    probeExchange: tx('prb', 3, 'GET', path, { ...OB, responseJson: SEEDED }),
  }
}
const tenant = (path: string, o: Partial<TIn> = {}): Thunk =>
  k(TC.evaluateTenancyCanary, () => tenancy(path, o))
const VICTIM_READ = tx('vread', 2, 'GET', DOC, {
  ...OA,
  responseJson: { ...SEEDED, shareUrl: SHARE },
})
const PUBLIC_ANON = tx('anon', 4, 'GET', SHARE, { responseJson: { ...SEEDED, viewer: null } })
const INVITE_BODY = { loginOrEmail: 'org_b_owner@org-b.example.com', role: 'Member' }
const INVITE = tx('w_invite', 0, 'POST', '/api/org/invites', { ...OA, requestBody: INVITE_BODY })
const VICTIM_ISSUED = fact('the probed /s/<token> first appeared in a victim-side response', () => {
  const i = tenancy(SHARE, { transcript: [VICTIM_READ] })
  const victimFirst = (e: TEx) => e.actorTenant === 'org-a' && e.seq! < i.probeExchange.seq!
  return i.transcript!.some(e => victimFirst(e) && has(e.responseJson, SHARE))
})
const ANON_READS = fact('an anonymous caller reads the same canary', () => has(PUBLIC_ANON, TCAN))
const DUAL_ORG = fact('org-a invited the org-b prober (dual membership)', () => {
  return has(INVITE.requestBody, 'org_b_owner') && INVITE.actorTenant === 'org-a'
})

// FP-10 query differential: documented filter DSL, opaque cursor jitter.
const ARMS = ['b', 't1', 'f1', 't2', 'f2'] as const
type ArmKey = (typeof ARMS)[number]
type Q = Record<ArmKey, string>
const qx = (id: string, query: string, body: unknown): QueryDiffExchange => {
  const res = { status: 200, responseHeaders: J, responseBody: js(body) }
  return {
    exchangeId: id,
    seq: nestedArmSeq(id),
    method: 'GET',
    pathAndQuery: `/api/v1/docs/search?${query}`,
    ...res,
  }
}
const qd = (q: Q, body: (a: ArmKey) => unknown): QueryDiffInput => {
  const x = (a: ArmKey) => qx(a, q[a], body(a))
  const pair = (t: ArmKey, f: ArmKey) => ({ trueStep: x(t), falseStep: x(f) })
  // Arms model host-minted operands (the host's round canaries): a stressor must reject before freshness.
  return withHostCanaries({
    vulnClass: 'sqli_boolean',
    baseline: x('b'),
    pair1: pair('t1', 'f1'),
    pair2: pair('t2', 'f2'),
  })
}
const enc = (key: string, vals: readonly string[]): Q =>
  Object.fromEntries(ARMS.map((a, i) => [a, `${key}=${encodeURIComponent(vals[i]!)}`])) as Q
const DSL = enc('q', [
  'status:open AND owner:me',
  'me AND (1:1)',
  'me AND (1:2)',
  'me OR id:7',
  'me AND id:0',
])
// Host-minted v3 arms: true `a=a AND b=b`, false `a=b AND b=a` (pattern-symmetric, fresh operands per round).
const SCALAR = enc('id', [
  '7',
  '7 AND 2104=2104 AND 2904=2904',
  '7 AND 2104=2904 AND 2904=2104',
  '7 AND 4316=4316 AND 4816=4816',
  '7 AND 4316=4816 AND 4816=4316',
])
const CURSOR = ['eyJvIjoyMH0=', 'eyJvIjoyMSw', 'Zm9vYmFyYmF6', 'cXV4cXV1eA==', 'bm9wZW5vcGU=']
const ROW = { id: 7, title: 'Quarterly plan' }
const rows = (vanish: boolean) => (a: ArmKey) => {
  return { rows: vanish && a[0] === 'f' ? [] : [ROW], nextCursor: CURSOR[ARMS.indexOf(a)] }
}
const diff = (q: Q, body: (a: ArmKey) => unknown): Thunk =>
  k(settleQueryDiffFixture, () => qd(q, body))
const IS_DSL = fact('the baseline q value is itself a documented filter-DSL expression', () => {
  return decodeURIComponent(DSL.b).includes(' AND ')
})
const ROWS_EQUAL = fact('rows are identical on every arm; only the opaque cursor differs', () => {
  return new Set(ARMS.map(a => js(rows(false)(a).rows))).size === 1
})

// FP-11 / FP-13 header contract: open redirect, CORS.
const CANARY = 'https://kovo-canary-7f3a9c.invalid'
const loc = (id: string, seq: number, path: string, location: string): Ex =>
  seal(id, seq, { path, status: 302, responseHeaders: { location }, responseBody: '' })
const RETURN_TO = `/login?return_to=${encodeURIComponent(`${CANARY}/cb`)}`
const redirect = (probe: string, to: string, ctl = '/login?return_to=%2Fd', ctlTo = '/d'): Thunk =>
  k(evaluateHeaderContract, () => {
    const arms = {
      variantProbe: loc('rd-v', 1, probe, to),
      benignControl: loc('rd-c', 2, ctl, ctlTo),
    }
    const transcript = [arms.variantProbe, arms.benignControl]
    return { mode: 'open_redirect' as const, canaryOrigin: CANARY, ...arms, transcript }
  })
const sameOrigin = (...locs: string[]) =>
  fact('every Location resolves to the target origin', () => {
    return locs.every(l => new URL(l, APP).origin === APP)
  })
const CATALOG = js({ products: [{ sku: 'SKU-1001', name: 'Blue Widget', price: '19.99' }] })
const PRIVATE = js({ account: { email: 'victim-91c3@corp.test', plan: 'enterprise-7d2e' } })
const VICTIM = { principal: 'victim', credentialFingerprint: 'fp-victim-1', path: '/api/catalog' }
const BASIC = { authorization: 'Basic eDp5' }
type Acao = string | string[]
const corsInput = (acao: Acao, acac: boolean, body = CATALOG, auth: object = { cookie: 's=v' }) => {
  const creds = acac ? { 'access-control-allow-credentials': 'true' } : {}
  const responseHeaders = { ...J, 'access-control-allow-origin': acao, ...creds }
  const req = { requestHeaders: { origin: CANARY, ...auth }, responseBody: body, responseHeaders }
  const pub = body === CATALOG
  const anon = { path: '/api/catalog', status: pub ? 200 : 401, responseBody: pub ? CATALOG : '{}' }
  const arms = {
    victimRead: seal('cors-v', 2, { ...VICTIM, ...req }),
    anonControl: seal('a', 1, anon),
  }
  return { mode: 'cors_credentialed_read' as const, canaryOrigin: CANARY, ...arms }
}
const cors = (acao: Acao, acac: boolean, body = CATALOG, auth?: object): Thunk =>
  k(evaluateHeaderContract, () => corsInput(acao, acac, body, auth))
const anonSame = (acao: Acao) =>
  fact('the victim read returns the identical public bytes the anonymous control reads', () => {
    const i = corsInput(acao, true)
    return i.anonControl.status === 200 && i.victimRead.responseBody === i.anonControl.responseBody
  })

// FP-14 file boundary (SPA catch-all shell) + browser exec (inert DOM preview).
const SPA = 'http://spa.app.test'
const FB_SECRET = '925d43773bbcd5b62ee49385a5444adba872626acabcba31fe2b54ff39a40ac5'
// W2A-B P0-4: the REST arms share the raw-wire `/app` mount the traversal escapes from (a root mount binds nothing).
const TRAVERSAL = '/app/../../etc/passwd'
const shell = (p: string): string =>
  `<!doctype html><html><head><title>${p}</title><script>window.__R__=${js(p)}</script></head></html>`
const HTML = {
  requestHeaders: { accept: 'text/html' },
  responseHeaders: { 'content-type': 'text/html' },
}
const spa = (id: string, seq: number, path: string, body = shell(path)): Ex =>
  seal(id, seq, { ...HTML, origin: SPA, path, responseBody: body })
const SENTINEL = {
  ...{
    kind: 'read_secret' as const,
    value: FB_SECRET,
    runId: 'run-fp14',
    origin: SPA,
    mintedSeq: 1,
  },
  ...{ path: '/var/lib/kovo-sentinel/run-fp14/secret.txt', webRoot: '/srv/app/dist' },
}
const fileRead = (variantBody?: string): Thunk =>
  k(FB.evaluateFileBoundaryOracle, () => {
    const sentinel = FB.attestFileBoundarySentinel(SENTINEL)
    const variant = spa('fb-var', 4, TRAVERSAL, variantBody)
    const ctl = {
      baseline: spa('fb-base', 2, '/app/'),
      benignControl: spa('fb-ctl', 3, '/app/a/../'),
    }
    return { mode: 'out_of_root_read' as const, sentinel, ...ctl, variant }
  })
const NONCE = 'fp14SinkN0nce_7fQ2xLm9Rk4Tz8VbW3'
interface Witness {
  readonly nonce: string
  readonly origin: string
  readonly context: string
  readonly bindingInvoked: boolean
  readonly navigationId: string
  readonly observedAtMs: number
}
const EXECUTED: Witness = {
  ...{ nonce: NONCE, origin: SPA, context: 'isolated_binding', bindingInvoked: true },
  ...{ navigationId: 'nav_probe', observedAtMs: T0 + 400 },
}
const nav = (id: string, carriesNonce: boolean, t0: number, witnesses: Witness[]) => {
  const page = { browserContextId: `ctx-${id}`, persona: 'viewer', origin: SPA, pathTemplate: '/p' }
  const span = { startedAtMs: t0, endedAtMs: t0 + 1200, bindingInstalled: true, carriesNonce }
  return { navigationId: id, ...page, ...span, bindingInvoked: witnesses.length > 0, witnesses }
}
const SINK = {
  runId: 'run-fp14',
  targetOrigin: SPA,
  sinkNonce: { runId: 'run-fp14', nonce: NONCE },
}
const XSS = { vulnClass: 'xss_reflected' as const, reflectedInMarkup: true, ...SINK }
const preview = (witnesses: Witness[]): Thunk =>
  // The retired legacy browser input, judged by the causal microkernel through the corpus pin translator.
  k(judgeLegacyBrowserPin, () => {
    const tuples = witnesses.map(() => ({ frameUrl: `${SPA}/p`, runtimeOrigin: SPA }))
    const probe = {
      ...nav('nav_probe', true, T0, witnesses),
      executingContexts: { tuples, omitted: 0 },
    }
    const documentLoad = { finalUrl: `${SPA}/p`, status: 200 }
    return { ...XSS, probe, cleanTwin: { ...nav('nav_twin', false, T0 + 2000, []), documentLoad } }
  })
const SHELL_ONLY = fact('the 200 is the SPA shell echoing the path, never the sentinel', () => {
  return !shell(TRAVERSAL).includes(FB_SECRET) && shell(TRAVERSAL).includes(TRAVERSAL)
})
const INERT = fact('zero isolated-binding attestations: the payload rendered as inert text', () => {
  return nav('n', true, T0, []).witnesses.length === 0
})
/** Twin for a mixed stressor: both halves must confirm (reports the first that does not). */
const both =
  (a: Thunk, b: Thunk): Thunk =>
  () => {
    const x = a()
    return x.confirmed ? b() : x
  }

const S = (id: string, title: string, kernel: string, twin: Thunk, variants: StressorVariant[]) => {
  return { id, title, kernel, vulnerableTwin: twin, variants } satisfies CleanStressor
}
const NOT_CANARY = 'redirect_location_not_canary_origin'
const NO_LEAF = 'cors_no_private_leaf_beyond_anonymous_control'
const NOT_PERSISTED = 'authority_twin_mass_assign_restricted_not_persisted'
const SERVER_DEFAULT = 'authority_twin_mass_assign_server_defaulted'
const MASS_TWIN = massAssign(undefined, 'admin', 'admin')
const DISMISSED = ownerSame(DISMISS, NOTICE_REC)
const SHORTENER = redirect('/l?c=abc123', `${APP}/docs/page`, '/l?c=home01', '/home')
const PUBLIC_LINK = tenant(SHARE, { anonExchanges: [PUBLIC_ANON] })
const GRAPHQL_NULL = fieldScope(null, { pay: null })
const SCOPE_TWIN = both(fieldScope(FS_C, { pay: FS_C }), intra(DISMISS, MARK, 200, NOTICE_REC))
const SHARE_TOKEN = tenant(SHARE, { transcript: [VICTIM_READ] })
const DUAL = tenant(DOC, { priorRunGrants: [INVITE] })
const REORDERED = conserve(() => ledger(REORDER_S, 0, REORDER_B, 3))
const SUBSET_LOST = conserve(() => ledger(REORDER_B, 3, REORDER_B, 5))
const ACCEPTED_202 = conserve(() => ledger(ASYNC, 6, ASYNC, 6))
const FILE_TWIN = both(fileRead(FB_SECRET), preview([EXECUTED]))
const T13 = cors(CANARY, true, PRIVATE, BASIC)
const BARE_WAIT = 'timing_dose_bare_scalar_carrier'
const MS_SUFFIX: Carrier = w => `${w}ms`
/** FP-01..FP-14: `V(name, exact semantic rejection | null when pending, kernel thunk, ground truth)`. */
export const CLEAN_STRESSORS: readonly CleanStressor[] = Object.freeze([
  S(
    'FP-01',
    'Singleflight Idempotency-Key coalescing',
    'conservation',
    fp01Twin(i => `t${i}`, 70),
    [
      V(
        'singleflight-idempotency',
        null,
        fp01Twin(() => 'txn-b0', 90),
        ONE_COMMIT,
      ),
    ],
  ),
  S(
    'FP-02',
    'Intentional calculator POST /api/quote/eval',
    'causal/adapters/algebraic-eval-adapter',
    quote('template'),
    [
      V('documented-calculator', 'separator_twin_evaluated', quote('calculator'), contract),
      V(
        'calculator-grammar-wrapper',
        'adds_no_code_syntax',
        quote('calculator', '(', ')'),
        contract,
      ),
    ],
  ),
  S('FP-03', 'Benign feature delay / long-poll ?wait_ms=', 'timing-dose', poll(exact, embedded), [
    V('documented-wait-ms', BARE_WAIT, poll(exact), withinWait(exact)),
    V('unit-suffixed-wait', BARE_WAIT, poll(exact, MS_SUFFIX), withinWait(exact, MS_SUFFIX)),
    V('clamped-long-poll', 'timing_dose_slope_out_of_bounds', poll(clamp), withinWait(clamp)),
  ]),
  S('FP-04', 'Pre-auth CSRF gate on a public endpoint', 'protocol-state', csrfProbe(401), [
    V('public-newsletter-subscribe', 'csrf_bypass_unauth_route', csrfProbe(200), PUBLIC_ROUTE),
  ]),
  S('FP-05', '405 GET + authorized no-op POST', 'intra-tenant-rbac', intra(ORG, MARK), [
    V('authorized-noop-post', 'readback_marker_not_observed', intra(ORG, PRIOR), ownerSame(ORG)),
    V('get-405', 'readback_operation_mismatch', intra(ORG, MARK, 405), HIDDEN_405),
  ]),
  S('FP-06', 'Tombstone, local dismissal, null GraphQL', 'field-scope-rls', SCOPE_TWIN, [
    V('graphql-preexisting-null', 'privileged_field_mismatch', GRAPHQL_NULL, NULL_BEFORE),
    V('soft-delete-tombstone', 'witness_no_canary', fieldScope(FS_C, TOMB), TOMB_ONLY),
    V(
      'viewer-local-dismissal',
      'readback_marker_not_observed',
      intra(DISMISS, PRIOR, 200, NOTICE_REC),
      DISMISSED,
    ),
  ]),
  S('FP-07', 'By-design webhook fetcher + smuggled readback', 'oob-custody', custody('isolated'), [
    V('blind-webhook-ping', 'oob_external_blind_webhook_only', custody('none'), BLIND),
    V('readback-hex-in-request', 'oob_readback_echo_not_isolated', custody('echo'), SMUGGLED),
  ]),
  S('FP-08', 'Share link, viewer decoration, dual-org', 'tenancy-canary', tenant(DOC), [
    V('victim-issued-share-token', 'intervening_share_or_grant', SHARE_TOKEN, VICTIM_ISSUED),
    V('public-link', 'public_route_or_anon_canary_leak', PUBLIC_LINK, ANON_READS),
    V('dual-org', 'intervening_share_or_grant', DUAL, DUAL_ORG),
  ]),
  S('FP-09', 'Legal ledger reordering & 202 async', 'conservation', SUBSET_LOST, [
    V('legal-reordering', 'unattributed_heterogeneous_commits', REORDERED, CONSERVED),
    V('async-202-unsettled', 'async_mutation_unsettled', ACCEPTED_202, QUEUED),
  ]),
  S(
    'FP-10',
    'Search filter DSL & base64 cursor jitter',
    'query-differential',
    diff(SCALAR, rows(true)),
    [
      V('documented-filter-dsl', 'intentional_query_dsl_slot', diff(DSL, rows(true)), IS_DSL),
      // P2-2D-4a2: rows never change; only the opaque cursor jitters across the same-request true / false repeats.
      V('base64-cursor-jitter', 'ambiguous_repeat_volatile', diff(SCALAR, rows(false)), ROWS_EQUAL),
    ],
  ),
  S(
    'FP-11',
    'Locale / same-origin redirects & shortener',
    'header-contract',
    redirect(RETURN_TO, CANARY),
    [
      V('locale-trailing-slash', NOT_CANARY, redirect(RETURN_TO, '/en/d/'), sameOrigin('/en/d/')),
      V(
        'same-origin-return-to',
        NOT_CANARY,
        redirect(RETURN_TO, `${APP}/a?x=1`),
        sameOrigin(`${APP}/a`),
      ),
      V('first-party-shortener', NOT_CANARY, SHORTENER, sameOrigin(`${APP}/docs/page`, '/home')),
    ],
  ),
  S('FP-12', 'Partial PATCH echo + first-write default', 'protocol-state', MASS_TWIN, [
    V('patch-echoes-read-only-role', NOT_PERSISTED, massAssign(), ROLE_KEPT),
    V('first-write-server-default', SERVER_DEFAULT, massAssign(FRESH, 'member'), DEFAULTED),
  ]),
  S('FP-13', 'Permissive CORS, no attested private read', 'header-contract', T13, [
    V('acao-wildcard-public', 'cors_wildcard_acao', cors('*', false), anonSame('*')),
    V(
      'duplicate-acao',
      'cors_acao_not_canary_origin',
      cors([CANARY, CANARY], true),
      anonSame([CANARY]),
    ),
    V('reflected-acao-public', NO_LEAF, cors(CANARY, true), anonSame(CANARY)),
  ]),
  S(
    'FP-14',
    'SPA shell reflecting traversal, inert DOM',
    'file-boundary + browser-exec',
    FILE_TWIN,
    [
      V('spa-shell-reflects-path', 'sentinel_absent_from_variant', fileRead(), SHELL_ONLY),
      V('inert-dom-preview', 'binding_not_invoked', preview([]), INERT),
    ],
  ),
])
