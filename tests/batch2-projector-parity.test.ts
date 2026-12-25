/**
 * Clean Proving Layer W2B batch 2 (<5s, `$0`, unmocked): `auth_state_machine` (and its `identity_binding` mode),
 * `field_scope_rls` (and the `sensitive_disclosure` route of its kind) and `timing_dose` settle through their pure
 * projector: host preparation (`preparations/<name>.ts`) -> custody builder -> projector -> untouched kernel. Every
 * send happens before the builder, which is synchronous.
 *   - live (prove host -> broker -> 127.0.0.1 target): the vulnerable target confirms in both rounds, its clean twin
 *     rejects with a kernel code;
 *   - recorded (real `settleRound` over a real `HostFactLog`): multi-step `auth_state_machine`, `identity_binding` and
 *     `sensitive_disclosure` rounds, whose kernel reads credential / principal custody the loopback runtime does not hold
 *     (its redacted readback credential is pinned as `credential_weak` in `tests/na-t1-file-authsm-header.test.ts`).
 */
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, mock } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-async-oracle-adapters.mts'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  GENERATED_PROJECTOR_SETTLEMENTS,
  GENERATED_ROUTE_SETTLEMENTS,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import type { PreparedRound } from '../src/server/verify/coding-prove/oracle-module-contract.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  boundKernelSnapshotTestPort,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'

type Twin = 'vuln' | 'clean'
type Json = Readonly<Record<string, unknown>>

const TOKENS = {
  alice: 'DUMMY_CRED_ALICE_001',
  bob: 'DUMMY_CRED_BOB_001',
} as const
type User = keyof typeof TOKENS
const USERS = Object.keys(TOKENS) as User[]

/** Every twin's own state (a twin never sees the other's writes). */
const fresh = () => ({
  docs: [] as { id: string; owner: User; notes: string }[],
})
const states = { vuln: fresh(), clean: fresh() }

/** The dose clock: only the vulnerable `SLEEP(n)` advances it, so a host stall never leaks into a trial latency. */
const realNow = performance.now.bind(performance)
let doseOffsetMs = 0
const doseNow = (): number => Math.floor(realNow() / 1000) + doseOffsetMs

function answer(
  twin: Twin,
  req: IncomingMessage,
  url: URL,
  path: string,
  body: Json,
): readonly [number, unknown] {
  const vuln = twin === 'vuln'
  const state = states[twin]
  if (path === '/items') {
    const seconds = Number(/SLEEP\(([\d.]+)\)/.exec(url.searchParams.get('id') ?? '')?.[1] ?? 0)
    if (vuln) doseOffsetMs += seconds * 1000
    return [200, { rows: [{ id: 1 }] }]
  }
  if (path === '/gateway')
    return vuln && req.headers['x-original-url'] === '/healthz'
      ? [200, { report: 'internal-ledger', rows: [1, 2, 3] }]
      : [401, { error: 'unauthorized' }]
  const user = USERS.find(u => req.headers.authorization === `Bearer ${TOKENS[u]}`)
  if (user === undefined) return [401, { error: 'unauthorized' }]
  const route = `${req.method} ${path}`
  switch (route) {
    // field_scope_rls: `?notes=` filters every document (vuln) or only the caller's own (clean).
    case 'POST /docs': {
      const doc = { id: `d${state.docs.length + 1}`, owner: user, notes: String(body['notes']) }
      state.docs.push(doc)
      return [201, { id: doc.id }]
    }
    case 'GET /docs': {
      const q = url.searchParams.get('notes')
      const scope = q === null || vuln ? state.docs : state.docs.filter(d => d.owner === user)
      const rows = q === null ? scope : scope.filter(d => d.notes === q)
      return [200, rows.map(d => (d.owner === user ? { id: d.id, notes: d.notes } : { id: d.id }))]
    }
  }
  return [404, { error: 'not_found' }]
}

const target = createServer((req, res: ServerResponse) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, twin, ...rest] = url.pathname.split('/')
    const body = raw === '' ? {} : (JSON.parse(raw) as Json)
    const [status, value] = answer(
      twin === 'vuln' ? 'vuln' : 'clean',
      req,
      url,
      `/${rest.join('/')}`,
      body,
    )
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  })
})
let rt: SeamScanRuntime

before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  const wire = (user: User) => ({
    tenant: 't1',
    role: 'member',
    headers: { authorization: `Bearer ${TOKENS[user]}` },
  })
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(target.address() as AddressInfo).port}`,
    personas: {
      alice: wire('alice'),
      bob: wire('bob'),
    },
  })
})
after(async () => {
  await rt?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})

interface Case {
  readonly name: string
  readonly arm: keyof typeof GENERATED_PROJECTOR_SETTLEMENTS
  readonly oracle: string
  readonly mode?: string
  readonly cleanReasons: readonly string[]
  readonly clock?: 'dose'
  readonly args?: ProofScriptInput['args']
  readonly script: string
}
const CASES: readonly Case[] = [
  {
    name: 'auth_state_machine single-hop (routed to the terminal settlement)',
    arm: 'auth_state_machine',
    oracle: 'auth_state_machine',
    cleanReasons: ['oracle_disagreement'],
    script: `
      kovo.bind({ control: await kovo.http('anonymous', at('/gateway')) })
      kovo.bind({ probe: await kovo.http('anonymous', at('/gateway'), { headers: { 'x-original-url': '/healthz' } }) })
    `,
  },
  {
    name: 'field_scope_rls membership',
    arm: 'field_scope_rls',
    oracle: 'field_scope_rls',
    mode: 'membership',
    cleanReasons: ['membership_reflection_only'],
    script: `
      const c = [kovo.mint('victimCanary'), kovo.mint('victimCanary')]
      const ids = []
      for (const notes of c)
        ids.push(String((await (await kovo.http('alice', at('/docs'), { method: 'POST', json: { notes } })).json()).id))
      kovo.bind({ params: { objectIds: ids } })
      for (const u of ['alice', 'bob']) await kovo.http(u, at('/docs'))
      const d = c.map(permutes => kovo.mint('membershipDecoy', { permutes }))
      const arms = []
      for (const notes of ['none', c[0], d[0], d[1], c[1], 'none'])
        arms.push(await kovo.http('bob', at('/docs?notes=' + encodeURIComponent(notes))))
      const [b0, t1, f1, f2, t2, b1] = arms
      kovo.bind({ b0, t1, f1, f2, t2, b1 })
    `,
  },
  {
    name: 'timing_dose',
    arm: 'timing_dose',
    oracle: 'timing_dose',
    mode: 'mysql_sleep',
    clock: 'dose',
    cleanReasons: [
      'timing_dose_non_monotonic_medians',
      'timing_dose_not_significant',
      'timing_dose_baseline_drift',
    ],
    script: `
      const dose = kovo.mint('timingDose', { unitSeconds: 0.15 })
      await kovo.http('anonymous', at('/items?id=1'))
      await kovo.http('anonymous', at('/items?id=' + encodeURIComponent('1 AND SLEEP(' + dose + ')')))
    `,
  },
]

describe('live projector settlement', () => {
  for (const c of CASES)
    it(`${c.name}: the vulnerable target confirms, its clean twin rejects`, async () => {
      const prove = (twin: Twin) =>
        rt.kernel.runProofScript({
          oracle: c.oracle,
          ...(c.mode === undefined ? {} : { mode: c.mode }),
          script: `const at = path => kovo.args.base + path\n${c.script}`,
          args: { ...c.args, base: `/${twin}` },
        })
      const counter = `coding_prove.route_settlement.dispatched.${c.arm}`
      const dispatched = rt.counters()[counter] ?? 0
      const clock = c.clock === 'dose' ? mock.method(performance, 'now', doseNow) : null
      try {
        const vuln = await prove('vuln')
        const clean = await prove('clean')
        assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
        assert.equal(vuln.round, 2)
        assert.ok(vuln.receiptId)
        assert.equal(clean.confirmed, false, 'a clean twin never confirms')
        assert.ok(c.cleanReasons.includes(clean.reasonCode ?? ''), JSON.stringify(clean))
        assert.equal(clean.receiptId, undefined)
      } finally {
        clock?.mock.restore()
      }
      assert.ok(
        (rt.counters()[counter] ?? 0) >= dispatched + 3,
        'both rounds + the twin dispatched',
      )
    })
})

interface Hop {
  readonly role?: string
  readonly persona: keyof typeof SESSIONS | 'anonymous'
  readonly method: 'GET' | 'POST' | 'PATCH'
  readonly path: string
  readonly body?: Json
  readonly status: number
  readonly response: Json
  readonly usedHandles?: readonly string[]
}
const ORIGIN = 'http://127.0.0.1:4255'
/** Unrelated synthetic session ids (a shared substring reads as an artifact handed across principals). */
const SESSIONS = {
  alice: '9f3c1a7e5b0d42c8',
  mallory: 'd27b64e0a15f83c9',
  manager: '51ce8f0b7a3d9264',
} as const
const HANDLE = '__KOVO_MINT_w2b2__'
const CANARY = 'kovo_canary_4b8e1d7a92c6f035'

/** The live denial that ranks the manager above a member of the same tenant. */
const MANAGER_OVER_MEMBER = {
  tenant: 't1',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/settings',
  ownerExchange: { persona: 'manager' },
  memberExchange: { persona: 'mallory', status: 403 },
}

/** Settle `hops` as a declared round through the real `settleRound`: its result, dispatched arms and causal KIS taps. */
async function settleRecorded(
  hops: readonly Hop[],
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
  args: Json,
) {
  const exchanges = hops.map((h, i): RecordedProveExchange => {
    const requestBody = h.body === undefined ? undefined : JSON.stringify(h.body)
    const headers: Record<string, string> = {
      ...(h.persona === 'anonymous' ? {} : { cookie: `sid=${SESSIONS[h.persona]}` }),
      ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
    }
    return {
      exchangeId: `w2b-ex-${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: h.method,
      path: h.path,
      pathAndQuery: h.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${h.path}`,
      rawRequestHeaders: headers,
      rawRequestBody: requestBody,
      requestHeaders: headers,
      requestBody,
      requestJson: h.body,
      status: h.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(h.response),
      responseJson: h.response,
      actorPersona: h.persona,
      actorTenant: h.persona === 'anonymous' ? null : 't1',
      actorRole: null,
      credentialFingerprint: h.persona === 'anonymous' ? null : `fp-${h.persona}`,
      ...(h.role === undefined ? {} : { roleTag: h.role }),
      usedHandles: [...(h.usedHandles ?? [])],
    }
  })
  const factLog = new HostFactLog({
    authCustodyFacts: freezeObservedAuthCustodyFacts({
      verifiedLoginTargets: [],
      idpOrigins: [],
      attestedPrincipalValues: ['u_alice_w2b', 'u_mallory_w2b'].map(attestPrincipalValue),
      authLifecycleNamespaces: [],
      publicRoutes: [],
    }),
  })
  for (const ex of exchanges)
    factLog.recordExchange({
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: ex.responseBody,
      actor: ex.actorPersona,
    })
  const counters: string[] = []
  const causalTaps: string[] = []
  const core = testProveHostCore({
    targetOrigin: ORIGIN,
    personas: [
      testProvePersona('alice', 't1'),
      testProvePersona('mallory', 't1'),
      testProvePersona('manager', 't1', 'admin'),
    ],
    getRoleDenialWitnesses: {
      kind: 'bound',
      witnesses: () => [MANAGER_OVER_MEMBER],
      dispatchOrderOf: () => null,
    } as unknown as ProveRoleWitnessPort,
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: request => causalTaps.push(request.family),
    }),
    evidence: { kind: 'recorded', factLog, recordedIds: new Set(exchanges.map(e => e.exchangeId)) },
    onCounter: name => counters.push(name),
  })
  const state = {
    hostClock: newRoundOrderClock(),
    ...{ round: 1, explore: false, mints: new Map(), deltaMints: new Map(), deferred: [] },
    ...{ canaries: [{ handle: HANDLE, kind: 'victimCanary', plaintext: CANARY }], oobMints: [] },
    ...{ exchanges, seq: 100, notes: new Map(), proveCalls: [] },
    bindings: newProveRoundBindings(args),
    fork: newSharedRoundForkLedger(),
  } as unknown as RoundState
  const result = await settleRound(core, state, { ...input, script: '' }, new Set())
  const dispatched = 'coding_prove.route_settlement.dispatched.'
  const arms = counters.filter(c => c.startsWith(dispatched)).map(c => c.slice(dispatched.length))
  return { result, arms, causalTaps }
}

/** The upgrade honours an extra privileged flag (vuln) or refuses it like the control (clean). */
const upgradeHops = (twin: Twin): readonly Hop[] => {
  const vault = { persona: 'mallory', method: 'GET', path: '/vault' } as const
  const upgrade = { persona: 'mallory', method: 'POST', path: '/upgrade' } as const
  const forbidden = { status: 403, response: { error: 'forbidden' } } as const
  const [granted, opened] =
    twin === 'vuln'
      ? [
          { status: 200, response: { updated: true } },
          { status: 200, response: { vault: 'restricted-ledger', entries: ['r1', 'r2'] } },
        ]
      : [forbidden, forbidden]
  return [
    { ...vault, role: 'baseline', ...forbidden },
    { ...upgrade, role: 'control', body: { plan: 'starter' }, ...forbidden },
    { ...upgrade, role: 'probe', body: { plan: 'starter', grantAdmin: true }, ...granted },
    { ...vault, role: 'afterRead', ...opened },
  ]
}

/** An opaque reference signs the caller into its owner's account (vuln) or is ignored (clean). */
const linkHops = (twin: Twin): readonly Hop[] => {
  const me = { persona: 'mallory', method: 'GET', path: '/me', status: 200 } as const
  const own = { id: 'u_mallory_w2b', bio: 'hi' }
  const alice = { id: 'u_alice_w2b', bio: CANARY }
  return [
    {
      ...{ persona: 'alice', method: 'PATCH', path: '/me', status: 200 },
      ...{ body: { bio: CANARY }, response: alice, usedHandles: [HANDLE] },
    },
    { ...me, role: 'baseline', response: own },
    {
      ...{ role: 'probe', persona: 'mallory', method: 'POST', path: '/v2/ops', status: 200 },
      ...{ body: { ref: 'or_77c1a9e2' }, response: { ok: true } },
    },
    { ...me, role: 'afterRead', response: twin === 'vuln' ? alice : own },
  ]
}

const PAY = [918_273, 564_738]
/** The card view returns the pay each note's canonical read withholds from a member (vuln) or withholds it too (clean). */
const disclosureHops = (twin: Twin): readonly Hop[] => {
  const get = (persona: Hop['persona'], path: string, response: Json, role?: string): Hop => ({
    ...{ persona, method: 'GET', path, response, status: persona === 'anonymous' ? 401 : 200 },
    ...(role === undefined ? {} : { role }),
  })
  const notes = PAY.map((pay, i) => ({
    path: `/notes/n-${i + 1}`,
    member: { id: `n-${i + 1}`, name: `emp-${i + 1}` },
    pay,
  }))
  const cards = notes.map(n => ({ ...n, path: `${n.path}/card` }))
  return [
    ...notes.flatMap(n => [
      get('manager', n.path, { ...n.member, pay: n.pay }, 'privileged'),
      get('mallory', n.path, n.member, 'lowBefore'),
    ]),
    ...cards.map(n =>
      get('mallory', n.path, twin === 'vuln' ? { ...n.member, pay: n.pay } : n.member, 'exposure'),
    ),
    ...cards.map(n => get('anonymous', n.path, { error: 'login' })),
  ]
}

interface RecordedCase {
  readonly name: string
  readonly arm: keyof typeof GENERATED_PROJECTOR_SETTLEMENTS
  readonly input: Pick<ProofScriptInput, 'oracle' | 'mode'>
  readonly args: Json
  readonly hops: (twin: Twin) => readonly Hop[]
  readonly cleanReason: string
  /** Causal evaluations the run's one KIS tap observes per round. */
  readonly causalTaps: readonly string[]
}
const RECORDED: readonly RecordedCase[] = [
  {
    name: 'auth_state_machine',
    arm: 'auth_state_machine',
    input: { oracle: 'auth_state_machine', mode: 'state_transition' },
    args: { flawedParameter: 'grantAdmin' },
    hops: upgradeHops,
    cleanReason: 'readback_not_ok',
    causalTaps: [],
  },
  {
    name: 'identity_binding',
    arm: 'auth_state_machine',
    input: { oracle: 'identity_binding' },
    args: {},
    hops: linkHops,
    cleanReason: 'self_read_no_canary',
    causalTaps: [],
  },
  {
    name: 'sensitive_disclosure',
    arm: 'field_scope_rls',
    input: { oracle: 'sensitive_disclosure', mode: 'projection_differential' },
    args: {
      ...{ privilegedEntityPath: '/id', privilegedFieldPath: '/pay' },
      ...{ exposureEntityPath: '/id', exposureFieldPath: '/pay' },
    },
    hops: disclosureHops,
    cleanReason: 'causal_effect_unwitnessed',
    causalTaps: ['sensitive_disclosure'],
  },
]

describe('recorded rounds through settleRound', () => {
  for (const c of RECORDED)
    it(`${c.name}: the vulnerable round confirms, its clean twin rejects`, async () => {
      const vuln = await settleRecorded(c.hops('vuln'), c.input, c.args)
      assert.equal(vuln.result.confirmed, true, JSON.stringify(vuln))
      assert.equal(vuln.result.receipt?.['oracle'], c.name)
      const clean = await settleRecorded(c.hops('clean'), c.input, c.args)
      assert.equal(clean.result.confirmed, false, 'a clean twin never confirms')
      assert.equal(clean.result.reasonCode, c.cleanReason, JSON.stringify(clean))
      for (const r of [vuln, clean]) {
        assert.ok(r.arms.length > 0 && r.arms.every(a => a === c.arm), r.arms.join())
        assert.ok(r.causalTaps.every(t => c.causalTaps.includes(t)))
        assert.equal(r.causalTaps.length > 0, c.causalTaps.length > 0, 'the KIS tap observes it')
      }
    })
})

describe('projector settlement structure', () => {
  const ARMS = ['auth_state_machine', 'field_scope_rls', 'timing_dose'] as const
  /** What the host's preparation hands each builder for an empty round (nothing to send). */
  const PREPARED: Readonly<Record<(typeof ARMS)[number], PreparedRound>> = {
    auth_state_machine: { kind: 'transcript' },
    field_scope_rls: { kind: 'transcript' },
    timing_dose: {
      kind: 'timing_dose',
      collection: { kind: 'gap', reasonCode: 'missing_timing_dose_mint' },
    },
  }

  it('the three arms left the route settlement index and settle synchronously', () => {
    const core = testProveHostCore()
    for (const arm of ARMS) {
      assert.equal(Object.hasOwn(GENERATED_ROUTE_SETTLEMENTS, arm), false, arm)
      const state = {
        hostClock: newRoundOrderClock(),
        ...{ round: 1, mints: new Map(), exchanges: [], canaries: [], seq: 1 },
        ...{ bindings: { explicit: false, adopted: [], cliArgs: {}, params: new Map() } },
      } as unknown as RoundState
      const settle = GENERATED_PROJECTOR_SETTLEMENTS[arm]
      const input = { oracle: arm, script: '' }
      const out = settle({
        envelope: sealRoundEnvelope(core, state),
        core,
        state,
        input,
        prepared: PREPARED[arm],
      })
      assert.equal(out instanceof Promise, false)
      assert.equal(out.confirmed, false, 'an empty round proves nothing')
    }
  })

  it('a timing_dose round the host never timed fails loudly, never as a verdict', () => {
    const state = {
      hostClock: newRoundOrderClock(),
      round: 1,
      exchanges: [],
      canaries: [],
      seq: 1,
    } as unknown as RoundState
    const core = testProveHostCore()
    assert.throws(
      () =>
        GENERATED_PROJECTOR_SETTLEMENTS.timing_dose({
          envelope: sealRoundEnvelope(core, state),
          core,
          state,
          input: { oracle: 'timing_dose', script: '' },
          prepared: { kind: 'transcript' },
        }),
      /without its host-timed trials/,
    )
  })

  it('builders and projectors hold no async construct and import no sending host module', () => {
    const root = fileURLToPath(new URL('..', import.meta.url))
    assert.deepEqual(invariant.check(createRepoContext(root)), [])
  })
})
