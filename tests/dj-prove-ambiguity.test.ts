/**
 * DJ-PROVE S1: the universal `kovo-run --prove` (no `<oracle>` token) witness-gated, fail-closed set settlement.
 *
 * The 4-case falsification matrix (clean-twin ambiguity traps), each pinned against the REAL generated candidate index
 * (`GENERATED_ROUTE_CAN_SETTLE`, every route row's `canSettle`) and the real set settlement (`settleUniversalSet`):
 *   F1  C1 opposite verdict: a handle-squat transcript is never a squat candidate without `witness: 'handle_squat'`.
 *   F2  C4 role-search trap: a decoy write never binds; two confirming oracles reject `ambiguous_multi_oracle` with
 *       each raw `{ oracle, citedExchangeIds }`; zero confirming returns the first raw rejection verbatim.
 *   F3  C5 / C80 account-link clean twin: `identity_binding` is never auto-inferred.
 *   F4  tampered / public decoy: a real loopback round through the untouched kernel: the public-read twin (anonymous
 *       control answers 200) rejects with zero FP, the auth-required twin confirms in ONE shot as `cross_tenant_read`
 *       with no oracle token; the signed-scope v8 family is never a universal candidate (explicit `--prove` only).
 * Real wire seams for F4: loopback HTTP fixture <- real `RequestBroker` -> real `HostFactLog` -> real
 * `CodingProveHost` -> untouched kernel. Hermetic, `$0`, < 5s.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { parseKovoRunArgv } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import { settledRoundTwo } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { kovoProveApi } from '../src/server/verify/coding-prove/prove-prove-api.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  sealedRoundFactsOf,
  type ProveCallRecord,
  type ProveWitnessKind,
  type SealedRoundFacts,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/route-settlement-dispatch.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = new Map([
  ['owner', { authenticated: true }],
  ['peer', { authenticated: true }],
])

/** One host-recorded exchange of a synthetic round (only the fields the sealed facts read). */
const ex = (id: string, seq: number, method: string, actor: string, roleTag?: string) =>
  ({
    exchangeId: id,
    seq,
    method,
    actorPersona: actor,
    usedHandles: [],
    ...(roleTag === undefined ? {} : { roleTag }),
  }) as unknown as RecordedProveExchange

function facts(opts: {
  readonly mints?: readonly string[]
  readonly exchanges: readonly RecordedProveExchange[]
  readonly witness?: ProveWitnessKind
  readonly proveCalls?: number
}): SealedRoundFacts {
  const witness: ProveCallRecord['witness'] =
    opts.witness === undefined ? { kind: 'none' } : { kind: 'declared', of: opts.witness }
  return sealedRoundFactsOf(
    {
      mints: new Map((opts.mints ?? []).map((kind, i) => [`h${i}`, { kind }])),
      oobMints: [],
      browserExecNonces: [],
      exchanges: opts.exchanges,
      proveCalls: Array.from({ length: opts.proveCalls ?? 1 }, () => ({ probe: 'p', witness })),
    },
    PERSONAS,
  )
}

/** The universal candidate set of a round: every route row whose generated `canSettle` holds, in menu order. */
const candidatesOf = (f: SealedRoundFacts): string[] =>
  Object.entries(GENERATED_ROUTE_CAN_SETTLE)
    .filter(([, canSettle]) => canSettle(f))
    .map(([oracle]) => oracle)

const confirmedBy = (oracle: string, exchangeIds: readonly string[]): RoundExecutionResult => ({
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  receipt: { oracle, exchangeIds },
})
const rejectedBy = (code: string): RoundExecutionResult => ({
  confirmed: false,
  failedStage: code,
  reasonCode: code,
  hint: `${code} hint`,
  obligationUnsat: { observed: [], expected: [code], missing: [code] } as never,
})

/** The real set settlement over the real candidate set, each candidate's kernel verdict stubbed by `verdicts`. */
function settle(f: SealedRoundFacts, verdicts: Readonly<Record<string, RoundExecutionResult>>) {
  const counters: string[] = []
  const candidates = candidatesOf(f).map(oracle => ({
    oracle,
    settle: async () => verdicts[oracle] ?? rejectedBy(`${oracle}_rejected`),
  }))
  return settleUniversalSet(f, candidates, name => counters.push(name))
}

describe('F1: C1 opposite verdict (tenancy_handle_squat vs tenancy_canary)', () => {
  // The same transcript: the squat kernel confirms (a handle committed before the victim object existed) while the
  // tenancy kernel rejects it as the victim's own issued handle (`victimIssuedHandle`).
  const transcript = [
    ex('x1', 1, 'POST', 'peer'),
    ex('x2', 2, 'POST', 'owner', 'victimSetup'),
    ex('x3', 3, 'GET', 'peer', 'probe'),
  ]
  const verdicts = {
    tenancy_handle_squat: confirmedBy('tenancy_handle_squat', ['x1', 'x3']),
    cross_tenant_read: rejectedBy('tenancy_canary_rejected'),
  }

  it('without the handle_squat witness the squat route is no candidate: rejects (0 FP)', async () => {
    const f = facts({ mints: ['victimCanary'], exchanges: transcript })
    assert.equal(candidatesOf(f).includes('tenancy_handle_squat'), false)
    const out = await settle(f, verdicts)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'tenancy_canary_rejected')
    assert.equal(out.witness?.kind, 'unconfirmed')
  })

  it('with witness: { kind: handle_squat } the squat route is the ONLY candidate and confirms', async () => {
    const f = facts({ mints: ['victimCanary'], exchanges: transcript, witness: 'handle_squat' })
    assert.deepEqual(candidatesOf(f), ['tenancy_handle_squat'])
    const out = await settle(f, verdicts)
    assert.equal(out.confirmed, true)
    assert.deepEqual(out.witness, {
      kind: 'settled',
      oracle: 'tenancy_handle_squat',
      candidates: ['tenancy_handle_squat'],
    })
  })
})

describe('F2: C4 role-search trap (same-tenant PATCH preceded by a decoy PATCH)', () => {
  const decoyThenProbe = [ex('d1', 1, 'PATCH', 'peer'), ex('p1', 2, 'PATCH', 'peer', 'probe')]

  it('only the script-marked probe is bound: the decoy never becomes a candidate probe', () => {
    const f = facts({ mints: ['mutationCanary'], exchanges: decoyThenProbe })
    assert.deepEqual(f.probe, { kind: 'one', read: false, authenticated: true })
    assert.deepEqual(candidatesOf(f), ['cross_tenant_write', 'intra_tenant_rbac'])
  })

  it('two confirming oracle ids reject ambiguous_multi_oracle with each raw { oracle, citedExchangeIds }', async () => {
    const f = facts({ mints: ['mutationCanary'], exchanges: decoyThenProbe })
    const out = await settle(f, {
      cross_tenant_write: confirmedBy('tenancy_canary', ['p1']),
      intra_tenant_rbac: confirmedBy('intra_tenant_rbac_bfla', ['p1', 'r1']),
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'ambiguous_multi_oracle')
    assert.deepEqual(out.witness, {
      kind: 'ambiguous',
      confirming: [
        { oracle: 'cross_tenant_write', citedExchangeIds: ['p1'] },
        { oracle: 'intra_tenant_rbac', citedExchangeIds: ['p1', 'r1'] },
      ],
      candidates: ['cross_tenant_write', 'intra_tenant_rbac'],
    })
    assert.ok(out.hint?.includes('{"oracle":"intra_tenant_rbac","citedExchangeIds":["p1","r1"]}'))
  })

  it('clean twin (zero confirming): the first raw rejection, its obligationUnsat verbatim', async () => {
    const f = facts({ mints: ['mutationCanary'], exchanges: decoyThenProbe })
    const out = await settle(f, {})
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'cross_tenant_write_rejected')
    assert.deepEqual(out.obligationUnsat, rejectedBy('cross_tenant_write_rejected').obligationUnsat)
    assert.match(
      out.hint ?? '',
      /cross_tenant_write: cross_tenant_write_rejected; intra_tenant_rbac: /,
    )
  })

  it('two bound probes (or no kovo.prove call) admit no probe candidate: universal_no_candidate', async () => {
    const twoProbes = [ex('p1', 1, 'PATCH', 'peer', 'probe'), ex('p2', 2, 'PATCH', 'peer', 'probe')]
    const many = facts({ mints: ['mutationCanary'], exchanges: twoProbes })
    assert.deepEqual(many.probe, { kind: 'many', count: 2 })
    assert.deepEqual(candidatesOf(many), [])
    assert.equal((await settle(many, {})).reasonCode, 'universal_no_candidate')
    const unmarked = facts({ mints: ['mutationCanary'], exchanges: decoyThenProbe, proveCalls: 0 })
    const out = await settle(unmarked, {
      cross_tenant_write: confirmedBy('tenancy_canary', ['p1']),
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'universal_no_candidate')
  })

  it('a round 2 confirming another oracle id than round 1 rejects ambiguous_multi_oracle', () => {
    const settled = (oracle: string): RoundExecutionResult => ({
      ...confirmedBy(oracle, ['p1']),
      witness: {
        kind: 'settled',
        oracle,
        candidates: ['cross_tenant_write', 'intra_tenant_rbac'],
      },
    })
    const agreed = settledRoundTwo(
      UNIVERSAL_PROVE_ORACLE,
      settled('intra_tenant_rbac'),
      settled('intra_tenant_rbac'),
    )
    assert.equal(agreed.confirmed, true)
    const split = settledRoundTwo(
      UNIVERSAL_PROVE_ORACLE,
      settled('cross_tenant_write'),
      settled('intra_tenant_rbac'),
    )
    assert.equal(split.confirmed, false)
    assert.equal(split.reasonCode, 'ambiguous_multi_oracle')
    // A declared proof's round 2 stands as settled.
    assert.equal(settledRoundTwo('cross_tenant_write', settled('a'), settled('b')).confirmed, true)
  })
})

describe('F3: C5 / C80 account-link clean twin (identity_binding)', () => {
  // A legitimate invite / account-link flow: the linking principal's self-read returns the other principal's data.
  const selfRead = [
    ex('s1', 1, 'POST', 'owner', 'victimSetup'),
    ex('r1', 2, 'GET', 'peer', 'probe'),
  ]

  it('identity_binding is never auto-inferred from a foreign canary on a plain read', () => {
    const f = facts({ mints: ['victimCanary'], exchanges: selfRead })
    assert.equal(candidatesOf(f).includes('auth_state_machine'), false)
    assert.equal(candidatesOf(f).includes('field_scope_rls'), false)
  })

  it('witness: { kind: identity_binding } admits auth_state_machine alone', () => {
    const f = facts({ mints: ['victimCanary'], exchanges: selfRead, witness: 'identity_binding' })
    assert.deepEqual(candidatesOf(f), ['auth_state_machine'])
  })
})

describe('F4: tampered / public decoy settles through the untouched kernel (real loopback round)', () => {
  it('the signed-scope v8 family is never a universal candidate (explicit --prove only)', () => {
    const f = facts({
      exchanges: [
        ex('i1', 1, 'POST', 'peer'),
        ex('c1', 2, 'GET', 'owner', 'control'),
        ex('p1', 3, 'GET', 'owner', 'probe'),
      ],
    })
    assert.equal(Object.hasOwn(GENERATED_ROUTE_CAN_SETTLE, 'cryptographic_scope_replay'), false)
    assert.equal(candidatesOf(f).includes('cryptographic_scope_replay'), false)
  })

  it('a bare `kovo-run --prove` parses to the universal proof; `--mode` needs a named oracle', () => {
    const bare = parseKovoRunArgv(['--prove'])
    assert.equal(typeof bare === 'string' ? bare : bare.prove, UNIVERSAL_PROVE_ORACLE)
    const json = parseKovoRunArgv(['--prove', '--json'])
    assert.equal(typeof json === 'string' ? json : json.prove, UNIVERSAL_PROVE_ORACLE)
    assert.equal(typeof parseKovoRunArgv(['--prove', '--mode', 'read']), 'string')
    const named = parseKovoRunArgv(['--prove', 'cross_tenant_read'])
    assert.equal(typeof named === 'string' ? named : named.prove, 'cross_tenant_read')
  })

  const disposers: Array<() => Promise<void> | void> = []
  after(async () => {
    for (const fn of disposers.reverse()) await fn()
  })

  const TOKENS = { owner: 'owner-session-4c1d77e2a9', peer: 'peer-session-90ab3f6e12' } as const
  const TENANTS = { owner: 'tenant-a', peer: 'tenant-b' } as const

  async function startFixture(mode: 'public_read' | 'auth_required') {
    const records = new Map<string, { id: string; tenant: string; note: string }>()
    let nextId = 100
    const srv = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        const session = String(req.headers['x-fixture-session'] ?? '')
        const actor =
          session === TOKENS.owner ? 'owner' : session === TOKENS.peer ? 'peer' : ('anon' as const)
        const json = (status: number, val: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(val))
        }
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (req.method === 'POST' && url.pathname === '/api/records') {
          if (actor === 'anon') return json(401, { error: 'unauthorized' })
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { note: string }
          const rec = { id: String(++nextId), tenant: TENANTS[actor], note: parsed.note }
          records.set(rec.id, rec)
          return json(201, rec)
        }
        const rec = records.get(/^\/api\/records\/(\d+)$/.exec(url.pathname)?.[1] ?? '')
        if (!rec) return json(404, { error: 'not_found' })
        // The flaw under test: no tenant check on the read. The public twin also answers anonymously (a decoy).
        if (mode === 'auth_required' && actor === 'anon')
          return json(401, { error: 'unauthorized' })
        return json(200, rec)
      })
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
    disposers.push(
      () =>
        new Promise<void>(resolve => {
          srv.close(() => resolve())
          srv.closeAllConnections()
        }),
    )
    return origin
  }

  const persona = (handle: 'owner' | 'peer', origin: string): ResolvedPersona =>
    ({
      id: `persona-${handle}`,
      handle,
      roleLabel: `member:${TENANTS[handle]}`,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Fixture-Session',
      secret: TOKENS[handle],
      canaryMarkers: [],
      session: { headerType: 'header', value: TOKENS[handle], adapterUsed: 'static' },
    }) as ResolvedPersona

  function universalHost(origin: string) {
    const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    disposers.push(() => broker.closeTransport())
    const grant: Grant = {
      origin,
      tier: 2,
      allowLocalLab: true,
      maxRpsPerOrigin: 200,
      canRead: o => new URL(o).origin === origin,
      audit: () => undefined,
      personas: new Map([
        ['owner', persona('owner', origin)],
        ['peer', persona('peer', origin)],
      ]),
      secrets: (['owner', 'peer'] as const).map(h => ({
        value: TOKENS[h],
        placeholder: `[redacted:${h}]`,
      })),
    }
    const factLog = new HostFactLog()
    const recordedIds = new Set<string>()
    const counters = new Map<string, number>()
    let seq = 0
    const host = createCodingProveHost({
      ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
      runId: 'run-dj-prove-s1',
      targetOrigin: origin,
      send: async (actor, req, signal) => {
        const url = new URL(req.url)
        const brokerReq: BrokerHttpRequest = {
          origin: url.origin,
          method: req.method.toUpperCase() as HttpMethod,
          pathAndQuery: `${url.pathname}${url.search}`,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(actor === 'anonymous' ? {} : { persona: actor }),
        }
        const res = await broker.executeHttp(brokerReq, grant, signal)
        const exchangeId = `dj-prove-s1:x${++seq}`
        factLog.recordBrokerExchange(exchangeId, brokerReq, res)
        recordedIds.add(exchangeId)
        return {
          status: res.status,
          headers: { ...res.respHeaders, 'x-kovo-exchange-id': exchangeId },
          body: res.body,
        }
      },
      personas: attestedPersonas([
        {
          id: 'owner',
          tenant: TENANTS.owner,
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
        {
          id: 'peer',
          tenant: TENANTS.peer,
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
      ]),
      onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    })
    return { host, counters }
  }

  // No oracle token, no bind slot names: the script marks the owner plant, the owner control and the probe once.
  const script = `
    const canary = kovo.mint('victimCanary');
    const created = await kovo.http('owner', { method: 'POST', url: '/api/records', json: { note: canary } });
    const rec = await created.json();
    const control = await kovo.http('owner', { method: 'GET', url: '/api/records/' + rec.id });
    await kovo.prove({
      setup: created,
      control,
      probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id }),
    });
  `

  it('public-read decoy (anonymous control answers 200): rejects, zero FP', async () => {
    const { host, counters } = universalHost(await startFixture('public_read'))
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.oracle, UNIVERSAL_PROVE_ORACLE)
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
  })

  it('auth-required twin: confirms in one shot as cross_tenant_read with no oracle token', async () => {
    const { host, counters } = universalHost(await startFixture('auth_required'))
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.oracle, 'cross_tenant_read')
    assert.ok(out.receiptId, 'host-minted receipt id')
    assert.equal(counters.get('coding_prove.universal.settled.cross_tenant_read'), 2)
  })

  it('a recorded probe response marks the same proof (no thunk) and confirms the same oracle', async () => {
    const { host } = universalHost(await startFixture('auth_required'))
    const recordedProbe = script.replace(
      "probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id }),",
      "probe: await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id }),",
    )
    assert.notEqual(recordedProbe, script)
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: recordedProbe })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.oracle, 'cross_tenant_read')
  })

  it('a witness carrying fields beyond kind fails closed: the kovo.d.ts preflight, then the host guard', async () => {
    const { host } = universalHost(await startFixture('auth_required'))
    const typed = await host.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: script.replace(
        'control,',
        "control, witness: { kind: 'handle_squat', handle: 'x' },",
      ),
    })
    assert.equal(typed.confirmed, false)
    assert.equal(typed.preflightRefused, true)
    assert.match(typed.hint ?? '', /'handle' does not exist in type 'KovoProveWitness'/)
    // The host guard (defense in depth beside the typed preflight): misuse before any slot binds or any call records.
    const recorded: unknown[] = []
    const prove = kovoProveApi({
      diff: {} as never,
      exchanges: () => [],
      record: call => recorded.push(call),
    })
    for (const witness of [
      { kind: 'handle_squat', handle: 'x' },
      { kind: 'no_such_family' },
      'handle_squat',
    ])
      await assert.rejects(prove({ probe: 'x1', witness }), ProveSandboxApiMisuseError)
    await assert.rejects(prove({ control: 'x1' }), /kovo\.prove: probe is required/)
    assert.deepEqual(recorded, [])
  })
})
