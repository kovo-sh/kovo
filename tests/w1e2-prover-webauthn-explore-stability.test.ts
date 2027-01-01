/**
 * Prover stability rung 1 (<5s, `$0`, loopback only):
 *   1. `exploreSendable` and the prompt's `[prove-only]` tag follow the lab's real forkability;
 *   2. `kovo.mint('webauthnKeypair')` answers both passkey ceremonies and never shows the script its private key;
 *   3. a trailing write to another query-dispatched handler is no restore of the probe; one to the same handler is;
 *   4. preflight advisories on runtime misuse, refusals that sent nothing, the probe's token `GET`;
 *   5. the settlement renews its private fork hold, four timeouts trip a host, and an explore read survives one reset.
 */
import assert from 'node:assert/strict'
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { after, describe, it, type TestContext } from 'node:test'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunRoundLedger } from '../src/server/engine/coding-swarm/run-round-ledger.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { seamExploreCustodyOf } from '../src/server/engine/coding-swarm/swarm-host-facts.ts'
import { personaPromptLabels } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  sandboxPersonaViews,
  type CodingProvePersonaInfo,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { roundSettlementHoldsOf } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { postProbeMutationOf } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { unadjudicated } from '../src/server/verify/coding-prove/prove-round-probe.ts'
import { preflightAdvisoriesOf } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { bindsAsUsersKey } from '../src/server/verify/coding-prove/prove-users-slot-guard.ts'
import { csrfItemsHarness } from './helpers/csrf-items-harness.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'

const ORIGIN = 'http://127.0.0.1:9'

describe('1. explore sendability follows forkability', () => {
  const info = (id: string, custody: CodingProvePersonaInfo['custody']): CodingProvePersonaInfo =>
    ({
      ...{ id, tenant: `t-${id}`, role: 'member', authenticated: true, custody },
      routingHeaders: {},
    }) as CodingProvePersonaInfo
  const roster = [
    info('scout_a', 'recon_only'),
    info('scout_b', 'recon_only'),
    info('prover', 'prove_lane'),
  ]
  const BOUND = { kind: 'bound', port: {} } as unknown as ProveForkUniversePort

  it('every persona is sendable on a forkable lab, only the recon lane elsewhere', () => {
    const sendable = (custody: 'isolated_fork_explore' | 'shared_recon_readonly') =>
      sandboxPersonaViews(roster, custody)
        .filter(v => v.exploreSendable)
        .map(v => v.id)
    assert.deepEqual(sendable('isolated_fork_explore'), [
      'scout_a',
      'scout_b',
      'prover',
      'anonymous',
    ])
    assert.deepEqual(sendable('shared_recon_readonly'), ['scout_a', 'scout_b', 'anonymous'])
  })

  it('the prompt tags a persona [prove-only] only without a lab fork', () => {
    const tagOf = (custody: 'isolated_fork_explore' | 'shared_recon_readonly') =>
      personaPromptLabels(roster, custody).at(-1)
    assert.equal(tagOf('isolated_fork_explore'), 'prover (tenant=t-prover, role=member)')
    assert.equal(
      tagOf('shared_recon_readonly'),
      'prover (tenant=t-prover, role=member) [prove-only]',
    )
  })

  it('a run is forkable only with a bound universe and a target on this host', () => {
    assert.equal(seamExploreCustodyOf(BOUND, ORIGIN), 'isolated_fork_explore')
    assert.equal(seamExploreCustodyOf(BOUND, 'https://app-a.example'), 'shared_recon_readonly')
    const unbound = { kind: 'unavailable', reason: 'remote_target_unforkable' } as const
    assert.equal(seamExploreCustodyOf(unbound, ORIGIN), 'shared_recon_readonly')
    assert.equal(seamExploreCustodyOf(undefined, ORIGIN), 'shared_recon_readonly')
  })
})

function scriptHost() {
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'w1e2-scripts',
    targetOrigin: 'https://app-a.example',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const run = async (script: string): Promise<unknown> => {
    const out = await host.runExploreScript({ timeoutMs: 4_000, script })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.returnValue
  }
  return { run, counters }
}

describe("2. kovo.mint('webauthnKeypair')", () => {
  const CHALLENGE = Buffer.from('challenge-0001').toString('base64url')

  it('answers a registration and a sign-in the relying party can verify', async () => {
    const { run, counters } = scriptHost()
    const { made, signed } = (await run(`
      const passkey = kovo.mint('webauthnKeypair')
      const made = passkey.create({ challenge: '${CHALLENGE}', rp: { id: 'app-a.example' }, user: { id: 'dTE' } })
      return { made, signed: passkey.get({ challenge: '${CHALLENGE}' }) }`)) as {
      made: { id: string; response: Record<string, string> }
      signed: { id: string; response: Record<string, string> }
    }
    const bytes = (v: string | undefined) => Buffer.from(v ?? '', 'base64url')
    const client = JSON.parse(bytes(made.response['clientDataJSON']).toString('utf8'))
    assert.deepEqual(client, {
      ...{ type: 'webauthn.create', challenge: CHALLENGE },
      ...{ origin: 'https://app-a.example', crossOrigin: false },
    })
    const key = createPublicKey({
      key: bytes(made.response['publicKey']),
      format: 'der',
      type: 'spki',
    })
    const { clientDataJSON, authenticatorData, signature, userHandle } = signed.response
    const over = Buffer.concat([
      bytes(authenticatorData),
      createHash('sha256').update(bytes(clientDataJSON)).digest(),
    ])
    assert.ok(verify('sha256', over, key, bytes(signature)), 'the assertion verifies')
    assert.deepEqual([signed.id, userHandle], [made.id, 'dTE'])
    assert.ok(counters.includes('coding_prove.mint.webauthn_keypair'))
  })

  it('shows the script no private key on any reachable member', async () => {
    const { run } = scriptHost()
    const seen = (await run(`
      const passkey = kovo.mint('webauthnKeypair')
      const names = []
      const walk = (v, at) => {
        if (v === null || (typeof v !== 'object' && typeof v !== 'function')) return
        for (const k of Object.getOwnPropertyNames(v)) {
          if (typeof v === 'function' && ['length', 'name', 'prototype'].includes(k)) continue
          names.push(at + k)
          walk(v[k], at + k + '.')
        }
      }
      walk(passkey, '')
      walk(passkey.create({ challenge: '${CHALLENGE}' }), 'create.')
      walk(passkey.get({ challenge: '${CHALLENGE}' }), 'get.')
      walk(passkey.tamperedGet({ challenge: '${CHALLENGE}' }), 'tamperedGet.')
      return names`)) as string[]
    assert.deepEqual(seen.filter(n => !n.includes('.')).sort(), [
      'create',
      'get',
      'id',
      'tamperedGet',
    ])
    assert.ok(!seen.some(n => /private|secret|scalar|\.d$/i.test(n)), seen.join(' '))
  })

  it('refuses a ceremony without a challenge as sandbox_api_misuse', async () => {
    const { run } = scriptHost()
    const code = await run(
      `try { kovo.mint('webauthnKeypair').get({}); return 'signed' } catch (e) { return e.reasonCode }`,
    )
    assert.equal(code, 'sandbox_api_misuse')
  })
})

describe('3. trailing writes compare the dispatched operation', () => {
  type Sent = { method?: string; body?: string; headers?: Record<string, string> }
  const hop = (
    seq: number,
    target: string,
    actorPersona: string,
    roleTag?: string,
    s: Sent = {},
  ) => {
    const url = new URL(target, ORIGIN)
    return {
      ...{ exchangeId: `ex-${seq}`, seq, origin: ORIGIN, method: s.method ?? 'POST' },
      ...{ path: url.pathname, pathAndQuery: target, rawRequestUrl: target },
      query: Object.fromEntries(url.searchParams),
      requestHeaders: s.headers ?? {},
      requestBody: s.body,
      requestJson: s.body === undefined ? undefined : (JSON.parse(s.body) as unknown),
      ...{ actorPersona, status: 200 },
      ...(roleTag === undefined ? {} : { roleTag }),
    }
  }
  const judged = (probe: string, trailing: string, p?: Sent, t?: Sent) =>
    postProbeMutationOf(
      unadjudicated([hop(1, probe, 'bob', 'probe', p), hop(2, trailing, 'alice', undefined, t)]),
    )?.exchangeId ?? null

  it('another action of one front controller is another handler', () => {
    assert.equal(judged('/index.php?action=save&id=7', '/index.php?action=notify&id=7'), null)
  })

  it('the same action, an added parameter or an undispatched twin still fails closed', () => {
    for (const trailing of [
      '/index.php?action=save&id=7',
      '/index.php?action=save&id=8',
      '/index.php?action=save&id=7&mode=quiet',
      '/index.php',
    ])
      assert.equal(judged('/index.php?action=save&id=7', trailing), 'ex-2', trailing)
    assert.equal(judged('/items/1', '/items/1', { method: 'PUT' }, { method: 'DELETE' }), 'ex-2')
  })

  it('another value of an option is still the same handler', () => {
    for (const [probe, trailing] of [
      ['/index.php?action=save&format=json', '/index.php?action=save&format=xml'],
      ['/index.php?action=save&command=run&lang=en', '/index.php?action=save&command=stop&lang=fr'],
      // No query action (it may ride in the body): the option alone never tells two handlers apart.
      ['/index.php?lang=en', '/index.php?lang=fr'],
      ['/save.php?mode=full', '/save.php?mode=quiet'],
      ['/index.php?action=save', '/index.php?action=save&action=notify'],
    ] as const)
      assert.equal(judged(probe, trailing), 'ex-2', trailing)
    assert.equal(
      judged('/index.php?action=save&format=json', '/index.php?action=notify&format=json'),
      null,
      'a shared option does not hide another action',
    )
  })

  it('two JSON-RPC methods are two handlers; a client-made GraphQL name proves nothing', () => {
    const headers = { 'content-type': 'application/json' }
    const rpc = (method: string): Sent => ({
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: { id: 7 } }),
    })
    const gql = (name: string): Sent => ({
      headers,
      body: JSON.stringify({ query: `mutation ${name} { saveItem(id: 7) { id } }` }),
    })
    assert.equal(judged('/rpc', '/rpc', rpc('item.save'), rpc('mail.send')), null)
    assert.equal(judged('/rpc', '/rpc', rpc('item.save'), rpc('item.save')), 'ex-2')
    assert.equal(judged('/graphql', '/graphql', gql('A'), gql('B')), 'ex-2')
  })
})

/** One write behind a per-session token; the probe fetches its own token first (or something else). */
const probeWith = (prepare: string, headers: string): string => `
  const alice = kovo.user('alice'), bob = kovo.user('bob')
  const token = async u => (await (await u.fetch('/api/csrf')).json()).token
  const url = await kovo.setup(async () => {
    const made = await alice.fetch('/api/items', { method: 'POST', headers: { 'x-csrf-token': await token(alice) },
      json: { name: kovo.mint('victimCanary') } })
    return '/api/items/' + (await made.json()).id
  })
  await kovo.probe(async () => {
    ${prepare}
    return bob.fetch(url, { method: 'PATCH', headers: ${headers}, json: { name: kovo.mint('mutationCanary') } })
  }, { observe: () => alice.fetch(url) })`
const TOKEN_FIRST = probeWith('const t = await token(bob)', "{ 'x-csrf-token': t }")

describe('4. prover DX', () => {
  it('a runtime sandbox_api_misuse carries the preflight advisories, a kernel reject none', async () => {
    const script = "const made: { id: string } = { id: 1 }\nawait kovo.user('alice').fetch('/x')"
    const linesOf = (code: string) =>
      preflightAdvisoriesOf(script, code, { kind: 'run', ids: ['alice'] }, undefined)
    const lines = await linesOf('sandbox_api_misuse')
    assert.ok(lines.length > 0 && lines.every(l => l.startsWith('advisory (not refused): ')))
    assert.deepEqual(lines, await linesOf('script_error'))
    assert.deepEqual(await linesOf('probe_not_ok_or_empty_data'), [])
  })

  it('a preflight refusal that sent nothing is no prove; a rejected round is one', async () => {
    const provesRun = { authz: 0, nonAuthz: 0, refusedUnsent: 0 }
    const rejected: ProofScriptOutcome = {
      ...{ confirmed: false, oracle: 'tenancy_canary', round: 1 },
      ...{ failedStage: 'invalid_args', reasonCode: 'invalid_args' },
    }
    let outcome: ProofScriptOutcome = { ...rejected, preflightRefused: true }
    type Deps = ConstructorParameters<typeof RunRoundLedger>[0]
    const ledger = new RunRoundLedger({
      srt: { kernel: { runProofScript: async () => outcome } },
      liveness: { classifyProve: (o: ProofScriptOutcome) => o },
      routeLedger: { settleProve: () => {} },
      receiptCapsules: { recordReject: () => {} },
      refusedWrites: { settleProveHops: () => {} },
      ...{ provesRun, spillRouteCoverage: async () => {}, counter: () => {} },
    } as unknown as Deps)
    const { kernel } = ledger.runtimeFor('w1')
    const input = { oracle: 'tenancy_canary', script: 'x' }
    assert.deepEqual(await kernel.runProofScript(input), outcome)
    assert.deepEqual(provesRun, { authz: 0, nonAuthz: 0, refusedUnsent: 1 })
    outcome = rejected
    await kernel.runProofScript(input)
    assert.deepEqual(provesRun, { authz: 1, nonAuthz: 0, refusedUnsent: 1 })
  })

  it('an id spelled like a slot, a built-in or a language hook never binds on kovo.users', () => {
    for (const id of ['owner', 'all', 'find', 'length', 'constructor', 'then', 'toJSON'])
      assert.equal(bindsAsUsersKey(id), false, id)
    for (const id of ['alice', 'anonymous', 'org-b']) assert.equal(bindsAsUsersKey(id), true, id)
  })

  it('a probe may fetch its token first: the one write is the judged probe', async t => {
    const { prove, wire } = await csrfItemsHarness(t, false)
    const out = await prove(TOKEN_FIRST)
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    const write = wire.findIndex(l => l.startsWith('tok-b PATCH /api/items/'))
    assert.ok(write > 0, wire.join('\n'))
    assert.equal(wire.filter(l => l.startsWith('tok-b PATCH ')).length, 1)
  })

  it('clean twin: the same probe on the enforcing build still rejects', async t => {
    const { prove } = await csrfItemsHarness(t, true)
    const out = await prove(TOKEN_FIRST)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })

  /** A template endpoint behind an anti-forgery token: the vulnerable build evaluates `{{a*b}}`, the clean one prints it. */
  async function renderRound(t: TestContext, evaluates: boolean) {
    const live = new Set<string>()
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      const json = (status: number, value: unknown): void =>
        void res
          .writeHead(status, { 'content-type': 'application/json' })
          .end(JSON.stringify(value))
      if (req.method === 'GET') {
        const token = randomBytes(12).toString('hex')
        live.add(token)
        return json(200, { token })
      }
      if (!live.has(String(req.headers['x-csrf-token']))) return json(403, { error: 'csrf' })
      const text = String((JSON.parse(raw) as { text: unknown }).text)
      const product = (_m: string, a: string, b: string) => String(BigInt(a) * BigInt(b))
      json(200, { html: evaluates ? text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product) : text })
    })
    const rt = await createSeamScanRuntime({ target: origin })
    t.after(() => rt.dispose())
    return rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
        const anon = kovo.users.anon
        const render = async (text: string) => {
          const { token } = await (await anon.fetch('/form')).json()
          return anon.fetch('/render', { method: 'POST', headers: { 'x-csrf-token': token }, json: { text } })
        }
        await kovo.control(() => render(m.benign))
        await kovo.probe(() => render(m.expr))`,
    })
  }

  it('TP twin: a probe that fetches its token first confirms on the evaluating build', async t => {
    const out = await renderRound(t, true)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin: the same token round on the printing build never confirms', async t => {
    const out = await renderRound(t, false)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
  })

  it('a GET whose response the write never uses, or a write, is still refused before the probe', async t => {
    for (const prepare of [
      "await bob.fetch('/api/csrf')",
      "await bob.fetch('/api/items', { method: 'POST', json: { name: 'x' } })",
    ]) {
      const { prove } = await csrfItemsHarness(t, false)
      const out = await prove(probeWith(prepare, "{ 'x-csrf-token': 'hardcoded' }"))
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    }
  })
})

describe('5. settlement hold, timeout headroom and explore resets', () => {
  it('settlement renews the hold of a private fork lane only, and never revives a lost one', async () => {
    const holdMaxMs = 400
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { holdMaxMs }).forRun('w1e2')
    const lease = (origin: string) =>
      barrier.acquireExclusiveLease({ origin, workerId: 'w', signal: null })
    const [shared, fork] = [await lease(ORIGIN), await lease('http://127.0.0.1:10')]
    const deadlineOf = (token: string): number => {
      const read = barrier.holdDeadlineMs(token)
      assert.equal(read.kind, 'holding')
      return read.kind === 'holding' ? read.deadlineMs : 0
    }
    const [sharedAt, forkAt] = [deadlineOf(shared), deadlineOf(fork)]
    const core = testProveHostCore({ originQuiesce: barrierQuiescePort(barrier, 'w') })
    const held = (token: string, forkId: string | null) => ({
      ...{ pending: Promise.resolve(token), settled: token, forkId },
    })
    const lanes = new Map([
      ['a', held(shared, null)],
      ['b', held(fork, 'fork-1')],
    ])
    core.roundLeases.set('s', lanes)
    await new Promise(resolve => setTimeout(resolve, 20))
    roundSettlementHoldsOf(core, 's')
    assert.equal(deadlineOf(shared), sharedAt, 'a shared lane keeps its one deadline')
    assert.ok(deadlineOf(fork) >= forkAt + 15, 'the private lane got a full hold again')
    await new Promise(resolve => setTimeout(resolve, holdMaxMs + 60))
    const after = roundSettlementHoldsOf(core, 's')
    assert.deepEqual(after, Array(2).fill({ kind: 'not_holding', state: 'revoked' }))
  })

  it('an engine host trips on the fourth consecutive timeout, not before', () => {
    const breaker = new OriginBudgetBreaker(resolveHostTimeoutConfig({}, {}))
    const origin = 'http://127.0.0.1:9' as Parameters<typeof breaker.recordTimeout>[0]
    const tripped = [1, 2, 3, 4].map(() => breaker.recordTimeout(origin, 'slow').newlyQuarantined)
    assert.deepEqual(tripped, [false, false, false, true])
  })

  /** The seam send over real loopback sockets; the app drops its first `resets` requests mid-flight. */
  async function resettingSeam(t: TestContext, resets: number) {
    const hits: string[] = []
    const { origin } = await listenDisposable(t, (req, res) => {
      hits.push(req.method ?? '')
      if (hits.length <= resets) return void req.socket.resetAndDestroy()
      res.writeHead(200, { 'content-type': 'text/plain' }).end('up')
    })
    const counters = new Map<string, number>()
    const transport = async (wire: { method: string; origin: string; path: string }) => {
      const res = await fetch(`${wire.origin}${wire.path}`, { method: wire.method })
      return { status: res.status, headers: {}, bodyText: await res.text() }
    }
    const st = createTestSeamBridgeState(
      'run-w1e2',
      createTestExecutionSeam({ storage: realRunStore(after, { runs: ['run-w1e2'] }).store }),
      counters,
    )
    const { proveSend } = createSeamSend(st, new Set(), () => {}, transport as never)
    const send = (method: string, hopCustody: HopCustody) =>
      proveSend(
        'anonymous',
        {
          ...{ method, url: `${origin}/x`, hopCustody },
          round: { kind: 'no_round', reason: 'test' },
        },
        AbortSignal.timeout(2_000),
      ).then(
        r => r.status,
        () => 'lost' as const,
      )
    return { send, hits, resent: () => counters.get('broker.explore_reset_resent') ?? 0 }
  }

  it('an explore GET / HEAD survives one ECONNRESET, never two', async t => {
    for (const method of ['GET', 'HEAD'])
      for (const custody of ['isolated_fork_explore', 'shared_explore'] as const) {
        const seam = await resettingSeam(t, 1)
        assert.equal(await seam.send(method, custody), 200, `${method} ${custody}`)
        assert.deepEqual([seam.hits.length, seam.resent()], [2, 1])
      }
    const twice = await resettingSeam(t, 2)
    assert.equal(await twice.send('GET', 'isolated_fork_explore'), 'lost')
    assert.equal(twice.hits.length, 2)
  })

  it('negative control: a write or a proof hop reaches the target exactly once', async t => {
    for (const [method, custody] of [
      ['POST', 'isolated_fork_explore'],
      ['DELETE', 'shared_explore'],
      ['GET', 'isolated_prove'],
    ] as const) {
      const seam = await resettingSeam(t, 1)
      assert.equal(await seam.send(method, custody), 'lost', `${method} ${custody}`)
      assert.deepEqual([seam.hits.length, seam.resent()], [1, 0])
    }
  })
})
