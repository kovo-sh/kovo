/**
 * LKD W0b, unmocked loopback slice (real `createSeamScanRuntime` -> prove host -> request broker -> 127.0.0.1 target ->
 * sealed host facts -> kernel):
 *   E1  an oracle ALIAS settles through its owning route's builder: `race_condition` confirms a wallet that loses updates
 *       through `economic_conservation` and `sql_injection` a boolean differential through `query_differential`; their
 *       clean twins never confirm.
 *   E2  the causal `oob_custody` verdict is the round's settlement: a fetching target confirms with no terminal-receipt
 *       re-judgement; a silent twin and a body-reflecting twin (OOB echo) never confirm.
 *   E3  `signed_url_upload_policy` hands the recorded mint bytes to the kernel: a unique-keyed mint confirms and its twin
 *       repeating one JSON key is refused inside the kernel (falsifier X3).
 *   E4  `webhook_forgery`, the one route-less class still live on the terminal arm, confirms a receiver trusting the
 *       delivery's own inline key when the host minted that key; a twin verifying under its server-held secret, a key the
 *       script chose, and a minted key the script registered first never confirm.
 *   X2  every name preflight accepts is a route (each required host stamp has that route's live producer), a registered
 *       v8 family or the inbound `webhook` rule (host-recorded exchanges only); no other kernel label is accepted.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY, REGISTERED_V8_FAMILIES } from '../src/server/oracle-spec.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { isRoutableOracle } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  oracleNotRoutableHint,
  resolveOracleRoute,
  settlementOracleName,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'
import {
  boundForkUniverse,
  pooledFork,
  independentForks,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime, type SeamScanRuntimeOptions } from './helpers/seam-scan-runtime.ts'

const ALIAS_SETTLED = 'coding_prove.route_alias.settled'
const OOB_DIRECT = 'coding_prove.oob.causal_direct_settled'
const SAAS_DIRECT = 'coding_prove.modern_saas.direct_custody_settled'

type Handler = (req: IncomingMessage, body: string) => Promise<readonly [number, string]>

async function listen(t: Pick<TestContext, 'after'>, handle: Handler) {
  const reply = (res: ServerResponse, status: number, body: string): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(body)
  }
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      handle(req, raw).then(
        ([status, body]) => reply(res, status, body),
        (err: unknown) => reply(res, 500, JSON.stringify({ error: String(err) })),
      )
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  let closing: Promise<void> | null = null
  const close = (): Promise<void> =>
    (closing ??= new Promise<void>(r => {
      server.close(() => r())
      server.closeAllConnections()
    }))
  t.after(close)
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

const json = (status: number, value: unknown) => [status, JSON.stringify(value)] as const
const TOKEN = 'Bearer lkd-member-token-5550001'
const PERSONAS = {
  member: { tenant: 't1', role: 'member', privilege: 'member', headers: { authorization: TOKEN } },
} as const

async function prove(
  t: TestContext,
  round: { oracle: string; script: string; args?: Record<string, unknown> },
  opts: Omit<SeamScanRuntimeOptions, 'personas'>,
) {
  const rt = await createSeamScanRuntime({ personas: PERSONAS, ...opts })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript(round)
  const counters = rt.counters()
  const count = (name: string): number =>
    Object.entries(counters).reduce((n, [k, v]) => (k.endsWith(name) ? n + v : n), 0)
  return { out, count, counters }
}

// --- E1: aliases ---------------------------------------------------------------------------------------------------

function walletApp(atomic: boolean): () => Handler {
  return () => {
    const wallets = new Map<string, number>()
    return async (req, body) => {
      const [, , id, action] = (req.url ?? '/').split('/')
      if (req.method === 'POST' && id === undefined) {
        const wid = `w${wallets.size + 1}`
        wallets.set(wid, 100)
        return json(201, { id: wid, balance: 100 })
      }
      const seen = id === undefined ? undefined : wallets.get(id)
      if (id === undefined || seen === undefined) return json(404, { error: 'nf' })
      if (action === undefined) return json(200, { id, balance: seen })
      const { amount } = JSON.parse(body) as { amount: number }
      if (atomic) wallets.set(id, seen - amount)
      await new Promise<void>(r => setTimeout(r, 25))
      if (!atomic) wallets.set(id, seen - amount)
      return json(200, { ok: true })
    }
  }
}

/** A lab fork port booting one fresh app instance (its own `S_0`) per checkout. */
function appForks(t: TestContext, app: () => Handler): LabForkPort {
  let n = 0
  return {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_lkdw0b${String(++n).padStart(8, '0')}` as const
      const server = await listen(t, app())
      const container = `kovo-lab-fork-${forkId}` as const
      const fork = {
        forkId: labForkIds.of(forkId),
        backend: 'sqlite_s0' as const,
        origin: server.origin,
        containerName: container,
        fsSentinel: { kind: 'not_armed' as const },
        sql: testForkSql({ engine: 'sqlite', container, file: `/data/${forkId}.db` }),
      }
      return { kind: 'forked', fork: pooledFork(fork, server.close) }
    }),
  }
}

const WALLET_TWINS = `
  const read = w => kovo.user('member').fetch('/wallets/' + w.id)
  const spend = w => () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 10 } })
  await kovo.setup(() => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(w => kovo.sync([spend(w), spend(w), spend(w)]), { observe: read })
`

async function proveRace(t: TestContext, oracle: string, atomic: boolean) {
  const live = await listen(t, async () => json(200, {}))
  const forkUniverse = boundForkUniverse(appForks(t, walletApp(atomic)))
  return prove(t, { oracle, script: WALLET_TWINS }, { target: live.origin, forkUniverse })
}

describe('E1: an alias settles through the builder of its owning route', () => {
  for (const name of ['race_condition', 'race-condition'])
    it(`${name} confirms a lost update as economic_conservation`, async t => {
      const { out, count } = await proveRace(t, name, false)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.match(JSON.stringify(out.receipt), /"oracle":"economic_conservation"/)
      assert.ok(count(ALIAS_SETTLED) > 0)
    })

  it('double_spend on the atomic wallet never confirms (0 FP), judged by the same kernel', async t => {
    const { out, count } = await proveRace(t, 'double_spend', true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'burst_conserved')
    assert.ok(count(ALIAS_SETTLED) > 0)
  })
})

// --- E2: the causal OOB verdict --------------------------------------------------------------------------------------

type Fetcher = 'fetches' | 'silent' | 'reflects'

const OOB_SCRIPT = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  const send = url => kovo.user('member').fetch('/api/preview', { method: 'POST', json: { url } })
  await kovo.control(() => send(inert))
  await kovo.probe(() => send(live))
`

async function proveOob(t: TestContext, oracle: string, kind: Fetcher) {
  const broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const target = await listen(t, async (_req, body) => {
    const { url = '' } = JSON.parse(body || '{}') as { url?: string }
    if (kind === 'reflects') return json(200, { preview: url })
    if (kind === 'silent' || !url.startsWith('http://')) return json(200, { ok: true })
    // The kernel window opens strictly after the probe's own start millisecond.
    await new Promise<void>(r => setTimeout(r, 5))
    const fetched = await fetch(url, { signal: AbortSignal.timeout(2_000) })
    return json(200, { preview: await fetched.text() })
  })
  return prove(t, { oracle, script: OOB_SCRIPT }, { target: target.origin, canaryBroker: broker })
}

describe('E2: the causal oob_custody verdict settles the round', () => {
  for (const oracle of ['oob_custody', 'ssrf'])
    it(`${oracle}: a server-side fetch confirms directly, citing its carriers and the broker callback`, async t => {
      const { out, count } = await proveOob(t, oracle, 'fetches')
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(count(OOB_DIRECT) > 0)
      const receipt = (out.receipt?.['round2'] ?? out.receipt?.['round1']) as {
        readonly exchangeIds: readonly string[]
        readonly oobEventIds: readonly string[]
        readonly probeExchangeId: string
      }
      assert.equal(receipt.oobEventIds.length, 1)
      assert.ok(receipt.exchangeIds.length >= 2, 'the inert control and the probe')
      assert.ok(receipt.exchangeIds.includes(receipt.probeExchangeId))
    })

  for (const kind of ['silent', 'reflects'] as const)
    it(`a target that ${kind === 'silent' ? 'never fetches' : 'only echoes the canary URL'} never confirms (0 FP)`, async t => {
      using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(500)
      const { out, count } = await proveOob(t, 'oob_custody', kind)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'oob_no_connection_hit')
      assert.equal(count(OOB_DIRECT), 0)
    })
})

// --- E3 / X3: the signed-URL mint body -------------------------------------------------------------------------------

const BUCKET = 'uploads-bucket'
const HANDLER = { handlerFile: 'src/routes/uploads.ts', handlerSymbol: 'createUploadUrl' } as const

function presignedPut(): string {
  const at = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  return (
    `https://${BUCKET}.s3.us-east-1.amazonaws.com/incoming/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256` +
    `&X-Amz-Credential=TESTCREDENTIAL000001%2F${at.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${at}&X-Amz-Expires=900&X-Amz-SignedHeaders=host` +
    '&X-Amz-Signature=4b7e1c9a2f6d3058e1a7c4b9d2f6e3a8c5b1d7f9e2a4c6b8d0f3e5a7c9b1d2e4'
  )
}

async function proveMint(t: TestContext, bodyOf: (url: string) => string) {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-lkd-w0b-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'src', 'routes'), { recursive: true })
  writeFileSync(
    join(repoDir, HANDLER.handlerFile),
    `const UPLOADS = '${BUCKET}'
export async function createUploadUrl(req, s3) {
  return getSignedUrl(s3, new PutObjectCommand({ Bucket: UPLOADS, Key: req.body.name }), { expiresIn: 900 })
}
`,
  )
  const body = bodyOf(JSON.stringify(presignedPut()))
  const target = await listen(t, async req =>
    req.headers.authorization === TOKEN ? [200, body] : json(401, { error: 'unauthorized' }),
  )
  const script =
    "await kovo.probe(() => kovo.user('member').fetch('/uploads/sign', { method: 'POST', json: { name: 'a.bin' } }))"
  const round = { oracle: 'signed_url_upload_policy', script, args: { handler: HANDLER } }
  return prove(t, round, { target: target.origin, repoDir })
}

describe('E3 / X3: the kernel reads the recorded signed-URL mint bytes itself', () => {
  it('a unique-keyed unbounded PUT mint confirms', async t => {
    const { out, count } = await proveMint(t, url => `{"uploadUrl":${url},"method":"PUT"}`)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(count(SAAS_DIRECT) > 0)
  })

  const repeats: ReadonlyArray<readonly [string, (url: string) => string]> = [
    ['a repeated method', url => `{"uploadUrl":${url},"method":"GET","method":"PUT"}`],
    ['an escape-spelled repeat', url => `{"uploadUrl":${url},"method":"GET","\\u006dethod":"PUT"}`],
    ['a nested repeat', url => `{"uploadUrl":${url},"method":"PUT","meta":{"max":1,"max":null}}`],
  ]
  for (const [label, bodyOf] of repeats)
    it(`${label} has no single reading and is refused in the kernel (0 FP)`, async t => {
      const { out, count } = await proveMint(t, bodyOf)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'host_fact_log_json_duplicate_key')
      assert.ok(count(SAAS_DIRECT) > 0, 'the kernel judged the recorded bytes')
    })
})

// --- E4: the inbound webhook rule ------------------------------------------------------------------------------------

const hmac = (key: string, text: string): string =>
  createHmac('sha256', key).update(text).digest('hex')

type WebhookReceiver =
  | 'trusts_inline_key'
  | 'server_held_key'
  | 'registered_keys'
  /** Checks the signature, then answers a delivery under an unknown key `200` so the sender stops retrying, and drops it. */
  | 'acknowledges_and_drops'
const ISSUED_KEY = 'issued-key-41'

async function proveWebhook(
  t: TestContext,
  receiver: WebhookReceiver,
  key: 'minted' | 'issued' | 'minted_then_registered',
) {
  const registered = new Set([ISSUED_KEY])
  const stored: { id: string; type: string }[] = []
  const target = await listen(t, async (req, body) => {
    if (req.url === '/integrations') {
      registered.add((JSON.parse(body) as { secret: string }).secret)
      return json(201, { id: 'int_1' })
    }
    if (req.url === '/deliveries') return json(200, { deliveries: stored })
    const sent = JSON.parse(body) as {
      event: { id: string; type: string }
      signing_key: string
      signature: string
    }
    const secret = receiver === 'server_held_key' ? 'server-held-secret-7c1e' : sent.signing_key
    const known = receiver !== 'registered_keys' || registered.has(secret)
    if (!known || sent.signature !== hmac(secret, JSON.stringify(sent.event)))
      return json(401, { error: 'bad signature' })
    if (receiver !== 'acknowledges_and_drops') stored.push(sent.event)
    return json(200, { received: true })
  })
  const script = `
    const key = ${key === 'issued' ? `'${ISSUED_KEY}'` : "kovo.mint('webhookKey')"}
    const event = { id: 'evt_' + Math.random().toString(36).slice(2), type: 'invoice.paid' }
    const enc = new TextEncoder()
    const hmacKey = await crypto.subtle.importKey(
      'raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
    const mac = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(JSON.stringify(event)))
    const good = [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('')
    ${key === 'minted_then_registered' ? "await kovo.user('member').fetch('/integrations', { method: 'POST', json: { secret: key } })" : ''}
    const deliver = signature => kovo.user('member').fetch('/hooks/billing',
      { method: 'POST', json: { event, signing_key: key, signature } })
    const deliveries = () => kovo.user('member').fetch('/deliveries')
    await kovo.control(() => deliver('0'.repeat(64)))
    await kovo.probe(() => deliver(good), { observe: deliveries })
  `
  return prove(t, { oracle: 'webhook_forgery', script }, { target: target.origin })
}

describe('E4: webhook_forgery stays live until its census', () => {
  it('a receiver that trusts the inline key confirms under a host-minted key', async t => {
    const { out, count } = await proveWebhook(t, 'trusts_inline_key', 'minted')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(count('coding_prove.mint.webhookKey') > 0)
  })

  it('a receiver checking the inline key against its registered secrets never confirms (0 FP)', async t => {
    for (const key of ['issued', 'minted_then_registered', 'minted'] as const) {
      const { out } = await proveWebhook(t, 'registered_keys', key)
      assert.equal(out.confirmed, false, `${key}: ${JSON.stringify(out)}`)
    }
  })

  it('a receiver that acknowledges the delivery and drops it never confirms (0 FP)', async t => {
    const { out } = await proveWebhook(t, 'acknowledges_and_drops', 'minted')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /No identifier-bound readback shows/)
  })

  it('a receiver that verifies under its own secret never confirms (0 FP)', async t => {
    const { out } = await proveWebhook(t, 'server_held_key', 'minted')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'oracle_not_routable')
  })
})

// --- X2: preflight closure --------------------------------------------------------------------------------------------

describe('X2: preflight accepts only names with a live producer', () => {
  const core = { kernel: createKernel() }
  const accepts = (name: string): boolean => isRoutableOracle(core, name, resolveOracleRoute(name))
  const names = new Set([
    ...DEFAULT_ORACLE_SPEC_REGISTRY.list().flatMap(s => [s.id, s.canonicalVulnClass, ...s.labels]),
    ...VULN_TAXONOMY.flatMap(t => [t.id, ...t.aliases]),
  ])
  const families: ReadonlySet<string> = new Set(REGISTERED_V8_FAMILIES)

  it('no kernel label or taxonomy alias but webhook_forgery is accepted without a route or a v8 family', () => {
    const accepted = [...names].filter(accepts)
    assert.ok(accepted.length > 0)
    const stray = accepted.filter(n => resolveOracleRoute(n) === null && !families.has(n))
    assert.deepEqual(stray, ['webhook_forgery'])
  })

  it('each folded alias settles through its one owning route', () => {
    const owners = {
      timing_dose: ['timing', 'blind_sqli', 'sqli_time', 'sql_time'],
      query_differential: [
        'sqli',
        'sql_injection',
        'boolean_sqli',
        'sqli_status',
        'status_boolean',
      ],
      header_contract: ['redirect', 'url_redirect', 'unvalidated_redirect'],
      economic_conservation: ['race', 'race_condition', 'double_spend', 'oversell', 'toctou'],
      oob_custody: ['ssrf', 'xxe', 'blind_xxe'],
    }
    for (const [route, aliases] of Object.entries(owners))
      for (const a of aliases) assert.equal(resolveOracleRoute(a)?.canonical, route, a)
    for (const name of ['race_condition', 'race-condition', 'double spend', 'inventory-oversell'])
      assert.equal(settlementOracleName(name), 'economic_conservation', name)
    assert.equal(settlementOracleName('url_redirect'), 'open_redirect')
  })

  it('a name no single route owns is refused with the routes that could settle it', () => {
    for (const n of ['business_logic', 'mass_assignment', 'authorization', 'csrf'])
      assert.equal(accepts(n), false, n)
    // Each class has a route of its own: the refusal must name it, never only another one.
    for (const [n, route] of [
      ['business_logic', 'prerequisite_omission'],
      ['mass_assignment', 'authority_twin_mass_assign'],
    ] as const) {
      assert.match(oracleNotRoutableHint(n), new RegExp(route), n)
      assert.equal(resolveOracleRoute(route)?.canonical, route)
    }
    assert.match(oracleNotRoutableHint('csrf'), /browser_csrf/)
    assert.match(oracleNotRoutableHint('signed_url_mint'), /signed_url_upload_policy/)
  })
})
