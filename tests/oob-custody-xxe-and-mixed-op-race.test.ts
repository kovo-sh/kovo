/**
 * Rung-1 (<5s, $0, no LLM / Docker) paired matrix for two kernel oracles wired through the real prove host
 * (`createSeamScanRuntime` -> `CodingProveHost` -> untouched kernel) against 127.0.0.1 fixtures:
 *   (a) `oob_custody` `xxe` / `blind_oob` modes: `--prove xxe` / `--prove blind_oob` route to `oob_custody` and settle
 *       under their own kernel class through a REAL `CanaryBroker`; the vulnerable target confirms, the clean twin
 *       (never resolves the host-minted canary) rejects (0 FP);
 *   (b) `protocol_state` `mixed_op_race`: the route resolves, a role-tagged round (overlapping run + A->B / B->A
 *       serial controls, each on its own fresh state; the registry's own `twins` example runs in
 *       `concurrency-workflow-twins-loopback.test.ts`) confirms on a check-then-act wallet and rejects on its
 *       atomic clean twin; `count_exceeds_serial` confirms / rejects the same way; missing serial controls or an arm
 *       without its own canary fail closed with a host gap.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** Test-only 1s OOB drain window: loopback callbacks land in ms; the silent clean twins wait the drain out. */
const oobDrainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(1_000)

type Variant = 'vuln' | 'clean'

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))
const send = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const readBody = (req: IncomingMessage): Promise<string> =>
  new Promise(resolve => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => resolve(raw))
  })

/** Server-side fetch of `url` (the vulnerable variant); a few ms of work keeps the callback past the probe start. */
async function serverFetch(url: string): Promise<string> {
  await sleep(5)
  return (await fetch(url, { signal: AbortSignal.timeout(2_000) })).text()
}

/** Fixture external-entity resolver: the first SYSTEM literal of the document's DTD (test fixture only). */
const systemUrlOf = (xml: string): string | null => /SYSTEM\s+"([^"]+)"/.exec(xml)?.[1] ?? null

interface Wallet {
  balance: number
  ledger: { op: string; memo: string }[]
}
/** One wallet slot per variant listener (each listener owns its own state; no cross-variant sharing). */
interface WalletSlot {
  wallet: Wallet | null
}

/** Payout / transfer drain the whole balance: `vuln` checks, awaits, then acts; `clean` claims before awaiting. */
async function drain(
  variant: Variant,
  slot: WalletSlot,
  op: string,
  memo: string,
  res: ServerResponse,
): Promise<void> {
  const w = slot.wallet
  if (!w) return send(res, 404, { error: 'no_wallet' })
  const funded = w.balance > 0
  if (variant === 'clean' && funded) w.balance = 0
  await sleep(25)
  if (!funded) return send(res, 409, { error: 'insufficient_funds' })
  w.balance = 0
  w.ledger.push({ op, memo })
  return send(res, 200, { ok: true })
}

async function route(
  variant: Variant,
  slot: WalletSlot,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const raw = await readBody(req)
  const path = new URL(req.url ?? '/', 'http://loopback').pathname
  const json = (): Record<string, unknown> =>
    raw && req.headers['content-type']?.includes('json') ? JSON.parse(raw) : {}
  if (req.method === 'POST' && path === '/fixture-b/import') {
    const url = systemUrlOf(raw)
    const resolved = variant === 'vuln' && url ? await serverFetch(url) : ''
    return send(res, 200, { imported: true, r: resolved })
  }
  if (req.method === 'POST' && path === '/fixture-b/diagnostics') {
    const target = String(json()['target'] ?? '')
    const out = variant === 'vuln' && /^https?:\/\//.test(target) ? await serverFetch(target) : ''
    return send(res, 200, { checked: true, out })
  }
  if (req.method === 'POST' && path === '/fixture-a/wallet/reset') {
    slot.wallet = { balance: 100, ledger: [] }
    return send(res, 201, { balance: 100 })
  }
  if (req.method === 'POST' && /^\/fixture-a\/wallet\/(payout|transfer)$/.test(path))
    return drain(variant, slot, path.split('/').at(-1)!, String(json()['memo'] ?? ''), res)
  if (req.method === 'GET' && path === '/fixture-a/wallet/ledger') {
    const w = slot.wallet
    return w ? send(res, 200, { balance: w.balance, entries: w.ledger }) : send(res, 404, {})
  }
  return send(res, 404, { error: 'nf' })
}

const PERSONAS = {
  member: {
    tenant: 't1',
    role: 'member',
    privilege: 'member',
    headers: { authorization: 'Bearer member-token-1' },
  },
} as const

let broker: CanaryBroker
/** Separate vulnerable / clean-twin listeners, so independent proofs against either variant can overlap. */
const targets = new Map<Variant, { readonly server: Server; readonly origin: string }>()

async function listen(variant: Variant): Promise<void> {
  const slot: WalletSlot = { wallet: null }
  const server = createServer((req, res) => {
    route(variant, slot, req, res).catch(err => {
      if (!res.headersSent) send(res, 500, { error: String(err) })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  targets.set(variant, {
    server,
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
  })
}

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  await Promise.all([listen('vuln'), listen('clean')])
})

after(async () => {
  oobDrainWindow[Symbol.dispose]()
  for (const { server } of targets.values()) {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  await broker.stopListener()
  broker.closeOob()
})

async function prove(
  input: { oracle: string; mode?: string; script: string; args?: Record<string, unknown> },
  v: Variant,
): Promise<ProofScriptOutcome> {
  const target = targets.get(v)
  assert.ok(target, `${v} listener started`)
  const rt = await createSeamScanRuntime({
    target: target.origin,
    personas: PERSONAS,
    canaryBroker: broker,
  })
  try {
    return await rt.kernel.runProofScript(input)
  } finally {
    await rt.dispose()
  }
}

const modeOf = (route: string, mode: string) => {
  const m = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === route)?.modes.find(
    x => x.mode === mode,
  )
  assert.ok(m, `${route}/${mode} mode row registered`)
  return m
}
const why = (o: ProofScriptOutcome): string => `${o.reasonCode}: ${o.hint ?? ''}`

describe('routing: xxe / blind_oob -> oob_custody, mixed_op_race -> protocol_state', () => {
  it('each name resolves to its route and names a registered mode contract', () => {
    for (const [name, route] of [
      ['xxe', 'oob_custody'],
      ['blind_oob', 'oob_custody'],
      ['mixed_op_race', 'protocol_state'],
    ] as const) {
      assert.equal(resolveOracleRoute(name)?.canonical, route, name)
      assert.equal(modeOf(route, name).mode, name)
    }
    assert.deepEqual(modeOf('oob_custody', 'xxe').requiredMints, ['oobCanary'])
    assert.deepEqual(modeOf('protocol_state', 'mixed_op_race').requiredMints, ['mutationCanary'])
  })
})

// Each proof mints its own canary on its own runtime; the two 1 s clean-twin drains overlap.
describe(
  'oob_custody xxe / blind_oob settle through a real CanaryBroker (0 FP)',
  { concurrency: true },
  () => {
    // `--prove xxe` (the alias names the mode) and `--prove oob_custody --mode blind_oob` (explicit mode).
    for (const [mode, call] of [
      ['xxe', { oracle: 'xxe' }],
      ['blind_oob', { oracle: 'oob_custody', mode: 'blind_oob' }],
    ] as const) {
      const script = () => modeOf('oob_custody', mode).exampleScript
      it(`${mode}: the verbatim registry example confirms on the vulnerable target`, async () => {
        const out = await prove({ ...call, script: script() }, 'vuln')
        assert.equal(out.confirmed, true, why(out))
        const round = (out.receipt?.['round2'] ?? out.receipt?.['round1']) as Record<
          string,
          unknown
        >
        assert.equal(round['oracle'], call.oracle)
        assert.equal(
          (round['oobEventIds'] as string[]).length,
          1,
          'cites the host-recorded callback',
        )
      })
      it(`${mode}: the clean twin (canary never resolved) rejects`, async () => {
        const out = await prove({ ...call, script: script() }, 'clean')
        assert.equal(out.confirmed, false, 'clean twin must never confirm')
        // The clean XML parser answers the inert control's entity outside a served envelope, so the causal control
        // gate fails closed before the leaf (`control_twin_unserved`); the clean blind fetcher is silent.
        const silent = mode === 'xxe' ? 'control_twin_unserved' : 'oob_no_connection_hit'
        assert.equal(out.reasonCode, silent, why(out))
      })
    }
  },
)

/** A race of `ops` on a fresh wallet per twin: the host runs the serial order(s), then the released burst. */
const mixedRace = (
  ops: readonly string[],
  params: string,
  memo = "kovo.mint('mutationCanary')",
): string => `
  const [a] = kovo.personas
  const send = (op, nonce) => kovo.user(a.id).fetch('/fixture-a/wallet/' + op, { method: 'POST', json: { nonce, memo: ${memo} } })
  await kovo.setup(async () => {
    const nonce = kovo.mint('mutationCanary')
    await kovo.user(a.id).fetch('/fixture-a/wallet/reset', { method: 'POST', json: { nonce } })
    return nonce
  })
  await kovo.probe(nonce => kovo.sync([${ops.map(op => `() => send('${op}', nonce)`).join(', ')}]), {
    observe: () => kovo.user(a.id).fetch('/fixture-a/wallet/ledger'),
    params: ${params},
  })`
const COUNT = "{ invariant: 'count_exceeds_serial', allowedLimit: 1 }"
const COUNT_SCRIPT = mixedRace(['payout', 'payout'], COUNT)
const EXCLUSIVE = "{ invariant: 'mutually_exclusive_ops' }"
const EXCLUSIVE_SCRIPT = mixedRace(['payout', 'transfer'], EXCLUSIVE)

describe('protocol_state mixed_op_race: host arm shaping feeds the untouched kernel (0 FP)', () => {
  it('mutually_exclusive_ops: a kovo.sync probe of two operations confirms on the check-then-act wallet', async () => {
    const out = await prove({ oracle: 'mixed_op_race', script: EXCLUSIVE_SCRIPT }, 'vuln')
    assert.equal(out.confirmed, true, why(out))
  })

  it('mutually_exclusive_ops: the atomic clean twin rejects', async () => {
    const call = { oracle: 'protocol_state', mode: 'mixed_op_race', script: EXCLUSIVE_SCRIPT }
    const out = await prove(call, 'clean')
    assert.equal(out.confirmed, false, 'clean twin must never confirm')
    assert.match(out.reasonCode ?? '', /mixed_op_race.*parallel_effect_unattested/, why(out))
  })

  it('count_exceeds_serial: confirms on the racy wallet, its clean twin rejects', async () => {
    const vuln = await prove({ oracle: 'mixed_op_race', script: COUNT_SCRIPT }, 'vuln')
    assert.equal(vuln.confirmed, true, why(vuln))
    const clean = await prove({ oracle: 'mixed_op_race', script: COUNT_SCRIPT }, 'clean')
    assert.equal(clean.confirmed, false, 'clean twin must never confirm')
    assert.match(clean.reasonCode ?? '', /mixed_op_race.*parallel_within_limit/, why(clean))
  })

  it('missing serial controls, an arm without its own canary, or no limit fail closed', async () => {
    // A bare barrier outside the probe leaves the host no thunk to replay one by one: no serial control exists.
    const noSerial = `
      const [a] = kovo.personas
      const send = op => kovo.user(a.id).fetch('/fixture-a/wallet/' + op, { method: 'POST', json: { memo: kovo.mint('mutationCanary') } })
      await kovo.control('freshState', () => kovo.user(a.id).fetch('/fixture-a/wallet/reset',
        { method: 'POST', json: { nonce: kovo.mint('mutationCanary') } }))
      await kovo.sync([() => send('payout'), () => send('transfer')])
      await kovo.control('afterRead', () => kovo.user(a.id).fetch('/fixture-a/wallet/ledger'))`
    const args = { invariant: 'mutually_exclusive_ops' }
    const a = await prove({ oracle: 'mixed_op_race', script: noSerial, args }, 'vuln')
    assert.equal(a.confirmed, false)
    assert.match(a.reasonCode ?? '', /race_burst_missing/, why(a))
    const bare = mixedRace(['payout', 'payout'], COUNT, "'m'")
    const b = await prove({ oracle: 'mixed_op_race', script: bare }, 'vuln')
    assert.equal(b.confirmed, false)
    assert.match(b.reasonCode ?? '', /missing_protocol_state_custody/, why(b))
    // The twins' own shape names the invariant (`count_exceeds_serial`), never the limit it is judged at.
    const noLimit = mixedRace(['payout', 'payout'], '{}')
    const c = await prove({ oracle: 'mixed_op_race', script: noLimit }, 'vuln')
    assert.equal(c.confirmed, false)
    assert.match(c.reasonCode ?? '', /mixed_op_race_invalid_limit/, why(c))
  })
})
