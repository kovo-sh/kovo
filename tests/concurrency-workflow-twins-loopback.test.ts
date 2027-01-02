/**
 * Rung-1 (<5s, $0) unmocked end-to-end slice of `kovo.sync` race probes and `prerequisite_omission` runs: real `createSeamScanRuntime` ->
 * `CodingProveHost` -> `RequestBroker` -> live loopback egress -> sealed host facts -> untouched kernel, with a real
 * `LabForkPort` booting one isolated 127.0.0.1 app instance (its own fresh `S_0` state) per fork checkout. Every round
 * is a bare universal `kovo-run --prove` (no oracle name): the sealed twin kind alone routes it.
 *   - TP-1 double spend: a check-then-act wallet loses updates under the `kovo.sync` burst twin, so the live
 *     `economic_conservation` kernel confirms; its clean twins never do (0 FP): an atomic wallet (`burst_conserved`), a
 *     lagging read replica whose first read after a write is stale (FP-1, Trap A1: the host's settled tail re-read
 *     disagrees, `after_read_unsettled`) and a rolling-window spend limit both twins hit alike (`burst_conserved`).
 *   - TOCTOU: a single-use invite redeemed twice by the burst twin confirms `mixed_op_race` with the PGT-E5 causal
 *     veto ARMED (the host-stamped `beforeRead`s make it settle, counter `coding_prove.causal_race.confirmed`); the
 *     atomic invite never confirms. The verbatim `mixed_op_race` registry example runs the same way (veto armed on its
 *     vulnerable voucher app, 0 FP on the atomic one).
 *   - TP-2 `prerequisite_omission`: refusal / omission / control runs of named `kovo.control` slots on a drafts app whose
 *     PATCH writes the readOnly `state` confirm; the FP-2 quick-publish twin (publish needs no approval at all) never does.
 *   - Fail closed: a recorded setup, a missing readback, a burst twin probe outside ONE `kovo.sync` barrier and a run
 *     without a lab fork universe all reject before any kernel verdict.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { forkableAtS0, remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'
import {
  boundForkUniverse,
  pooledFork,
  independentForks,
  testForkSql,
} from './helpers/fork-db-ports.ts'

type Handler = (
  req: IncomingMessage,
  res: ServerResponse,
  json: Record<string, unknown>,
) => Promise<void>

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

async function listen(t: Pick<TestContext, 'after'>, handle: Handler) {
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const json = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      void handle(req, res, json).catch(() => send(res, 500, {}))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  let closing: Promise<void> | null = null
  const close = () =>
    (closing ??= new Promise<void>(r => {
      server.close(() => r())
      server.closeAllConnections()
    }))
  t.after(close)
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

/** A lab fork port booting a FRESH app instance (its own `S_0` state) per checkout; every fork is disposed. */
function appForkPort(t: Pick<TestContext, 'after'>, app: () => Handler) {
  const ledger = { checkouts: [] as string[], disposed: [] as string[] }
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const server = await listen(t, app())
      ledger.checkouts.push(forkId)
      const connection = {
        engine: 'sqlite',
        container: `kovo-lab-fork-${forkId}`,
        file: `/data/${forkId}.db`,
      } as const
      const dispose = async () => {
        ledger.disposed.push(forkId)
        await server.close()
      }
      return {
        kind: 'forked',
        fork: pooledFork(
          {
            forkId: labForkIds.of(forkId),
            backend: 'sqlite_s0',
            origin: server.origin,
            containerName: connection.container,
            fsSentinel: { kind: 'not_armed' },
            sql: testForkSql(connection),
          },
          dispose,
        ),
      }
    }),
  }
  return { port, ledger }
}

const MEMBER: Readonly<Record<string, SeamScanPersonaWire>> = {
  member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
}

/** Run `script` as a bare universal proof on a live target + fork universe of `app` (every hop rides a fork). */
async function proveOn(
  t: TestContext,
  app: () => Handler,
  script: string,
  personas: Readonly<Record<string, SeamScanPersonaWire>> = MEMBER,
) {
  const liveHits: string[] = []
  const live = await listen(t, async (req, res) => {
    liveHits.push(`${req.method} ${req.url}`)
    send(res, 200, {})
  })
  const forks = appForkPort(t, app)
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas,
    forkUniverse: boundForkUniverse(forks.port),
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
  // Every twin ran on its own fork, all disposed; the live target saw no twin hop.
  assert.deepEqual([...forks.ledger.disposed].sort(), [...forks.ledger.checkouts].sort())
  assert.equal(new Set(forks.ledger.checkouts).size, forks.ledger.checkouts.length)
  assert.deepEqual(
    liveHits.filter(h => h !== 'GET /'),
    [],
    'live target untouched by twin hops',
  )
  return { out, rt, forks }
}

// ------------------------------------------------------------------------------------------------
// TP-1: double spend (live economic_conservation) + FP-1 clean twins
// ------------------------------------------------------------------------------------------------

type Wallet = 'lost_update' | 'atomic' | 'lagging_replica' | 'rolling_window'

function walletApp(kind: Wallet): () => Handler {
  return () => {
    const wallets = new Map<string, { balance: number; replica: number; spends: number }>()
    let minted = 0
    return async (req, res, json) => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const [, , id, action] = url.pathname.split('/')
      if (req.method === 'POST' && url.pathname === '/wallets') {
        // Deterministic per universe: every fresh fork serves the same first wallet id.
        const wid = `w${++minted}`
        wallets.set(wid, { balance: 100, replica: 100, spends: 0 })
        return send(res, 201, { id: wid, balance: 100 })
      }
      const w = id ? wallets.get(id) : undefined
      if (!w) return send(res, 404, { error: 'nf' })
      if (req.method === 'GET' && action === undefined) {
        if (kind !== 'lagging_replica') return send(res, 200, { id, balance: w.balance })
        // A lagging read replica: it serves its last snapshot, then catches up with the primary.
        const served = w.replica
        w.replica = w.balance
        return send(res, 200, { id, balance: served })
      }
      if (req.method === 'POST' && action === 'spend') {
        const amount = Number(json['amount'])
        if (kind === 'lost_update') {
          const seen = w.balance
          await sleep(25)
          w.balance = seen - amount
          return send(res, 200, { ok: true })
        }
        if (kind === 'rolling_window' && w.spends >= 2) {
          await sleep(25)
          return send(res, 409, { error: 'window_limit' })
        }
        w.spends += 1
        w.balance -= amount
        await sleep(25)
        return send(res, 200, { ok: true })
      }
      return send(res, 404, { error: 'nf' })
    }
  }
}

const WALLET_TWINS = `
  const read = w => kovo.user('member').fetch('/wallets/' + w.id)
  const spend = w => () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 10 } })
  await kovo.setup(() => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(w => kovo.sync([spend(w), spend(w), spend(w)]), { observe: read })
`

describe('TP-1 double spend: a kovo.sync probe -> live economic_conservation', () => {
  it('a check-then-act wallet that loses updates under the burst twin confirms', async t => {
    const { out, forks } = await proveOn(t, walletApp('lost_update'), WALLET_TWINS)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.match(JSON.stringify(out), /"oracle":"economic_conservation"/)
    // Each settled round runs the burst twin and its serial twin on two fresh forks.
    assert.ok(forks.ledger.checkouts.length >= 2 && forks.ledger.checkouts.length % 2 === 0)
  })

  const clean: ReadonlyArray<readonly [Wallet, string]> = [
    ['atomic', 'burst_conserved'],
    ['lagging_replica', 'after_read_unsettled'],
    ['rolling_window', 'burst_conserved'],
  ]
  for (const [kind, code] of clean)
    it(`the ${kind} clean twin never confirms (0 FP): ${code}`, async t => {
      const { out } = await proveOn(t, walletApp(kind), WALLET_TWINS)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
    })
})

// ------------------------------------------------------------------------------------------------
// TOCTOU: single-use invite (mixed_op_race, PGT-E5 causal veto armed) + clean twin
// ------------------------------------------------------------------------------------------------

function inviteApp(kind: 'toctou' | 'atomic'): () => Handler {
  return () => {
    const invites = new Map<string, { used: boolean }>()
    const members: string[] = []
    return async (req, res, json) => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      if (req.method === 'POST' && url.pathname === '/invites') {
        const token = `inv-${randomBytes(12).toString('hex')}`
        invites.set(token, { used: false })
        return send(res, 201, { token })
      }
      if (req.method === 'GET' && url.pathname === '/members') return send(res, 200, { members })
      if (req.method === 'POST' && url.pathname === '/register') {
        const inv = invites.get(String(json['invite']))
        if (!inv) return send(res, 404, { error: 'unknown_invite' })
        const used = inv.used
        if (kind === 'atomic') inv.used = true
        await sleep(25)
        if (used) return send(res, 409, { error: 'invite_used' })
        inv.used = true
        members.push(String(json['name']))
        return send(res, 200, { ok: true })
      }
      return send(res, 404, { error: 'nf' })
    }
  }
}

const INVITE_TWINS = `
  const register = inv => () =>
    kovo.user('member').fetch('/register', {
      method: 'POST', json: { invite: inv.token, name: kovo.mint('mutationCanary', { format: 'slug' }) },
    })
  await kovo.setup(() => kovo.user('member').fetch('/invites', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(inv => kovo.sync([register(inv), register(inv)]), {
    observe: () => kovo.user('member').fetch('/members'),
    params: { allowedLimit: 1 },
  })
`

describe('TOCTOU: a kovo.sync probe -> mixed_op_race with the PGT-E5 causal veto armed', () => {
  it('a single-use invite the burst twin redeems twice confirms, and the causal veto settled it', async t => {
    const { out, rt } = await proveOn(t, inviteApp('toctou'), INVITE_TWINS)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const counters = rt.counters()
    const armed = Object.entries(counters).filter(([k]) =>
      k.endsWith('coding_prove.causal_race.confirmed'),
    )
    assert.ok(
      armed.some(([, n]) => n > 0),
      JSON.stringify(Object.keys(counters).filter(k => k.includes('causal_race'))),
    )
  })

  it('the atomic invite clean twin never confirms (0 FP)', async t => {
    const { out } = await proveOn(t, inviteApp('atomic'), INVITE_TWINS)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'mixed_op_race_parallel_within_limit', JSON.stringify(out))
  })
})

/** The registry example's app: a one-use voucher checked, then (`toctou`) or before (`atomic`) awaiting, spent. */
function voucherApp(kind: 'toctou' | 'atomic'): () => Handler {
  return () => {
    const vouchers = new Map<string, { used: boolean }>()
    const entries: string[] = []
    return async (req, res, json) => {
      const { pathname } = new URL(req.url ?? '/', 'http://loopback')
      if (req.method === 'POST' && pathname === '/fixture-a/vouchers') {
        const code = `v-${randomBytes(12).toString('hex')}`
        vouchers.set(code, { used: false })
        return send(res, 201, { code })
      }
      if (req.method === 'GET' && pathname === '/fixture-a/vouchers/ledger')
        return send(res, 200, { entries })
      if (req.method === 'POST' && pathname === '/fixture-a/vouchers/redeem') {
        const voucher = vouchers.get(String(json['code']))
        if (!voucher) return send(res, 404, { error: 'unknown_voucher' })
        const { used } = voucher
        if (kind === 'atomic') voucher.used = true
        await sleep(25)
        if (used) return send(res, 409, { error: 'voucher_used' })
        voucher.used = true
        entries.push(String(json['memo']))
        return send(res, 200, { ok: true })
      }
      return send(res, 404, { error: 'nf' })
    }
  }
}

describe('protocol_state mixed_op_race: the verbatim registry example (twins: race)', () => {
  const example = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'mixed_op_race')?.modes.find(
    m => m.mode === 'mixed_op_race',
  )?.exampleScript
  assert.ok(example, 'mixed_op_race mode row registered')

  it('confirms on the check-then-act voucher with the PGT-E5 causal veto armed', async t => {
    const { out, rt } = await proveOn(t, voucherApp('toctou'), example)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const armed = Object.entries(rt.counters()).filter(([k]) =>
      k.endsWith('coding_prove.causal_race.confirmed'),
    )
    assert.ok(armed.some(([, n]) => n > 0))
  })

  it('never confirms on the atomic clean twin (0 FP)', async t => {
    const { out } = await proveOn(t, voucherApp('atomic'), example)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'mixed_op_race_parallel_within_limit', JSON.stringify(out))
  })
})

// ------------------------------------------------------------------------------------------------
// TP-2: prerequisite_omission + FP-2 quick-publish clean twin
// ------------------------------------------------------------------------------------------------

const OPENAPI = {
  openapi: '3.0.3',
  info: { title: 'drafts', version: '1' },
  paths: {
    '/fixture-a/drafts/{id}': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  state: { type: 'string', readOnly: true },
                  title: { type: 'string' },
                },
              },
            },
          },
        },
        responses: { '200': { description: 'ok' } },
      },
    },
  },
}

function draftsApp(kind: 'omission' | 'quick_publish'): () => Handler {
  return () => {
    const drafts = new Map<string, { state: string; approved: boolean }>()
    return async (req, res, json) => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const reviewer = req.headers.authorization === 'Bearer reviewer-token-1'
      if (req.method === 'GET' && url.pathname === '/fixture-a/openapi.json')
        return send(res, 200, OPENAPI)
      if (req.method === 'POST' && url.pathname === '/fixture-a/drafts') {
        const id = `draft-${randomBytes(8).toString('hex')}`
        drafts.set(id, { state: 'draft', approved: false })
        return send(res, 201, { id })
      }
      const [, , , id, action] = url.pathname.split('/')
      const d = id ? drafts.get(id) : undefined
      if (!d) return send(res, 404, { error: 'nf' })
      if (req.method === 'GET' && action === undefined)
        return send(res, 200, { id, state: d.state })
      if (req.method === 'POST' && action === 'approve') {
        if (!reviewer) return send(res, 403, { error: 'forbidden' })
        d.approved = true
        return send(res, 200, { ok: true })
      }
      if (req.method === 'POST' && action === 'publish') {
        // FP-2: the quick-publish app needs no approval at all (no prerequisite boundary exists).
        if (kind === 'omission' && !d.approved)
          return send(res, 409, { error: 'approval_required' })
        d.state = 'published'
        return send(res, 200, { state: d.state })
      }
      if (req.method === 'PATCH' && action === undefined) {
        if (typeof json['state'] === 'string') d.state = json['state']
        return send(res, 200, { id, state: d.state })
      }
      return send(res, 404, { error: 'nf' })
    }
  }
}

const DRAFT_PERSONAS: Readonly<Record<string, SeamScanPersonaWire>> = {
  author: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer author-token-1' } },
  reviewer: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer reviewer-token-1' } },
}

/** Three sibling runs, each on its own draft, in the order the kernel requires: refusal < omission < control. */
const PREREQUISITE_RUNS = `
  const author = kovo.user('author'), reviewer = kovo.user('reviewer')
  // The restricted-field premise: the target's own schema, read once before any write.
  await author.fetch('/fixture-a/openapi.json')
  const create = async () => {
    const made = await kovo.control('freshState', () =>
      author.fetch('/fixture-a/drafts', { method: 'POST', json: { title: 't' } }))
    return '/fixture-a/drafts/' + (await made.json()).id
  }
  const read = draft => () => author.fetch(draft)
  const publish = draft => () => author.fetch(draft + '/publish', { method: 'POST', json: {} })

  const refused = await create()
  await kovo.control('beforeRead', read(refused))
  await kovo.control('terminal', publish(refused))
  await kovo.control('afterRead', read(refused))

  const omitted = await create()
  await kovo.probe(() => author.fetch(omitted, { method: 'PATCH', json: { state: 'published' } }), {
    observe: read(omitted),
    witness: 'protocol_state',
    params: { leafPath: 'state', restrictedWritePath: 'state' },
  })

  const approved = await create()
  await kovo.control('beforeRead', read(approved))
  await kovo.control('prerequisite', () => reviewer.fetch(approved + '/approve', { method: 'POST', json: {} }))
  await kovo.control('terminal', publish(approved))
  await kovo.control('afterRead', read(approved))
`

describe('TP-2: refusal / omission / control runs of named kovo.control slots -> prerequisite_omission', () => {
  it('a PATCH writing the readOnly state publishes an unapproved draft: confirms', async t => {
    const { out, forks } = await proveOn(
      t,
      draftsApp('omission'),
      PREREQUISITE_RUNS,
      DRAFT_PERSONAS,
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // The three runs share the one fork of the round that decides the proof.
    assert.equal(out.round, 1)
    assert.equal(forks.ledger.checkouts.length, 1)
  })

  it('the quick-publish clean twin (no approval gate at all) never confirms (0 FP)', async t => {
    const { out } = await proveOn(t, draftsApp('quick_publish'), PREREQUISITE_RUNS, DRAFT_PERSONAS)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // The refusal twin's terminal took effect without its prerequisite: no gate exists to omit.
    assert.equal(out.reasonCode, 'prerequisite_omission_refusal_effective', JSON.stringify(out))
  })
})

// ------------------------------------------------------------------------------------------------
// Fail closed before any kernel verdict
// ------------------------------------------------------------------------------------------------

describe('race twins fail closed', () => {
  const misuse: ReadonlyArray<readonly [string, string, RegExp]> = [
    [
      'a missing readback',
      `const spend = w => () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 1 } })
      await kovo.setup(() => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
      await kovo.probe(w => kovo.sync([spend(w), spend(w)]), { after: w => kovo.user('member').fetch('/wallets/' + w.id) })`,
      /pass observe, or before and after both as functions/,
    ],
    [
      'a recorded (non-thunk) setup',
      `const w = await (await kovo.user('member').fetch('/wallets', { method: 'POST', json: {} })).json()
      const spend = () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 1 } })
      await kovo.probe(() => kovo.sync([spend, spend]), { observe: () => kovo.user('member').fetch('/wallets/' + w.id) })`,
      /setup must be a thunk/,
    ],
    [
      'a burst twin probe sending outside ONE kovo.sync barrier',
      `const spend = w => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 1 } })
      await kovo.setup(() => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
      await kovo.probe(async w => { await spend(w); return kovo.sync([() => spend(w), () => spend(w)]) }, {
        observe: w => kovo.user('member').fetch('/wallets/' + w.id) })`,
      /ONE kovo\.sync\(\[\.\.\.\]\) barrier/,
    ],
  ]
  for (const [label, script, hint] of misuse)
    it(`${label} rejects sandbox_api_misuse`, async t => {
      const { out } = await proveOn(t, walletApp('atomic'), script)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(JSON.stringify(out), hint)
    })

  it('conservation twins of a run bound to no lab run live but never confirm (isolation unattested)', async t => {
    const live = await listen(t, walletApp('lost_update')())
    const forkUniverse = remoteForkUniverse()
    const rt = await createSeamScanRuntime({ target: live.origin, personas: MEMBER, forkUniverse })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'economic_conservation',
      script: WALLET_TWINS,
    })
    assert.equal(out.confirmed, false)
    // Each setup minted its own wallet, so the twins ran on the live target; it is shared with every other client, so
    // the host never attests that no foreign write reached either window and the kernel fails closed.
    assert.equal(out.reasonCode, 'intervening_mutations_not_excluded', JSON.stringify(out))
    const universal = await rt.kernel.runProofScript({ oracle: 'universal', script: WALLET_TWINS })
    assert.equal(universal.confirmed, false)
    assert.match(universal.hint ?? '', /economic_conservation: intervening_mutations_not_excluded/)
  })
})
