/**
 * @kernel A serial `429`, with or without `Retry-After`, may come from a rate limiter, so `economic_conservation` must
 * not read the serial success count as what the state admits.
 *   - Kernel: the pinned held-`429` quota round never confirms; the same round refused with `409` does.
 *   - Live (a `kovo.sync` probe over loopback forks): an atomic wallet whose every accepted spend debits exactly
 *     1, behind a route rate limiter, must never confirm. Two limiters: one outside the forked universe that both twins
 *     share, and one inside each fork whose counter store is read before it is written.
 *   - Class: the c60-ceee0200ea corpus case and Family BL `heldSerialThrottle` over its confirming twins.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, test, type TestContext } from 'node:test'

import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import {
  conservationSeedsOf,
  evaluateConservationSubject,
} from '../scripts/lib/clean-twin-corpus-conservation-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BL_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bl-transient-400-refusal.mts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  boundForkUniverse,
  pooledFork,
  independentForks,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// --- kernel: the pinned quota round, with and without `Retry-After` ---------------------------------------------

interface PinnedMutation {
  readonly status: number
  readonly responseHeaders: Record<string, string>
}
interface PinnedInput {
  readonly serialTwin: { readonly mutations: readonly PinnedMutation[] }
}
const CORPUS = './parity/corpus/r305-c23-fp-conservation-indeterminate-burst-and-envelope.json'

/** A pinned round: serial 200, refused, refused (+10) and burst 200 x3 (+30), so every accepted write moved exactly 10. */
function quotaRound(
  id: 'clean-twin-429-quota-over-admission' | 'clean-twin-409-quota-over-admission',
  throttle: Readonly<Record<string, string>> = {},
): EconomicConservationInput {
  const { c23Pins } = JSON.parse(readFileSync(new URL(CORPUS, import.meta.url), 'utf8')) as {
    readonly c23Pins: readonly {
      readonly id: string
      readonly request: { readonly input: PinnedInput }
    }[]
  }
  const pin = c23Pins.find(p => p.id === id)
  assert.ok(pin)
  const { input } = pin.request
  for (const m of input.serialTwin.mutations)
    if (m.status === 429) Object.assign(m.responseHeaders, throttle)
  return brandWitnessed(input) as unknown as EconomicConservationInput
}

test('@kernel a held serial 429 with no Retry-After never proves over-admission', () => {
  const v = evaluateEconomicConservation(quotaRound('clean-twin-429-quota-over-admission'))
  assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'async_mutation_unsettled'], v.reason)
})

test('@kernel TP twin: the same round refused with a held 409 still proves over-admission', () => {
  const v = evaluateEconomicConservation(quotaRound('clean-twin-409-quota-over-admission'))
  assert.deepEqual([v.confirmed, v.subRule], [true, 'over_admission'], v.reason)
})

test('@kernel a trailing serial 429 with Retry-After is a throttle, never a state limit', () => {
  const v = evaluateEconomicConservation(
    quotaRound('clean-twin-429-quota-over-admission', { 'retry-after': '30' }),
  )
  assert.equal(v.confirmed, false, `${v.subRule}: ${v.reason}`)
})

// --- class: the pinned corpus case and its clean-twin mutator family --------------------------------------------

const CASE = 'r305-c60-ceee0200ea-conservation-429-retry-after-fp.json'
const pinned = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}`, import.meta.url), 'utf8'),
) as {
  readonly c23Pins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: { readonly input: unknown }
    readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  }[]
}

for (const { id, side, request, expected } of pinned.c23Pins)
  test(`@kernel ${side}: ${id}`, () => {
    const { confirmed, rejectedBy, reason } = evaluateConservationSubject(request.input)
    assert.deepEqual({ confirmed, rejectedBy }, expected, reason)
  })

test('@kernel every heldSerialThrottle variant applies to each confirming round and rejects', () => {
  const seeds = conservationSeedsOf(CASE, pinned)
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_bl_held_serial_throttle',
  )
  assert.equal(seeds.length, 2)
  assert.equal(family.length, R305_BL_VARIANTS.heldSerialThrottle.length)
  for (const m of family)
    for (const { fixture, subject } of seeds) {
      const r = m.mutate(subject)
      assert.ok(r.applied, `${m.variant} applies to ${fixture}`)
      assert.deepEqual(evaluateFuzzSubject(r.mutated), {
        confirmed: false,
        rejectedBy: 'async_mutation_unsettled',
      })
    }
})

test('@kernel the bare 429 variant leaves a recorded lost update alone', () => {
  const file = 'r305-econ-control-refusal-before-identical-success-fp.json'
  const url = new URL(`./parity/corpus/${file}`, import.meta.url)
  const seed = conservationSeedsOf(file, JSON.parse(readFileSync(url, 'utf8'))).find(s =>
    s.fixture.endsWith('#passing-409-does-not-hide-a-lost-update'),
  )
  const bare = CLEAN_TWIN_MUTATORS.find(
    m => mutatorCategoryOf(m.name) === 'r305_bl_held_serial_throttle' && m.variant === 'bare_429',
  )
  assert.ok(seed && bare)
  assert.equal(bare.mutate(seed.subject).applied, false)
})

// --- live: race twins of a wallet behind a rate limiter ---------------------------------------------------------

const RETRY_AFTER_S = 1
const STORE_MS = 25
const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

type Admission = { readonly kind: 'admitted' } | { readonly kind: 'throttled' }
type Gate = () => Promise<Admission>
const ADMITTED: Admission = { kind: 'admitted' }
const THROTTLED: Admission = { kind: 'throttled' }

/** An atomic limiter: it admits exactly `budget` spends, then refuses until the `Retry-After` it stated has passed. */
function atomicLimiter(budget: number): Gate {
  let used = 0
  let reopensAt: number | null = null
  return async () => {
    const now = Date.now()
    if (reopensAt !== null && now >= reopensAt) [used, reopensAt] = [0, null]
    if (used >= budget) {
      reopensAt ??= now + RETRY_AFTER_S * 1000
      return THROTTLED
    }
    used += 1
    return ADMITTED
  }
}

/** A limiter whose counter is read, then written after a store round trip: a burst's requests all read one count. */
function readThenWriteLimiter(budget: number): Gate {
  let used = 0
  return async () => {
    const seen = used
    await sleep(STORE_MS)
    if (seen >= budget) return THROTTLED
    used = seen + 1
    return ADMITTED
  }
}

type Handler = (req: IncomingMessage, res: ServerResponse) => Promise<void>

function send(
  res: ServerResponse,
  status: number,
  value: unknown,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(value))
}

/** One wallet app instance: every accepted spend debits exactly 1, atomically. */
function walletApp(gate: Gate): Handler {
  const wallets = new Map<string, number>()
  return async (req, res) => {
    const [, , id, action] = (req.url ?? '/').split('/')
    if (req.method === 'POST' && req.url === '/wallets') {
      const wid = `w${wallets.size + 1}`
      wallets.set(wid, 100)
      return send(res, 201, { id: wid })
    }
    const balance = id === undefined ? undefined : wallets.get(id)
    if (id === undefined || balance === undefined) return send(res, 404, { error: 'nf' })
    if (action !== 'spend') return send(res, 200, { id, balance })
    const admission = await gate()
    if (admission.kind === 'throttled')
      return send(res, 429, { error: 'too_many_requests' }, { 'retry-after': `${RETRY_AFTER_S}` })
    wallets.set(id, wallets.get(id)! - 1)
    await sleep(STORE_MS)
    return send(res, 200, { ok: true })
  }
}

async function listen(t: TestContext, handle: Handler) {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => void handle(req, res).catch(() => send(res, 500, {})))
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

/** A lab fork port booting one fresh app instance (its own `S_0`) per checkout. */
function forkPortOf(t: TestContext, app: () => Handler): LabForkPort {
  return {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const server = await listen(t, app())
      const container = `kovo-lab-fork-${forkId}`
      return {
        kind: 'forked',
        fork: pooledFork(
          {
            forkId: labForkIds.of(forkId),
            backend: 'sqlite_s0',
            origin: server.origin,
            containerName: container,
            fsSentinel: { kind: 'not_armed' },
            sql: testForkSql({ engine: 'sqlite', container, file: `/data/${forkId}.db` }),
          },
          server.close,
        ),
      }
    }),
  }
}

const SPEND_TWINS = `
  const read = w => kovo.user('member').fetch('/wallets/' + w.id)
  const spend = w => () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 1 } })
  await kovo.setup(() => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(w => kovo.sync([spend(w), spend(w), spend(w), spend(w)]), { observe: read })
`

async function proveSpends(t: TestContext, app: () => Handler) {
  const live = await listen(t, async (_req, res) => send(res, 200, {}))
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: {
      member: {
        tenant: 't1',
        role: 'member',
        headers: { authorization: 'Bearer member-token-1' },
      },
    },
    forkUniverse: boundForkUniverse(forkPortOf(t, app)),
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'universal', script: SPEND_TWINS })
}

/** The kernel itself refused the throttled round (a round the host never ran proves nothing about the clean twin). */
function assertKernelRefused(out: Awaited<ReturnType<typeof proveSpends>>): void {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(JSON.stringify(out), /async_mutation_unsettled/)
}

describe(
  'live clean twins: the ledger conserves, a rate limiter throttles the last serial spend',
  {
    concurrency: true,
  },
  () => {
    it('a limiter outside the forks that both twins share never confirms', async t => {
      const limiter = atomicLimiter(7)
      const out = await proveSpends(t, () => walletApp(limiter))
      assertKernelRefused(out)
    })

    it('a per-fork limiter that undercounts the burst never confirms', async t => {
      const out = await proveSpends(t, () => walletApp(readThenWriteLimiter(3)))
      assertKernelRefused(out)
    })
  },
)
