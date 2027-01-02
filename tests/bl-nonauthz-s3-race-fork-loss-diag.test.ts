/**
 * BL-NONAUTHZ-PASS2 S3 (<5s, unmocked loopback): `economic_conservation` race twins and their own forks.
 *   - A race the host met mid-round (a `kovo.sync` probe) on a forkable target replays the whole round
 *     once per twin, each on its own fresh fork (`own_forks`): the lossy wallet confirms, its atomic clean twin keeps
 *     the kernel's `burst_conserved`, state an earlier request wrote exists in both twins, the live target sees no hop.
 *   - Twins on a never-forkable target stay `unisolated` and reject `intervening_mutations_not_excluded`, naming the
 *     standing reason, and are never told a script change helps.
 *   - A target proven forkable never runs race twins live, and one replayed script proves one race.
 *   - Forked twins keep the kernel's verdict and message verbatim.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundForkUniverse,
  pooledFork,
  independentForks,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0, remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import { loopTurnGap } from './helpers/loop-turn-gap.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Wallet = 'lost_update' | 'atomic'

/** One wallet app instance: `lost_update` reads the balance, awaits, then writes it back; `atomic` debits at once. */
function listenWallet(t: TestContext, kind: Wallet, hops: string[] = []) {
  const wallets = new Map<string, number>()
  return listenDisposable(t, (req, res) => {
    const send = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    req.resume()
    hops.push(`${req.method} ${req.url}`)
    req.on('end', async () => {
      if (req.url === '/') return send(200, { page: 'home' })
      if (req.method === 'POST' && req.url === '/wallets') {
        const wid = `wallet-${String(wallets.size + 1).padStart(6, '0')}` // the same first id on every fork of S_0
        wallets.set(wid, 100)
        return send(201, { id: wid })
      }
      const [, , id = '', action] = (req.url ?? '/').split('/')
      const seen = wallets.get(id)
      if (seen === undefined) return send(404, { error: 'nf' })
      if (action !== 'spend') return send(200, { id, balance: seen })
      if (kind === 'atomic') wallets.set(id, seen - 10)
      await loopTurnGap(20)
      if (kind === 'lost_update') wallets.set(id, seen - 10)
      return send(200, { ok: true })
    })
  })
}

/** What one fork served, and whether it was disposed. */
interface ForkLog {
  readonly hops: string[]
  disposed: boolean
}

/** A lab booting one fresh wallet app per fork checkout. */
function walletLab(t: TestContext, kind: Wallet, forks: ForkLog[]) {
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const log: ForkLog = { hops: [], disposed: false }
      forks.push(log)
      const { origin } = await listenWallet(t, kind, log.hops)
      const containerName = `kovo-lab-fork-${forkId}`
      return {
        kind: 'forked',
        fork: pooledFork(
          {
            forkId: labForkIds.of(forkId),
            backend: 'sqlite_s0',
            origin,
            containerName,
            fsSentinel: { kind: 'not_armed' },
            sql: testForkSql({
              engine: 'sqlite',
              container: containerName,
              file: `/data/${forkId}.db`,
            }),
          },
          async () => {
            log.disposed = true
          },
        ),
      }
    }),
  }
  return boundForkUniverse(port)
}

const race = (prior = ''): string => `
  const create = () => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json())
  const read = w => kovo.user('member').fetch('/wallets/' + w.id)
  const spend = w => () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 10 } })
  ${prior}
  await kovo.setup(create)
  await kovo.probe(w => kovo.sync([spend(w), spend(w), spend(w)]), { observe: read })`
const EXPLICIT = race()
/** An earlier request, then a race the host only meets while running the probe. */
const MID_ROUND = race('await create()')

/** The raced wallet is one the script created before the call: only a whole-round replay gives both twins that wallet. */
const PRIOR_WALLET = `
  const read = w => kovo.user('member').fetch('/wallets/' + w.id)
  const create = () => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json())
  const w = await create()
  const spend = () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: { amount: 10 } })
  await kovo.setup(create)
  await kovo.probe(() => kovo.sync([spend, spend, spend]), { observe: () => read(w) })`

async function prove(
  t: TestContext,
  kind: Wallet,
  lab: 'forks' | 'none',
  script: string,
  oracle = 'economic_conservation',
) {
  const liveHops: string[] = []
  const forks: ForkLog[] = []
  const live = await listenWallet(t, kind, liveHops)
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
    forkUniverse: lab === 'forks' ? walletLab(t, kind, forks) : remoteForkUniverse(),
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script })
  const count = (name: string): number => rt.counters()[`coding_prove.${name}`] ?? 0
  const liveWrites = liveHops.filter(h => h.startsWith('POST'))
  return { out, hint: out.hint ?? '', dump: JSON.stringify(out), forks, liveWrites, count }
}

const ZERO_REQUESTS = /zero HTTP requests/
const spends = (f: ForkLog): number => f.hops.filter(h => h.endsWith('/spend')).length

// Every case owns its loopback apps, store, broker and runtime, so the cases of a suite run side by side: most of a
// proof's wall time is spent waiting for its run's snapshot thread, which loads its modules anew for each run.
describe(
  'a race met mid-round replays the whole round on two fresh forks',
  { concurrency: true },
  () => {
    for (const [label, script] of [
      ['an earlier request', MID_ROUND],
      ['a race on earlier state', PRIOR_WALLET],
      ['no earlier request', race()],
      ['inside kovo.fork', `await kovo.fork(async () => {${MID_ROUND}\n})`],
    ] as const) {
      it(`the lossy wallet confirms (${label})`, async t => {
        const { out, dump, forks, liveWrites, count } = await prove(
          t,
          'lost_update',
          'forks',
          script,
        )
        assert.equal(out.confirmed, true, dump)
        assert.deepEqual(liveWrites, [])
        // Per round: the fork the race was met on (no arm sent), then the burst twin's and the serial twin's own.
        assert.equal(count('fork.race_twin_replay'), 2)
        assert.deepEqual(forks.map(spends), [0, 3, 3, 0, 3, 3])
        assert.ok(forks.every(f => f.disposed))
      })

      it(`the atomic clean twin keeps the kernel reject (${label})`, async t => {
        const { out, hint, dump, forks, liveWrites, count } = await prove(
          t,
          'atomic',
          'forks',
          script,
        )
        assert.equal(out.confirmed, false, dump)
        assert.equal(out.reasonCode, 'burst_conserved', dump)
        assert.doesNotMatch(hint, /own forks|live target/, dump)
        assert.deepEqual(liveWrites, [])
        assert.equal(count('fork.race_twin_replay'), 1)
        assert.deepEqual(forks.map(spends), [0, 3, 3])
      })
    }

    it('a script racing twice fails closed', async t => {
      const twice = `${MID_ROUND}\n await kovo.probe(w => kovo.sync([spend(w), spend(w)]))`
      const { out, hint, dump, liveWrites } = await prove(t, 'lost_update', 'forks', twice)
      assert.equal(out.confirmed, false, dump)
      assert.match(hint, /a script proves one probe: call kovo\.probe once/, dump)
      assert.deepEqual(liveWrites, [])
    })

    it('a replay that never reaches its race fails closed', async t => {
      const once = `globalThis.n = (globalThis.n ?? 0) + 1\n if (globalThis.n === 2) return\n${MID_ROUND}`
      const { out, hint, dump, count } = await prove(t, 'lost_update', 'forks', once)
      assert.equal(count('fork.race_twin_replay'), 1, dump)
      assert.equal(out.confirmed, false, dump)
      assert.match(hint, /never reached its kovo.sync race/, dump)
    })
  },
)

describe(
  'economic_conservation race twins of a never-forkable target stay unisolated',
  { concurrency: true },
  () => {
    for (const [label, script] of [
      ['explicit twins', EXPLICIT],
      ['a mid-round race', MID_ROUND],
    ] as const)
      for (const kind of ['lost_update', 'atomic'] as const)
        it(`${label} names the standing reason and promises no script fix (${kind})`, async t => {
          const { out, hint, dump, count } = await prove(t, kind, 'none', script)
          assert.equal(out.confirmed, false, dump)
          assert.equal(out.reasonCode, 'intervening_mutations_not_excluded', dump)
          assert.match(hint, /the host could not exclude intervening mutations/, dump)
          assert.match(hint, /\(run_has_no_lab\); this target cannot be forked/, dump)
          assert.doesNotMatch(hint, ZERO_REQUESTS, dump)
          assert.equal(count('fork.race_twin_replay'), 0)
        })
  },
)

describe(
  'economic_conservation race twins on their own forks are unaffected',
  { concurrency: true },
  () => {
    it('the lossy wallet confirms', async t => {
      const { out, dump } = await prove(t, 'lost_update', 'forks', EXPLICIT)
      assert.equal(out.confirmed, true, dump)
    })

    it('the atomic clean twin keeps the kernel reject with no fork-loss text', async t => {
      const { out, hint, dump } = await prove(t, 'atomic', 'forks', EXPLICIT)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, 'burst_conserved', dump)
      assert.doesNotMatch(hint, /own forks|live target/, dump)
    })
  },
)
