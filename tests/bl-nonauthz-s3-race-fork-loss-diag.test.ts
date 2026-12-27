/**
 * BL-NONAUTHZ-PASS2 S3 (<5s, unmocked loopback): `economic_conservation` race twins that ran without their own forks
 * reject naming the host-recorded reason (`ProveTwinUniverse.forkUnavailable`) and what changes it.
 *   - A race the host met mid-round (`in_place`) names the earlier requests as a raw fact, never coaching on how many
 *     requests to send; the same lossy wallet confirms as an explicit `twins: 'race'` call.
 *   - Twins on a never-forkable target name that standing reason, and are never told a script change helps.
 *   - Forked twins keep the kernel's verdict and message verbatim.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { boundForkUniverse, pooledFork } from './helpers/fork-db-ports.ts'
import { forkableAtS0, remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Wallet = 'lost_update' | 'atomic'
const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

/** One wallet app instance: `lost_update` reads the balance, awaits, then writes it back; `atomic` debits at once. */
function listenWallet(t: TestContext, kind: Wallet) {
  const wallets = new Map<string, number>()
  return listenDisposable(t, (req, res) => {
    const send = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    req.resume()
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
      await sleep(20)
      if (kind === 'lost_update') wallets.set(id, seen - 10)
      return send(200, { ok: true })
    })
  })
}

/** A lab booting one fresh wallet app per fork checkout. */
function walletLab(t: TestContext, kind: Wallet) {
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const { origin } = await listenWallet(t, kind)
      const containerName = `kovo-lab-fork-${forkId}`
      return {
        kind: 'forked',
        fork: pooledFork(
          {
            forkId,
            backend: 'sqlite_s0',
            origin,
            containerName,
            fsSentinel: { kind: 'not_armed' },
            connections: [
              { engine: 'sqlite', container: containerName, file: `/data/${forkId}.db` },
            ],
          },
          async () => {},
        ),
      }
    },
  }
  return boundForkUniverse(port)
}

const race = (twins: string, prior = ''): string => `
  const create = () => kovo.http('member', 'POST /wallets', { json: {} }).then(r => r.json())
  const read = w => kovo.http('member', '/wallets/' + w.id)
  const spend = w => () => kovo.http('member', 'POST /wallets/' + w.id + '/spend', { json: { amount: 10 } })
  ${prior}
  await kovo.prove({
    ${twins}
    setup: create,
    before: read,
    probe: w => kovo.sync([spend(w), spend(w), spend(w)]),
    after: read,
  })`
const EXPLICIT = race("twins: 'race',")
/** An earlier request, then a race the host only meets while running the probe: its twins run in place. */
const MID_ROUND = race('', 'await create()')

async function prove(t: TestContext, kind: Wallet, lab: 'forks' | 'none', script: string) {
  const live = await listenWallet(t, kind)
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
    forkUniverse: lab === 'forks' ? walletLab(t, kind) : remoteForkUniverse(),
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'economic_conservation', script })
  return { out, hint: out.hint ?? '', dump: JSON.stringify(out) }
}

const PRIOR_REQUEST = /the round already sent requests before its race/
const ZERO_REQUESTS = /zero HTTP requests/

describe('economic_conservation race twins without their own forks', () => {
  for (const kind of ['lost_update', 'atomic'] as const)
    it(`a mid-round race rejects naming the earlier requests (${kind})`, async t => {
      const { out, hint, dump } = await prove(t, kind, 'forks', MID_ROUND)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, 'intervening_mutations_not_excluded', dump)
      assert.match(hint, /the host could not exclude intervening mutations/, dump)
      assert.match(hint, PRIOR_REQUEST, dump)
      assert.doesNotMatch(hint, ZERO_REQUESTS, dump)
      assert.doesNotMatch(hint, /cannot be forked/, dump)
    })

  it('a never-forkable target names its standing reason and promises no script fix', async t => {
    const { out, hint, dump } = await prove(t, 'lost_update', 'none', EXPLICIT)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'intervening_mutations_not_excluded', dump)
    assert.match(hint, /\(run_has_no_lab\); this target cannot be forked/, dump)
    assert.doesNotMatch(hint, ZERO_REQUESTS, dump)
  })
})

describe('economic_conservation race twins on their own forks are unaffected', () => {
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
})
