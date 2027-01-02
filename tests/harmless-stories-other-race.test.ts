/**
 * Harmless stories of the retired balance rule, told to the rule a scan uses today (`economic_conservation`). One wallet app
 * on 127.0.0.1, a fresh copy per lab fork; the script spends three times at once and the host repeats it one by one.
 *   - harmless: the wallet debits every spend, but its page shows a second number that could be taken for the balance;
 *   - bug: the same page over a wallet that loses spends sent together, which confirms.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundForkUniverse,
  independentForks,
  pooledFork,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

let host: SeamScanSharedHost
before(async () => void (host = await createSeamScanSharedHost()))
after(() => host.dispose())

interface Wallet {
  readonly balance: number
  /** Money on hold, counted only while spends overlap; `null` when nothing is. */
  readonly hold: number | null
}
type Page = (wallet: Wallet) => unknown

const STORIES: readonly { readonly from: string; readonly story: string; readonly page: Page }[] = [
  {
    from: 'bh82-conserved-balance-sibling-leaf-object-swap-fp',
    story: 'a hold beside the wallet has a balance of its own',
    page: ({ balance, hold }) => ({ hold: hold && { balance: -hold }, wallet: { balance } }),
  },
  {
    from: 'r305-bh82-deep-sibling-leaf-object-swap-fp',
    story: 'the same hold, and the wallet one level deeper',
    page: ({ balance, hold }) => ({
      hold: hold && { balance: -hold },
      account: { wallet: { balance } },
    }),
  },
  {
    from: 'r305-bh82-dotted-literal-key-path-collision-fp',
    story: 'the hold is a key spelled "wallet.balance" beside the nested one',
    page: ({ balance, hold }) => ({ 'wallet.balance': hold && -hold, wallet: { balance } }),
  },
  {
    from: 'r305b-bh82-backslash-key-escape-collision-fp',
    story:
      'the balance is the key "wallet.balance", the hold sits under a key that ends in a backslash',
    page: ({ balance, hold }) => ({
      'wallet\\': { balance: hold && -hold },
      'wallet.balance': balance,
    }),
  },
  {
    from: 'r305c-bh82-serial-case-variant-field-fp',
    story:
      'yesterday\'s "balance" never moves, and the live "Balance" is hidden while spends overlapped',
    page: ({ balance, hold }) => ({
      wallet: { balance: 100, ...(hold === null ? { Balance: balance } : {}) },
    }),
  },
  {
    from: 'r305d-bh82-serial-flat-alias-shape-swap-fp',
    story: "yesterday's balance is nested, and the live flat one is hidden while spends overlapped",
    page: ({ balance, hold }) => ({
      wallet: { balance: 100 },
      ...(hold === null ? { balance } : {}),
    }),
  },
]

const SCRIPT = `
  const spend = w => () => kovo.user('member').fetch('/wallets/' + w.id + '/spend', { method: 'POST', json: {} })
  await kovo.setup(() => kovo.user('member').fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(w => kovo.sync([spend(w), spend(w), spend(w)]), {
    observe: w => kovo.user('member').fetch('/wallets/' + w.id) })
`

async function copyOf(t: TestContext, page: Page, loses: boolean): Promise<string> {
  const wallet = { balance: 100, hold: null as number | null }
  let running = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _ of req);
    const send = (status: number, body: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.method === 'GET') return send(200, page(wallet))
    if (req.url === '/wallets') return send(201, { id: 'w1' })
    const seen = wallet.balance
    running += 1
    // The losing wallet never notices the overlap, so it holds nothing.
    if (running > 1 && !loses) wallet.hold = (wallet.hold ?? 0) + 1
    if (!loses) wallet.balance -= 1
    await new Promise(r => setTimeout(r, 25))
    if (loses) wallet.balance = seen - 1
    running -= 1
    return send(200, { ok: true })
  })
  return origin
}

async function prove(t: TestContext, page: Page, loses: boolean) {
  let forks = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${String((forks += 1)).padStart(16, '0')}`
      const containerName = `kovo-lab-fork-${forkId}`
      const sql = testForkSql({
        engine: 'sqlite',
        container: containerName,
        file: `/data/${forkId}.db`,
      })
      const launched = { forkId, backend: 'sqlite_s0' as const, containerName, sql }
      const origin = await copyOf(t, page, loses)
      const fork = { ...launched, origin, fsSentinel: { kind: 'not_armed' as const } }
      return { kind: 'forked', fork: pooledFork(fork, async () => {}) }
    }),
  }
  const member = { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-1' } }
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: await copyOf(t, page, loses),
      personas: { member },
      forkUniverse: boundForkUniverse(port),
    },
  )
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'universal', script: SCRIPT })
}

describe('economic_conservation reads one number at one place', () => {
  for (const { from, story, page } of STORIES)
    test(`${story} (${from})`, async t => {
      const clean = await prove(t, page, false)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
      assert.match(
        String(clean.hint),
        /economic_conservation: (burst_conserved|conservation_leaf_missing_or_non_numeric)/,
      )
      const bug = await prove(t, page, true)
      assert.equal(bug.confirmed, true, JSON.stringify(bug))
    })
})
