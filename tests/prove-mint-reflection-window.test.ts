/**
 * Rung-1 (<1s, `$0`, no I/O) pins for the host canary mint's reflection-window disjointness (`prove-host-mints.ts`):
 * the kernel's anti-reflection scan (`hasReflectionInRequest`) reads any shared 12-char window as a carried canary, and
 * a fixed `kovo_exp_` prefix leaves such a window only 3 random hex chars. Two canaries of one prove call drawn with the
 * same 3 leading hex chars made a peer / anonymous control "carry" the actor's canary (`control_carries_canary`, 1 in
 * 4096 per pair: the flake class of `prove-auto-refused-alt-route*.test.ts`). The mint now re-draws such a candidate.
 * `randomBytes` is scripted through `syncBuiltinESMExports` so the colliding draw is deterministic.
 */
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { syncBuiltinESMExports } from 'node:module'
import { describe, it, type TestContext } from 'node:test'
import {
  buildEvidenceFactGraph,
  hasReflectionInRequest,
} from '../src/server/kernel/fact-graph/index.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

/** Does the kernel read `needle` in a request whose JSON body carries `carried`? */
function kernelReflects(carried: string, needle: string): boolean {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'control',
        seq: 1,
        origin: 'http://127.0.0.1:1',
        method: 'POST',
        pathAndQuery: '/links',
        arm: 'probe',
        actorPersona: 'peer',
        tenant: 'tenant-a',
        role: 'member',
        cleanSession: true,
        status: 201,
        requestJson: { url: carried },
      },
    ],
  })
  return hasReflectionInRequest(graph.exchangesById.get('control')!, needle)
}

/** Script the next secret draws: each queued head is followed by fresh random hex (handle draws stay real). */
function scriptDraws(t: TestContext, heads: string[]): void {
  const real = crypto.randomBytes
  const scripted = (size: number): Buffer => {
    const head = size === 8 ? undefined : heads.shift()
    if (head === undefined) return real(size)
    return Buffer.from((head + real(size).toString('hex')).slice(0, size * 2), 'hex')
  }
  t.mock.method(crypto, 'randomBytes', scripted)
  syncBuiltinESMExports()
  t.after(() => {
    t.mock.restoreAll()
    syncBuiltinESMExports()
  })
}

function exploreRound(): RoundState {
  return {
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ deltaMints: new Map(), exchanges: [], seq: 0, session: 'mint-window' },
  } as unknown as RoundState
}

/** Built before a test scripts the draws: a host draws keys of its own. */
const core = testProveHostCore({ runId: 'run-mint-window' })

function mintPlaintexts(kind: string, n: number, opts?: Record<string, unknown>): string[] {
  const state = exploreRound()
  const mint = roundMintApi(core, state, new Set(), 'tenancy_canary') as unknown as (
    k: string,
    o?: Record<string, unknown>,
  ) => unknown
  return Array.from({ length: n }, () => state.mints.get(String(mint(kind, opts)))!.plaintext)
}

describe('host canary mint: no two canaries of one prove call share a kernel reflection window', () => {
  it('kernel parity: an 11-char shared prefix never reflects, a 12-char one does (the mint window is the kernel window)', () => {
    const a = 'kovo_exp_ab0123456789abcdef0123456789abcd'
    const b11 = 'kovo_exp_abfedcba9876543210fedcba98765432'
    const b12 = 'kovo_exp_ab0fedcba9876543210fedcba9876543'
    assert.equal(kernelReflects(b11, a), false, 'the mint may accept an 11-char overlap')
    assert.equal(kernelReflects(b12, a), true, 'the 12-char overlap the mint re-draws')
  })

  it('a draw sharing the first 3 hex chars with an earlier canary is re-drawn: no control reflects the other', t => {
    scriptDraws(t, ['abc1', 'abc2', 'def3'])
    const [first, second] = mintPlaintexts('mutationCanary', 2)
    assert.ok(first!.startsWith('kovo_exp_abc1'), first)
    assert.ok(second!.startsWith('kovo_exp_def3'), `the colliding draw was skipped: ${second}`)
    assert.equal(kernelReflects(second!, first!), false)
    assert.equal(kernelReflects(first!, second!), false)
  })

  it('a fixed format frame (the email domain) never counts as a shared window: distinct draws mint in order', t => {
    scriptDraws(t, ['1111', '2222'])
    const [first, second] = mintPlaintexts('mutationCanary', 2, { format: 'email' })
    assert.ok(first!.startsWith('1111'), first)
    assert.ok(second!.startsWith('2222'), second)
  })
})

describe('host mint entry point: the lock on a shared lab sentinel mount', () => {
  it('a proof round asks for it at round open, an explore round never does', () => {
    const mount = { hostDir: '/mnt/s', writeDir: '/s/w', readPath: '/s/r', readSecret: 'unread' }
    const shared = testProveHostCore({ fsSentinels: labFsSentinelPortOf(mount, 'unused') })
    roundMintApi(shared, exploreRound(), new Set(), 'out_of_root_read')
    assert.equal(shared.fsSentinelHolds.size, 0)
    roundMintApi(shared, { ...exploreRound(), explore: false }, new Set(), 'out_of_root_read')
    assert.equal(shared.fsSentinelHolds.size, 1)
  })
})
