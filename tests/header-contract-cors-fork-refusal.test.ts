/**
 * Rung-1 (<5s, $0): a `cors_credentialed_read` round the host auto-forked, on a run with a second approved origin (no fork
 * carries its pages). The refused browser witness is a gap of the forked round, never a host throw: the runner replays the
 * round on the live target, whose kernel verdict stands. Real prove host, broker, fork dial and kernel; the lab's fork
 * checkout and the Chromium read are the scripted process edges.
 */
import assert from 'node:assert/strict'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { describe, it, type TestContext } from 'node:test'
import type { ProveCorsReadPort } from '../src/server/verify/coding-prove/prove-cors-browser-witness.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { loopbackProveHost, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean'
const ALICE = { handle: 'alice', tenant: 't1', role: 'member', token: 'sess-alice-7d20a4c911' }
const PERSONAS: readonly LoopbackPersona[] = [ALICE]
const PROFILE = { email: 'alice.private@corp.test', plan: 'enterprise-annual' }

/** Alice's own profile, else 401. Only the vulnerable twin reflects the caller's `Origin` with credentials. */
async function serveAccount(t: TestContext, twin: Twin): Promise<string> {
  const { origin } = await listenDisposable(t, (req, res) => {
    const known = req.headers['x-fixture-session'] === ALICE.token
    const from = twin === 'vulnerable' ? req.headers.origin : undefined
    res.writeHead(known ? 200 : 401, {
      'content-type': 'application/json',
      vary: 'Origin',
      ...(from
        ? { 'access-control-allow-origin': from, 'access-control-allow-credentials': 'true' }
        : {}),
    })
    res.end(JSON.stringify(known ? PROFILE : { error: 'unauthorized' }))
  })
  return origin
}

async function proveCors(t: TestContext, twin: Twin) {
  const live = await serveAccount(t, twin)
  const second = await serveAccount(t, twin)
  const disposed: string[] = []
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        return {
          kind: 'forked',
          fork: {
            forkId,
            origin: await serveAccount(t, twin),
            dbSnapshots: { kind: 'unavailable', reason: 'test_no_fork_db' },
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => void disposed.push(forkId),
          },
        }
      },
    },
  }
  const reads: string[] = []
  const crossOriginRead: ProveCorsReadPort = {
    kind: 'bound',
    read: async (_persona, { targetUrl, universe, canaryOrigin }) => {
      reads.push(universe.kind)
      const res = await fetch(targetUrl, { headers: { 'x-fixture-session': ALICE.token } })
      return {
        kind: 'read',
        status: res.status,
        contentType: 'application/json',
        body: await res.text(),
        seededCookies: 1,
        attachedCookies: 1,
        initiator: { kind: 'canary', origin: requireCanonicalOrigin(canaryOrigin) },
      }
    },
  }
  const { host, counters } = loopbackProveHost(t, live, PERSONAS, {
    forkUniverse,
    allowedOrigins: [live, second],
    browserPort: () => ({
      kind: 'bound',
      forRound: () => assert.fail('no page is driven by CORS settlement'),
      crossOriginRead,
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    }),
  })
  const out = await host.runProofScript({
    oracle: 'header_contract',
    mode: 'cors_credentialed_read',
    timeoutMs: 4_000,
    script: `
      const canary = kovo.mint('corsCanaryOrigin')
      await kovo.probe(() => kovo.user('alice').fetch('/account', { headers: { origin: canary } }))
      await kovo.control('benignControl', () => kovo.users.anon.fetch('/account'))`,
  })
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  assert.ok(count('fork.prove_auto_checked_out') >= 1, 'the host forked the round')
  assert.equal(disposed.length, forks)
  return { out, reads, count }
}

describe('a CORS browser witness the round fork cannot carry', () => {
  it('vulnerable twin: a gap in the forked round, then the live replay confirms', async t => {
    const { out, reads, count } = await proveCors(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(count('cors_browser_witness.cors_browser_page_refused') >= 1)
    assert.ok(count('fork.prove_auto_canonical_replay') >= 1)
    assert.ok(reads.length >= 1 && reads.every(kind => kind === 'canonical'), reads.join())
  })

  it('clean twin: the kernel rejects on the headers and no browser read is asked for (0 FP)', async t => {
    const { out, reads, count } = await proveCors(t, 'clean')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'cors_acao_not_canary_origin', JSON.stringify(out))
    assert.deepEqual(reads, [])
    assert.equal(count('fork.prove_auto_canonical_replay'), 0)
  })
})
