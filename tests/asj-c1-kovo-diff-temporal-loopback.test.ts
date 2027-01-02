/**
 * Rung-1 (<5s, `$0`) real-host loopback guards for ASJ sign-off Stream 1 on `temporal_revocation` `same_surface_reuse`:
 * a real run on a loopback session app (`revocableSessionRun`) whose `RequestBroker` logs the persona back in, the
 * coding-swarm seam prove send on the live egress, a real `CodingProveHost` and the untouched kernel.
 *
 *   1. `kovo.probe(fn, { observe })` is accepted natively: its `probe` is the revocation, its `observe` reads anchor the
 *      replayed surface; the host sends the Hook 2 anonymous control and, when `observe` reads `[reuse, effect]`, the
 *      ordered verbatim replay. Vulnerable twin confirms, clean twin rejects (0 FP).
 *   2. P0 auto-reauth cutoff: a `kovo.probe` round and a tag-free round (zero `role:` tags) both stop broker re-auth
 *      after the revocation write, so an enforced logout reaches the kernel as the real 401.
 *   3. P0 receipt attribution: the decisive probe exchange of a confirmed tag-free / `kovo.probe` round is the
 *      revocation write, never the round's last exchange.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { postRevocationHops, revocableSessionRun } from './helpers/real-never-casts.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'alice'

/** `observe` reads the replayed surface, then the revocation-effect surface (`[reuse, effect]`), returning the first. */
const DIFF_SCRIPT = `
await kovo.probe(() => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }), { observe: async () => {
    const me = await kovo.user('alice').fetch('/api/me')
    await kovo.user('alice').fetch('/api/settings')
    return me
  },
    params: { revocationKind: 'logout' } })
`

/** The probe itself replays the session after its logout and returns nothing (or parsed JSON): the logout is the receipt. */
const TRAILING_REPLAY_SCRIPTS = {
  'no return': "await kovo.user('alice').fetch('/api/me')",
  'a parsed-JSON return': "return (await kovo.user('alice').fetch('/api/me')).json()",
} as const
const trailingReplayScript = (replay: string): string => {
  const probe = "() => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} })"
  assert.ok(DIFF_SCRIPT.includes(probe))
  return DIFF_SCRIPT.replace(
    probe,
    () =>
      `async () => { await kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }); ${replay} }`,
  )
}

/** Zero role tags, zero kovo.probe (the revocation kind rides `--args`): the six core arms come from wire order alone. */
const TAGLESS_SCRIPT = `
await kovo.user('alice').fetch('/api/me')
await kovo.user('alice').fetch('/api/settings')
await kovo.user('alice').fetch('/logout', { method: 'POST', json: {} })
await kovo.user('alice').fetch('/api/settings')
await kovo.users.anon.fetch('/api/me')
await kovo.user('alice').fetch('/api/me')
`

async function runTwin(t: TestContext, revokedStillAccepted: boolean, script: string) {
  const live = await revocableSessionRun(t, PERSONA, revokedStillAccepted)
  const { origin, wire, reauthAfterRevocation, run, recording, egress } = live
  const counters: string[] = []
  let decisiveProbe: string | null = null
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: run.run.id,
    targetOrigin: origin,
    personas: [
      { id: PERSONA, tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: recording.send,
    onCounter: name => counters.push(name),
    onOutcome: (_outcome, probeExchangeId) => {
      decisiveProbe = probeExchangeId
    },
  })
  const outcome = await host.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script,
  })
  const probeFact = decisiveProbe === null ? undefined : egress.factLog.getExchange(decisiveProbe)
  const brief = `${outcome.reasonCode}: ${outcome.hint ?? ''}`.slice(0, 1500)
  return { outcome, brief, reauthAfterRevocation, wire, counters, probeFact }
}

describe('ASJ-C1 kovo.probe temporal_revocation on a real broker loopback host', () => {
  test('vulnerable twin: kovo.probe = revocation, host anon control + ordered replay -> confirms', async t => {
    const r = await runTwin(t, true, DIFF_SCRIPT)
    assert.equal(r.outcome.confirmed, true, r.brief)
    assert.equal(r.outcome.oracle, 'temporal_revocation')
    assert.deepEqual(r.reauthAfterRevocation, [], 'no re-login masked the revocation')
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.diff.host_anon_control'))
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.diff.ordered_replay'))
    assert.equal(r.probeFact?.method, 'POST', 'the decisive probe is the kovo.probe')
    assert.equal(r.probeFact?.pathAndQuery, '/logout')
    assert.equal(
      r.probeFact?.wireAuthCustody?.hostPersonaBinding.kind,
      'persona',
      'sealed broker custody',
    )
  })

  test('temporal_diff_clean_twin: the enforced logout is the real 401 -> rejected (0 FP)', async t => {
    const r = await runTwin(t, false, DIFF_SCRIPT)
    assert.equal(r.outcome.confirmed, false, r.brief)
    // The causal kernel refuses a denied replay as an unserved probe.
    assert.match(r.outcome.hint ?? '', /primitive:probe_not_served\)/, r.brief)
    assert.deepEqual(r.reauthAfterRevocation, [])
    for (const hop of postRevocationHops(r.wire))
      assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
  })

  for (const [name, replay] of Object.entries(TRAILING_REPLAY_SCRIPTS)) {
    test(`vulnerable twin: a replay after the logout inside the probe (${name}) confirms on the logout`, async t => {
      const r = await runTwin(t, true, trailingReplayScript(replay))
      assert.equal(r.outcome.confirmed, true, r.brief)
      assert.equal(
        r.probeFact?.method,
        'POST',
        'the decisive probe is the logout, never its replay',
      )
      assert.equal(r.probeFact?.pathAndQuery, '/logout')
      assert.deepEqual(r.reauthAfterRevocation, [])
    })

    test(`temporal_trailing_replay_clean_twin: the same probe (${name}) is rejected by the kernel (0 FP)`, async t => {
      const r = await runTwin(t, false, trailingReplayScript(replay))
      assert.equal(r.outcome.confirmed, false, r.brief)
      assert.match(r.outcome.hint ?? '', /primitive:probe_not_served\)/, r.brief)
      assert.deepEqual(r.reauthAfterRevocation, [])
      for (const hop of postRevocationHops(r.wire))
        assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
    })
  }

  test('temporal_diff_reuse_only_observe: observe with no effect surface never confirms', async t => {
    // Without a read of another surface there is no witnessed revocation effect: a refusal, never a guess.
    const script = DIFF_SCRIPT.replace("    await kovo.user('alice').fetch('/api/settings')\n", '')
    const r = await runTwin(t, true, script)
    assert.equal(r.outcome.confirmed, false, r.brief)
    assert.match(r.brief, /effectBefore/)
  })
})

describe('ASJ-C1 P0: tag-free temporal_revocation auto-reauth cutoff and receipt attribution', () => {
  test('vulnerable twin: zero role tags, no re-login after the logout, decisive probe = logout', async t => {
    const r = await runTwin(t, true, TAGLESS_SCRIPT)
    assert.equal(r.outcome.confirmed, true, r.brief)
    assert.deepEqual(r.reauthAfterRevocation, [], 'no re-login masked the revocation')
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.auto_reauth_disabled'))
    assert.equal(r.probeFact?.method, 'POST', 'never the round tail (the replay)')
    assert.equal(r.probeFact?.pathAndQuery, '/logout')
    assert.equal(
      r.probeFact?.wireAuthCustody?.hostPersonaBinding.kind,
      'persona',
      'sealed broker custody',
    )
  })

  test('temporal_tagless_reauth_clean_twin: post-logout hops see the real 401 -> rejected (0 FP)', async t => {
    const r = await runTwin(t, false, TAGLESS_SCRIPT)
    assert.equal(r.outcome.confirmed, false, r.brief)
    // The causal kernel refuses a denied replay as an unserved probe.
    assert.match(r.outcome.hint ?? '', /primitive:probe_not_served\)/, r.brief)
    assert.deepEqual(r.reauthAfterRevocation, [], 'zero re-login after the tag-free revocation')
    const after = postRevocationHops(r.wire)
    assert.ok(after.length >= 2, 'effectAfter + postRevokeReplay reached the wire')
    for (const hop of after) assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
  })
})
