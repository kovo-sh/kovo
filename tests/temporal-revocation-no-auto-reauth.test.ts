/**
 * `temporal_revocation` post-revocation hops never ride transparent broker re-auth: once a round records its
 * `revocationEvent`, the prove host sends every later hop with `disableAutoReauth`, so an enforced logout reaches the
 * kernel as the target's real 401 instead of a silently re-minted session's 200 (`revocation_effect_unwitnessed`).
 * A real run on a loopback session app (`revocableSessionRun`): its `RequestBroker`, whose reauth / isolated re-mint
 * handlers log the persona back in, a real `CodingProveHost` and the untouched kernel, over both prove sends: the
 * coding-swarm seam (`createSeamSend` on the live egress) and the Gate-6 retest broker send. Clean twin (logout revokes everywhere) rejects (causal `probe_not_served`);
 * vulnerable twin (the read surface still honours the revoked token) confirms.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  type bearerSignInRun,
  postRevocationHops,
  revocableSessionRun,
} from './helpers/real-never-casts.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'alice'
const SCRIPT = `
await kovo.control('baselineAuthRead', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('effectBefore', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('revocationEvent', () => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.user('anonymous').fetch('/api/me'))
await kovo.control('postRevokeReplay', () => kovo.user('alice').fetch('/api/me'))
`

/** The Gate-6 retest prove send (`gate6ProveRetestDeps`) over the same broker. */
function gate6ProveSend({ run }: ReturnType<typeof bearerSignInRun>, targetOrigin: string) {
  const personas = [
    { id: PERSONA, tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
  ]
  const { send, evidence } = gate6ProveRetestDeps({
    ...{
      runId: run.run.id,
      broker: run.broker,
      grant: run.grant,
      sanitizedRepoDir: SOURCE_REPO_DIR,
    },
    artifact: buildPersistedProveArtifact({
      ...{ proof: { oracle: 'temporal_revocation', script: SCRIPT }, targetOrigin, personas },
      createdAt: 0,
    }),
  })
  return { send, evidence }
}

async function runTwin(t: TestContext, revokedStillAccepted: boolean, path: 'seam' | 'gate6') {
  const live = await revocableSessionRun(t, PERSONA, revokedStillAccepted)
  const { origin, wire, reauthAfterRevocation } = live
  const { send, evidence } = path === 'seam' ? live.recording : gate6ProveSend(live, origin)
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    runId: live.run.run.id,
    targetOrigin: origin,
    personas: [
      { id: PERSONA, tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send,
    onCounter: name => counters.push(name),
  })
  const outcome = await host.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    script: SCRIPT,
    args: { revocationKind: 'logout' },
  })
  return { outcome, reauthAfterRevocation, wire, counters }
}

describe('temporal_revocation post-revocation hops bypass broker auto re-auth', () => {
  for (const path of ['seam', 'gate6'] as const) {
    test(`${path}: clean twin's post-revocation hops see the real 401 with zero re-login`, async t => {
      const { outcome, reauthAfterRevocation, wire, counters } = await runTwin(t, false, path)
      assert.deepEqual(reauthAfterRevocation, [], 'no re-login after the revocation event')
      const after = postRevocationHops(wire)
      assert.ok(after.length >= 2, 'effectAfter + postRevokeReplay reached the wire')
      for (const hop of after) assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
      assert.ok(counters.includes('coding_prove.temporal_revocation.auto_reauth_disabled'))
      assert.doesNotMatch(outcome.reasonCode ?? '', /revocation_effect_unwitnessed/)
      assert.equal(outcome.confirmed, false)
    })
  }

  test('seam: clean twin settles as an enforced revocation (0 FP)', async t => {
    const { outcome } = await runTwin(t, false, 'seam')
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.hint ?? '', /primitive:probe_not_served\)/)
  })

  test('seam: vulnerable twin (revoked token still reads the private surface) confirms', async t => {
    const { outcome, reauthAfterRevocation } = await runTwin(t, true, 'seam')
    assert.deepEqual(
      reauthAfterRevocation,
      [],
      'no re-login masked the witnessed revocation effect',
    )
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint}`)
    assert.equal(outcome.oracle, 'temporal_revocation')
  })

  test('pre-revocation hops keep normal broker re-auth (an expired pre-round session still refreshes)', async t => {
    const { origin, run, recording, renewals } = await revocableSessionRun(t, PERSONA, false)
    run.signInAgain(PERSONA, {
      ...{ cookies: [], headers: { Authorization: 'Bearer sess_tok_expired_aaaaaaaaaaaaaaaa' } },
    })
    const res = await recording.send(
      PERSONA,
      {
        method: 'GET',
        url: `${origin}/api/me`,
        hopCustody: 'isolated_prove',
        round: { kind: 'no_round', reason: 'test' },
      },
      AbortSignal.timeout(5_000),
    )
    assert.equal(res.status, 200, 'the stale session re-authenticated and the hop retried')
    assert.equal(renewals(), 1)
  })
})
