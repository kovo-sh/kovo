/** A real brokered enrollment round against paired 127.0.0.1 targets. */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  DECOY,
  FACTOR,
  fixture,
  PERSONAS,
  SCRIPT,
  sha256,
} from './helpers/cross-account-enrollment-round.ts'
import {
  loopbackProveHost,
  loopbackKisCapture,
  startJsonFixture,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

for (const enforcesOwnership of [false, true]) {
  test(`cross-account enrollment ${enforcesOwnership ? 'clean twin rejects' : 'non-compliant twin confirms'} on the wire`, async t => {
    const origin = await startJsonFixture(t, PERSONAS, fixture(enforcesOwnership))
    const kis = loopbackKisCapture(t, origin, PERSONAS)
    const { host, counters, factLog } = loopbackProveHost(t, origin, PERSONAS, {
      kernelSnapshots: kis.port,
    })
    assert.equal(
      bindProberIdentityPort(
        factLog,
        new Map([
          ['principal_b', ['principal_b']],
          ['peer', ['peer']],
        ]),
      ),
      true,
    )
    const { outcome } = await host.runProofScriptDecisive({
      oracle: 'cross_account_enrollment',
      mode: 'factor_handoff',
      script: SCRIPT,
      args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
    })
    await kis.saved()
    const capsule = kis.rows.map(row => kis.read(row)).find(row => row?.scenario !== undefined)
    assert.equal(
      outcome.confirmed,
      !enforcesOwnership,
      JSON.stringify({
        reason: outcome.reasonCode,
        stage: outcome.failedStage,
        hint: outcome.hint,
        captureFailures: kis.failures,
      }),
    )
    assert.ok(
      (counters.get(
        `coding_prove.cross_account_enrollment.${enforcesOwnership ? 'rejected' : 'confirmed'}`,
      ) ?? 0) > 0,
    )
    assert.ok(capsule, 'KIS scenario snapshot captured and readable')
    assert.equal(kis.failures.length, 0)
    assert.equal(evaluateSnapshot(capsule)?.confirmed, !enforcesOwnership)
  })
}

const PRIOR_OWNER_WRITES = [
  { name: 'a grant body', path: '/grant', json: '{ allow: true }', vetoes: true },
  { name: 'a canary-only grant label', path: '/grant', json: '{ label: canary }', vetoes: true },
  {
    name: 'a canary-only body of another shape',
    path: '/private/b',
    json: '{ label: canary }',
    vetoes: true,
  },
  { name: 'an earlier canary plant', path: '/private/b', json: '{ note: canary }', vetoes: false },
]
async function outcomeAfterOwnerWrite(
  t: TestContext,
  prior: (typeof PRIOR_OWNER_WRITES)[number],
  enforcesOwnership: boolean,
) {
  const origin = await startJsonFixture(t, PERSONAS, fixture(enforcesOwnership))
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host, factLog } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  assert.equal(
    bindProberIdentityPort(
      factLog,
      new Map([
        ['principal_b', ['principal_b']],
        ['peer', ['peer']],
      ]),
    ),
    true,
  )
  // Only this round's own plant request with another canary is exempt from the prior-run grant veto.
  const earlier = await host.runProofScriptDecisive({
    oracle: 'cross_account_enrollment',
    mode: 'factor_handoff',
    script: `const canary = kovo.mint('victimCanary')
await kovo.probe(() => kovo.user('principal_b').fetch('${prior.path}', { method: 'POST', json: ${prior.json} }))`,
  })
  assert.equal(earlier.outcome.confirmed, false)
  const earlierWrite = factLog
    .orderedExchanges()
    .find(x => x.method === 'POST' && x.pathAndQuery === prior.path)
  assert.equal(earlierWrite?.status, 201, 'the earlier write reached the target')
  const { outcome } = await host.runProofScriptDecisive({
    oracle: 'cross_account_enrollment',
    mode: 'factor_handoff',
    script: SCRIPT,
    args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
  })
  return outcome
}

for (const prior of PRIOR_OWNER_WRITES) {
  test(`an earlier owner write with ${prior.name} ${prior.vetoes ? 'vetoes' : 'keeps'} enrollment`, async t => {
    const outcome = await outcomeAfterOwnerWrite(t, prior, false)
    assert.equal(outcome.confirmed, !prior.vetoes, JSON.stringify(outcome))
    if (prior.vetoes) assert.equal(outcome.reasonCode, 'cae_prior_run_grant_veto')
  })

  test(`a refused enrollment after ${prior.name} reports the refusal`, async t => {
    const outcome = await outcomeAfterOwnerWrite(t, prior, true)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'cae_enrollment_refused')
  })
}

for (const enforcesOwnership of [false, true]) {
  test(`a universal round admits enrollment by its recorded arms: ${enforcesOwnership ? 'clean twin rejects' : 'non-compliant twin confirms'}`, async t => {
    const origin = await startJsonFixture(t, PERSONAS, fixture(enforcesOwnership))
    const { host, counters, factLog } = loopbackProveHost(t, origin, PERSONAS)
    assert.equal(
      bindProberIdentityPort(
        factLog,
        new Map([
          ['principal_b', ['principal_b']],
          ['peer', ['peer']],
        ]),
      ),
      true,
    )
    const { outcome } = await host.runProofScriptDecisive({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: SCRIPT,
      args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
    })
    assert.equal(outcome.confirmed, !enforcesOwnership, JSON.stringify(outcome))
    const settled = enforcesOwnership ? 'rejected' : 'confirmed'
    assert.ok((counters.get(`coding_prove.cross_account_enrollment.${settled}`) ?? 0) > 0)
  })
}
