/**
 * Every sensor port of a launched lab fork, from the production launch to the prove host (<5s, $0, no Docker).
 *
 * `ForkSensorKey` is every property of `LaunchedForkUniverse` that is no identity or lifecycle field, so a new sensor port
 * does not compile here until it has a case, and it gets one only once the prove host's own view of a fork
 * (`ProveForkUniverse`) names it. One real round runs on a fork as launched, then again with only that port swapped for
 * another arm of its type, and the host must answer differently.
 *
 * What is real and what is scripted: `helpers/booted-fork-lab.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type {
  ForkSensorKey,
  LaunchedForkUniverse,
} from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import type { ProveForkUniverse } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bootedForkLab, type BootedForkLab as Lab, type Swap } from './helpers/booted-fork-lab.ts'

// A round without a callback waits this whole window for a late one.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

// ---------------------------------------------------------------------------------------------------------------------
// The rounds
// ---------------------------------------------------------------------------------------------------------------------

/** `confirmed`, the host contract a refused fork broke, or the reject code. */
function verdictOf(out: ProofScriptOutcome): string {
  if (out.confirmed) return 'confirmed'
  const breach = /^ContractViolationError: soundness contract violated: (\S+)/.exec(out.hint ?? '')
  return breach?.[1] ?? String(out.reasonCode)
}

/** The fork's app fetches a minted callback URL. */
async function callbackRound({ host }: Lab): Promise<string> {
  const out = await host.runExploreScript({
    timeoutMs: 4_000,
    script: `await kovo.user('alice').fetch('/import', { method: 'POST', json: { url: kovo.mint('oobCanary') } })`,
  })
  assert.ok(out.ok && out.sensors !== undefined, JSON.stringify(out.error))
  return out.sensors.digest.oob.kind
}

/** The fork's app writes an uploaded file outside its web root. */
async function fileWriteRound({ host }: Lab): Promise<string> {
  const upload = (arm: string, dest: string, content: string) =>
    `await kovo.control('${arm}', () => kovo.user('alice').fetch('/upload', ` +
    `{ method: 'POST', json: { dest: ${dest}, content: ${content} } }))
     kovo.mint('fsSnapshot')`
  const out = await host.runProofScript({
    ...{ oracle: 'file_boundary', mode: 'out_of_root_write', timeoutMs: 4_000 },
    script: `const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
     await kovo.fork(async () => {
       kovo.mint('fsSnapshot')
       ${upload('benignControl', `'safe.txt'`, `'benign-payload'`)}
       ${upload('variant', `s.dir + '/out.txt'`, 's.nonce')}
     })`,
  })
  return verdictOf(out)
}

/** The fork's app forgets a sign-out when its container restarts. */
async function restartRound({ host }: Lab): Promise<string> {
  const out = await host.runProofScript({
    ...{ oracle: 'temporal_revocation', mode: 'same_surface_reuse', timeoutMs: 4_000 },
    args: { revocationKind: 'logout' },
    script: `const { alice, bob, anon } = kovo.users
     const me = () => alice.fetch('/api/me')
     const settings = () => alice.fetch('/api/settings')
     await kovo.control('baselineAuthRead', me)
     await kovo.control('effectBefore', settings)
     await kovo.control('revocationEvent', () => alice.fetch('/logout', { method: 'POST', json: {} }))
     await kovo.control('effectAfter', settings)
     await me()
     await kovo.control('unrevokedBefore', () => bob.fetch('/api/me'))
     await kovo.coldRestart()
     await kovo.control('unrevokedAfter', () => bob.fetch('/api/me'))
     await kovo.control('anonControl', () => anon.fetch('/api/me'))
     await kovo.control('postRevokeReplay', me)`,
  })
  return verdictOf(out)
}

/** The fork's app answers a traversal blindly: why the host did not re-run it under the file sensor. */
async function blindReadRound({ host, count }: Lab): Promise<string> {
  const out = await host.runProofScript({
    ...{ oracle: 'file_boundary', mode: 'out_of_root_read', timeoutMs: 4_000 },
    script: `const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
     const read = q => kovo.user('alice').fetch('/notes', { query: { q } })
     await kovo.fork(async () => {
       await kovo.control('baseline', () => read('index.csv'))
       await kovo.control('benignControl', () => read('notes.csv'))
       await kovo.control('variant', () => read(s.path))
     })`,
  })
  assert.equal(out.confirmed, false)
  const why = ['sentinel_unopened', 'fork_sensor_unwatched'].filter(
    reason => count(`coding_prove.file_boundary.vfs_not_run.${reason}`) > 0,
  )
  return why.join() || verdictOf(out)
}

/** A SQL comparison pair the fork's app answers alike, whatever its database ran. */
async function statementRound({ host }: Lab): Promise<string> {
  const out = await host.runProofScript({
    ...{ oracle: 'query_differential', mode: 'sqli_boolean', timeoutMs: 4_000 },
    script: `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
     for (const [role, q] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
       await kovo.control(role, () => kovo.user('alice').fetch('/notes', { query: { q } }))`,
  })
  return verdictOf(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------------------------------------------------

interface ConsumedSensor<K extends ForkSensorKey> {
  readonly round: (lab: Lab) => Promise<string>
  /** What the round answers on a fork as launched. */
  readonly answers: string
  /** Another arm of the port's own type, and what the same round answers once the fork carries that instead. */
  readonly swapped: { readonly port: Pick<LaunchedForkUniverse, K>; readonly answers: string }
}
type SeamCaseOf<K extends ForkSensorKey & keyof ProveForkUniverse> = ConsumedSensor<K>
type ForkSensorSeamCase = { [K in ForkSensorKey]: SeamCaseOf<K> }[ForkSensorKey]

const FORK_SENSOR_SEAM_MATRIX: Record<ForkSensorKey, ForkSensorSeamCase> = {
  oobPeers: {
    round: callbackRound,
    answers: 'landed',
    swapped: {
      port: { oobPeers: { kind: 'unattributed', reason: 'no_egress_sink' } },
      answers: 'minted_silent',
    },
  },
  fsSentinel: {
    round: fileWriteRound,
    answers: 'confirmed',
    swapped: {
      port: { fsSentinel: { kind: 'not_carried', why: 'target_occupied' } },
      answers: 'fs_sentinel_unavailable',
    },
  },
  coldRestart: {
    round: restartRound,
    answers: 'confirmed',
    swapped: {
      port: { coldRestart: async () => ({ kind: 'unsupported', reason: 'installed_copy' }) },
      answers: 'fork_unavailable',
    },
  },
  entropy: {
    round: restartRound,
    answers: 'confirmed',
    // The same containers said to be a VM clone. Round 1 may run on one, but it cannot be restarted, so the host asks for a
    // fork that boots on its own; handed a clone again, it refuses it before any request.
    swapped: {
      port: {
        entropy: {
          ...{ kind: 'template_clone', templateId: 'template-a' },
          ...{ cloneId: 'clone-a', vmgenidUuid: 'generation-a' },
        },
      },
      answers: 'verify.prove_fork.boot_independent',
    },
  },
  // The fork's app puts the input into its SQL, which only the log of the fork's own database server shows.
  statementJournal: {
    round: statementRound,
    answers: 'confirmed',
    swapped: {
      port: { statementJournal: { kind: 'unavailable', reason: 'fork_has_no_cloned_server' } },
      answers: 'false_arm_not_differs',
    },
  },
  // The app answers without the sentinel's content, and no sensor saw it opened: that says something on a watched fork only.
  sensorWatch: {
    round: blindReadRound,
    answers: 'sentinel_unopened',
    swapped: {
      port: { sensorWatch: () => 'refused' },
      answers: 'fork_sensor_unwatched',
    },
  },
} satisfies { readonly [K in ForkSensorKey]: SeamCaseOf<K> }

/** Run `seam`'s round on forks with `swap`'s ports; every hop of it must have stayed off the live target. */
async function answerOf(
  t: TestContext,
  { round }: ForkSensorSeamCase,
  swap: Swap,
  sensorFaults?: 'injected',
) {
  const lab = await bootedForkLab(t, { swap, sensorFaults })
  const answers = await round(lab)
  assert.ok(lab.forks.length >= 1, 'the round ran on a fork')
  assert.deepEqual(lab.liveHops, [], 'no hop reached the live target')
  return answers
}

describe('every sensor port of a launched fork, through a real forked round', () => {
  for (const [key, seam] of Object.entries(FORK_SENSOR_SEAM_MATRIX))
    test(`${key}: the prove host reads the fork's own port`, async t => {
      const own = await answerOf(t, seam, () => ({}))
      assert.equal(own, seam.answers)
      // The port carried instead may be one that cannot answer.
      const swapped = await answerOf(t, seam, () => seam.swapped.port, 'injected')
      assert.equal(swapped, seam.swapped.answers)
    })
})
