/**
 * Rung 1 (<5s, `$0`): two host facts of a proof fork that were lost.
 *   (1) a user namespace walk that fails once is recorded and tried again: the next walk reads the denied file. The
 *       `podman` binary is the one scripted edge, and the walk it runs is the real child process;
 *   (2) a round whose every hop was anonymous is attested as `anonymous_only`, and still gives the AuthZ cores no
 *       `hermetic_s0_fork` universe. Real broker, round sandbox and fork dial over one loopback app per universe.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { recordRunForkLaunches } from '../src/server/orchestration/run-fork-launch-log.ts'
import { snapshotFsSentinelTree } from '../src/server/runtime/lab/fs-sentinel-snapshot.ts'
import { walkInRootlessUserns } from '../src/server/runtime/lab/fs-sentinel-userns.ts'
import {
  AUTHZ_UNIVERSE_ATTESTED,
  sealAttestedRound,
} from '../src/server/verify/coding-prove/projector/attested-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { countForkIsolation } from '../src/server/verify/coding-prove/prove-fork-isolation.ts'
import { enterSettlementFork } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CONTENT = 'canary-5b1e90\n'

/** A `podman` that fails its first `failures` calls; after them its namespace alone may read `denied`. */
function installPodman(t: TestContext, root: string, denied: string, failures: number): void {
  const bin = join(root, 'bin')
  const calls = join(root, 'calls')
  mkdirSync(bin)
  writeFileSync(calls, '')
  const script = `#!/bin/sh
echo call >> '${calls}'
if [ "$(wc -l < '${calls}')" -le ${failures} ]; then echo 'newuidmap: try again' >&2; exit 125; fi
shift
chmod 600 '${denied}'
"$@"
status=$?
chmod 000 '${denied}'
exit $status
`
  writeFileSync(join(bin, 'podman'), script, { mode: 0o755 })
  const before = process.env.PATH
  t.after(() => void (process.env.PATH = before))
  process.env.PATH = [bin, before].join(delimiter)
}

test('a user namespace that fails to open is recorded per reason, and the walk after it reads the denied file', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-userns-retry-'))
  t.after(() => rmSync(root, { force: true, recursive: true }))
  const drop = join(root, 'drop')
  mkdirSync(drop)
  const file = join(drop, 'k')
  writeFileSync(file, CONTENT)
  chmodSync(file, 0)
  installPodman(t, root, file, 2)
  const events: unknown[][] = []
  t.after(recordRunForkLaunches('run-a', (...event) => void events.push(event)))
  const contentOf = () => {
    const snapshot = snapshotFsSentinelTree(drop, {
      ...{ maxCanonicalExpectedBytes: 1024, nonce: 'canary' },
      inUserns: walkInRootlessUserns,
    })
    assert.ok(snapshot.kind === 'complete')
    return snapshot.entries.map(e => e.content)
  }
  const unread = [{ kind: 'withheld', reason: 'unreadable' }]
  const failure = [
    'lab.fs_sentinel.userns_walk_failed',
    'A drop tree could not be read in the user namespace.',
    { reason: 'podman unshare exited 125: newuidmap: try again' },
  ]
  assert.deepEqual(contentOf(), unread)
  assert.deepEqual(events, [failure])
  assert.deepEqual(contentOf(), unread)
  assert.deepEqual(events, [failure], 'the same reason is one event')
  assert.deepEqual(contentOf(), [{ kind: 'whole', text: CONTENT }])
  assert.deepEqual(events, [failure])
})

const PERSONAS: readonly LoopbackPersona[] = ['ada', 'pat'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member' },
  token: `sess-${handle}-7c20e1d94a`,
}))

/** A settling round on one fork of an app that serves `/notes/ada` to everyone; each actor reads it, the last as probe. */
async function settlingRound(t: TestContext, actors: readonly string[]) {
  const serve = () => startJsonFixture(t, PERSONAS, () => [200, { id: 'ada', text: 'note' }])
  const [live, forkOrigin] = [await serve(), await serve()]
  const factLog = new HostFactLog()
  const recording = bindRecordedEvidence(
    factLog,
    loopbackBrokerSend(t, live, PERSONAS, factLog, 'followed', [], 'frozen_at_first_hop'),
  )
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    ...{ runId: 'anon-isolation', targetOrigin: live, send: recording.send },
    personas: loopbackPersonaInfos(PERSONAS),
    onCounter: name => void counters.push(name),
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            ...{
              forkId: 'kovo_fork_0000000000000001',
              origin: forkOrigin,
              dbSnapshots: NO_FORK_DB,
            },
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
            dispose: async () => undefined,
          },
        }),
      },
    },
  })
  const none = new Map()
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), none, [], PROOF_ROUND_IO, null)
  for (const [i, actor] of actors.entries())
    await dispatchExchange(core, state, actor, {
      url: `${live}/notes/ada`,
      ...(i === actors.length - 1 ? { role: 'probe' } : {}),
    })
  enterSettlementFork(state)
  return { core, state, counters }
}

describe('a round on one clean fork', () => {
  it('with anonymous hops alone is attested `anonymous_only`, and no AuthZ core reads it', async t => {
    const { core, state, counters } = await settlingRound(t, ['anonymous', 'anonymous'])
    const sealed = countForkIsolation(state, core.onCounter)
    assert.equal(sealed?.sessionCustody, 'anonymous_only')
    assert.deepEqual(
      sealed.exchangeIds,
      state.exchanges.map(e => e.exchangeId),
    )
    assert.ok(counters.includes('coding_prove.fork.anonymous_only_bound'))
    assert.equal(sealAttestedRound(core, state), null)
    assert.ok(!counters.includes(AUTHZ_UNIVERSE_ATTESTED))
  })

  it('with a persona hop gives the AuthZ cores its universe', async t => {
    const { core, state, counters } = await settlingRound(t, ['anonymous', 'pat'])
    const universe = sealAttestedRound(core, state)?.universe
    assert.equal(
      universe?.kind === 'hermetic_s0_fork' && universe.sessionCustody,
      's0_immutable_vault',
    )
    assert.ok(counters.includes(AUTHZ_UNIVERSE_ATTESTED))
  })

  it('without any exchange is refused', async t => {
    const { core, state, counters } = await settlingRound(t, ['anonymous'])
    const empty = { ...state, exchanges: [], fork: { ...state.fork, scopes: [] } }
    assert.equal(countForkIsolation(empty, core.onCounter), null)
    assert.ok(counters.includes('coding_prove.fork.isolation_refused.no_persona_session'))
  })
})
