/**
 * Fork === live universe law of `wire-shape-live-egress-parity.test.ts`: the same seeded round sent to the live target and
 * to a lab fork universe of it (`forkDial`: only the socket moves, the URL stays canonical) records the same host facts
 * and settles the same kernel verdict; a plane the fork dial does not reroute refuses before any hop.
 *
 * Seeded mutations draw one composed wire scenario ({@link META_SCENARIOS}: mount, encoding, Bearer / cookie + CSRF
 * persona carrier, PRG hop, admin noise) plus extra note fields whose bytes stress every encoding, for the vulnerable
 * arm and each clean twin. Defensive QA verification only: loopback fixtures owned by the test.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { labForkIds } from '../../src/server/core/ids/lab-ids.ts'
import type { HostExchangeFact } from '../../src/server/host-fact-log.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'
import type { LabForkPort } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import type { ProofScriptInput } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createRng } from '../kernel-prop/generators.ts'
import { browserBinding } from './brokered-visit-driver.ts'
import {
  MATRIX_PERSONAS,
  serveTarget,
  type Twin,
  type WireProtocol,
} from './protocol-matrix-target.ts'
import { loopbackProveHost } from './universal-prove-loopback.ts'
import {
  META_CLEAN_TWINS,
  META_SCENARIOS,
  META_VULNERABLE,
  type MetaArm,
  type MetaRound,
  type MetaScenario,
} from './wire-codec-fuzz-cases.ts'
import { boundForkUniverse, pooledFork, independentForks, testForkSql } from './fork-db-ports.ts'

/** Field values every encoding must carry verbatim: form / JSON / RFC 2046 delimiters and multi-byte text. */
const NOTE_VALUES = ['a&b=c', '100%25 +1', '"q"\\n', '--boundary--', 'é–漢🔒', '{"k":[1]}', '']

export interface SeededMutation {
  readonly name: string
  readonly scenario: MetaScenario
  readonly arms: readonly MetaArm[]
}

/** The seeded mutation: one drawn scenario, every arm's note widened by the same drawn extra fields. */
export function seededMutation(seed: number): SeededMutation {
  const rng = createRng(seed)
  const { name, scenario } = rng.pick(META_SCENARIOS)
  const extra = Object.fromEntries(
    Array.from({ length: rng.int(1, 3) }, (_, i) => [
      `x${i}_${rng.canaryId('')}`,
      rng.pick(NOTE_VALUES),
    ]),
  )
  const widen = (arm: MetaArm): MetaArm => ({ ...arm, note: { ...extra, ...arm.note } })
  return { name, scenario, arms: [META_VULNERABLE, ...META_CLEAN_TWINS].map(widen) }
}

/** One fact as both universes must record it: the per-send clock, ids and the broker's random boundary aside. */
function universeView(f: HostExchangeFact) {
  if (f.requestHeaders === null)
    throw new Error(`unrecorded request header plane on ${f.exchangeId}`)
  const boundary = /boundary=(\S+)$/.exec(f.requestHeaders['content-type'] ?? '')?.[1]
  const stable = (text: string): string =>
    boundary === undefined ? text : text.replaceAll(boundary, '<boundary>')
  const { date: _date, ...responseHeaders } = f.responseHeaders
  return {
    ...{ origin: f.origin, method: f.method, pathAndQuery: f.pathAndQuery, status: f.status },
    requestHeaders: Object.fromEntries(
      Object.entries(f.requestHeaders).map(([k, v]) => [k, stable(v)]),
    ),
    requestBody: f.rawRequestBody === null ? null : stable(f.rawRequestBody),
    ...{ responseHeaders, responseBody: f.rawResponseBody },
    persona: f.wireAuthCustody?.hostPersonaBinding.kind,
    atoms: f.wireAuthCustody?.wireCredentialAtoms.map(a => `${a.carrier}:${a.name}`),
  }
}

/** The two universes' rounds agree on every recorded fact and on the kernel verdict. */
export function assertUniverseParity(live: MetaRound, fork: MetaRound, label: string): void {
  const view = (r: MetaRound) => [r.twin, r.write, r.view, ...r.noise].map(universeView)
  assert.deepEqual(view(fork), view(live), `${label}: the fork records the live wire`)
  assert.equal(fork.verdict, live.verdict, `${label}: one verdict in both universes`)
}

// ---------------------------------------------------------------------------------------------------------------------
// `kovo.fork(...)` rounds of a real prove host: the canonical target runs one twin, every fork of it the other
// ---------------------------------------------------------------------------------------------------------------------

/** Where a proof script runs, and which twin that universe serves (the other universe serves the opposite twin). */
export interface UniverseRun {
  readonly universe: 'live' | 'fork'
  readonly twin: Twin
}

const opposite = (twin: Twin): Twin => (twin === 'clean' ? 'vulnerable' : 'clean')

/**
 * Runs `body` in one universe of a target whose OTHER universe serves the opposite twin, so a hop that leaks across
 * universes flips the verdict. A `live` run binds no fork universe (a proof round of a forkable lab forks by itself).
 * Every checked-out fork is counted against its disposal.
 */
export async function universeProve(
  t: TestContext,
  protocol: WireProtocol,
  { universe, twin }: UniverseRun,
  proof: Omit<ProofScriptInput, 'script'>,
  body: string,
) {
  const liveTwin = universe === 'live' ? twin : opposite(twin)
  const origin = await serveTarget(t, protocol, liveTwin)
  const forks = { checkedOut: 0, disposed: 0 }
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      forks.checkedOut += 1
      const forkId = `kovo_fork_${String(forks.checkedOut).padStart(16, '0')}`
      const container = `kovo-lab-fork-${forkId}`
      return {
        kind: 'forked',
        fork: pooledFork(
          {
            ...{ forkId: labForkIds.of(forkId), backend: 'sqlite_s0', containerName: container },
            origin: await serveTarget(t, protocol, opposite(liveTwin)),
            sql: testForkSql({ engine: 'sqlite', container, file: `/data/${forkId}.db` }),
            fsSentinel: { kind: 'not_armed' },
          },
          async () => void (forks.disposed += 1),
        ),
      }
    }),
  }
  const { host, factLog, counters } = loopbackProveHost(t, origin, MATRIX_PERSONAS, {
    browserPort: browserBinding(origin),
    sendWebsocket: 'loopback_broker',
    forkUniverse:
      universe === 'fork'
        ? boundForkUniverse(port)
        : { kind: 'unavailable', reason: 'test_no_lab_fork' },
  })
  const script =
    protocol.prelude + (universe === 'live' ? body : `await kovo.fork(async () => {${body}})`)
  const run = () => host.runProofScript({ ...proof, script })
  return { run, forks, counters, hops: () => factLog.orderedExchanges().length }
}
