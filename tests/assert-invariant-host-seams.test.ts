/**
 * Host lab-assert helper (`assertInvariant`) and its three host seams: test / lab mode throws a typed error with a
 * redacted context; production writes one structured telemetry line while each seam's own guard still fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { assertInvariant, InvariantViolationError } from '../src/server/core/fx/assert-invariant.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { requireWireEventSigningKey } from '../src/server/host-fact-hmac.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { forkDbPairs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { processHostOrderClock } from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  releaseRoundFork,
  runInFork,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withEnv } from './helpers/with-env.ts'
import { boundForkUniverse, pooledFork } from './helpers/fork-db-ports.ts'

const LAB = { NODE_ENV: undefined, KOVO_LAB_ASSERT: '1' }
const TEST = { NODE_ENV: 'test', KOVO_LAB_ASSERT: undefined }
const PROD = { NODE_ENV: 'production', KOVO_LAB_ASSERT: undefined }

/** Capture `console.warn` (the telemetry sink) for this test; returns the parsed lines. */
function telemetryOf(t: TestContext): () => unknown[] {
  const warn = t.mock.method(console, 'warn', () => {})
  return () => warn.mock.calls.map(call => JSON.parse(String(call.arguments[0])) as unknown)
}

const violates = (code: string) => (error: unknown) =>
  error instanceof InvariantViolationError && error.code === code

describe('assertInvariant', () => {
  // No recognizable credential shape: only masking by type keeps it out.
  const OPAQUE = 'plain-opaque-value-42'

  for (const [mode, env] of Object.entries({ LAB, TEST }))
    test(`${mode} mode throws a typed error that never carries a raw string`, () => {
      withEnv(env, () => {
        assert.throws(
          () => assertInvariant(false, 'seam.fact', { session: OPAQUE, count: 2, bound: false }),
          (error: unknown) => {
            assert.ok(error instanceof InvariantViolationError)
            assert.equal(error.code, 'seam.fact')
            assert.deepEqual(error.ctx, {
              session: `[redacted:${OPAQUE.length} chars]`,
              count: 2,
              bound: false,
            })
            assert.ok(!`${error.stack} ${JSON.stringify(error)}`.includes(OPAQUE))
            return true
          },
        )
      })
    })

  test('production writes one structured, redacted line and does not throw', t => {
    const telemetry = telemetryOf(t)
    withEnv(PROD, () => assertInvariant(false, 'seam.fact', { session: OPAQUE, count: 2 }))
    assert.deepEqual(telemetry(), [
      {
        event: 'invariant.violation',
        code: 'seam.fact',
        ctx: { session: `[redacted:${OPAQUE.length} chars]`, count: 2 },
      },
    ])
  })

  test('a holding invariant is silent in every mode', t => {
    const telemetry = telemetryOf(t)
    for (const env of [LAB, TEST, PROD])
      withEnv(env, () => assertInvariant(true, 'seam.fact', { session: OPAQUE }))
    assert.deepEqual(telemetry(), [])
  })
})

describe('host seams', () => {
  test('wire signing key: lab throws the invariant; production reports it and still refuses the key', t => {
    const code = 'host_fact.wire_signing_key_usable'
    const bad = [undefined, new Uint8Array(16).fill(1), new Uint8Array(32)]
    for (const key of bad)
      withEnv(LAB, () => assert.throws(() => requireWireEventSigningKey(key), violates(code)))
    const telemetry = telemetryOf(t)
    for (const key of bad)
      withEnv(PROD, () => assert.throws(() => requireWireEventSigningKey(key), TypeError))
    assert.deepEqual(telemetry(), [
      { event: 'invariant.violation', code, ctx: { isBytes: false, byteLength: null } },
      { event: 'invariant.violation', code, ctx: { isBytes: true, byteLength: 16 } },
      { event: 'invariant.violation', code, ctx: { isBytes: true, byteLength: 32 } },
    ])
    withEnv(LAB, () => assert.ok(requireWireEventSigningKey(new Uint8Array(32).fill(1))))
  })

  test('fork tuple pairing: lab throws on a shape mismatch; production reports it and pairs nothing', t => {
    const code = 'lab_fork.universe_tuple_aligned'
    const conn = (file: string): DbConnection => ({ engine: 'sqlite', container: 'c', file })
    const mismatched = () => forkDbPairs([conn('/a'), conn('/b')], [conn('/fa')])
    withEnv(LAB, () => assert.throws(mismatched, violates(code)))
    const telemetry = telemetryOf(t)
    assert.equal(withEnv(PROD, mismatched), null)
    assert.deepEqual(telemetry(), [
      { event: 'invariant.violation', code, ctx: { live: 2, forks: 1 } },
    ])
    withEnv(LAB, () => assert.equal(forkDbPairs([conn('/a')], [conn('/fa')])?.length, 1))
  })

  test('prove fork dial: a fork on the live target origin is disposed and never runs the script', async t => {
    const code = 'prove_fork.dial_isolated_from_live_target'
    const live = 'http://127.0.0.1:4329'
    const attempt = (forkOrigin: string) => {
      const seen = { disposed: 0, ran: 0 }
      const port: LabForkPort = {
        forkability: forkableAtS0,
        prewarm: async () => ({ kind: 'ready' }),
        fork: async () => ({
          kind: 'forked',
          fork: pooledFork(
            {
              forkId: 'kovo_fork_1',
              backend: 'sqlite_tmpfs',
              origin: forkOrigin,
              connections: [{ engine: 'sqlite', container: 'c', file: '/d' }],
              containerName: 'c',
              fsSentinel: { kind: 'not_mounted' },
            },
            async () => void (seen.disposed += 1),
          ),
        }),
      }
      const factLog = new HostFactLog({ runId: 'inv', orderClock: processHostOrderClock() })
      const { evidence, send } = bindRecordedEvidence(factLog, async () => ({
        status: 200,
        headers: {},
        body: '',
      }))
      const core = buildProveHostCore({
        ...proveHostTestPorts(evidence),
        forkUniverse: boundForkUniverse(port),
        runId: 'inv',
        targetOrigin: live,
        allowedOrigins: [live],
        personas: attestedPersonas([
          { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
        ]),
        send,
      })
      const io = { args: {} }
      const round = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
      const script = async () => void (seen.ran += 1)
      const done = runInFork(core, round.state, script, fn => Promise.resolve(fn()))
      return { seen, done, release: () => releaseRoundFork(round.state, core) }
    }

    await withEnv(LAB, async () => {
      const lab = attempt(live)
      await assert.rejects(lab.done, violates(code))
      assert.deepEqual(lab.seen, { disposed: 1, ran: 0 })
    })

    const telemetry = telemetryOf(t)
    await withEnv(PROD, async () => {
      const prod = attempt(live)
      await assert.rejects(prod.done, /fork_unavailable — fork_dials_live_target/)
      assert.deepEqual(prod.seen, { disposed: 1, ran: 0 })
    })
    assert.deepEqual(telemetry(), [
      { event: 'invariant.violation', code, ctx: { forkId: '[redacted:11 chars]' } },
    ])

    await withEnv(LAB, async () => {
      const isolated = attempt('http://127.0.0.1:42001')
      await isolated.done
      await isolated.release()
      assert.deepEqual(isolated.seen, { disposed: 1, ran: 1 })
    })
  })
})
