/**
 * A container of the VM pod that stopped before its endpoint was read: the engine answers pid 0 and no address. The capture
 * must then fail with the container's state and the end of its logs, never with a schema error. Hermetic: the engine is
 * scripted, no Docker and no KVM.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ZodError } from 'zod'
import { endpointOf } from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { vmGuestDockerRunner } from '../src/server/runtime/lab/vm/vm-guest-agent.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'

const NAME = 'kovo-lab-fork-app-a'
const SECRET = 'benign-canary-value-4417'
const EXITED = { Status: 'exited', ExitCode: 137, OOMKilled: true, Error: '' }

/** An engine whose container `NAME` has `endpoint` as its pid and networks. */
function scripted(endpoint: unknown, state: object = EXITED) {
  const calls: string[][] = []
  const docker = vmGuestDockerRunner(async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    assert.equal(argv.at(-1), NAME)
    if (argv[0] === 'logs') return `booting\ncannot open the store with ${SECRET}\n`
    if (argv.includes('{{json .State}}')) return JSON.stringify(state)
    if (argv.includes('{{json .Config.Env}}')) return JSON.stringify([`STORE_KEY=${SECRET}`])
    return JSON.stringify(endpoint)
  }, 'guest-a')
  return { docker, calls }
}

const failureOf = async (docker: VmGuestEngine['docker'], signal: AbortSignal): Promise<Error> => {
  try {
    await endpointOf({ docker }, NAME, 'net', signal)
  } catch (err) {
    assert.ok(err instanceof Error)
    return err
  }
  return assert.fail('an endpoint was answered')
}

describe('the endpoint of a pod container', () => {
  for (const [what, networks] of [
    ['an empty address', { net: { IPAddress: '' } }],
    ['no network', {}],
    ['null networks', null],
    ['a stale address', { net: { IPAddress: '172.18.0.2' } }],
  ] as const)
    it(`of a stopped one with ${what} is its exit state and sanitized logs`, async t => {
      const err = await failureOf(scripted([0, networks]).docker, t.signal)
      assert.ok(!(err instanceof ZodError) && !(err.cause instanceof ZodError))
      assert.doesNotMatch(err.message, /too_small|invalid_/)
      assert.ok(err.message.startsWith(`container ${NAME} is not running (lab container ${NAME}: `))
      assert.match(err.message, /status=exited exitCode=137 oomKilled=true/)
      assert.match(err.message, /booting\ncannot open the store with /)
      assert.ok(!err.message.includes(SECRET), 'an env value never reaches the failure')
    })

  it('of one that was created and never ran tells the engine error', async t => {
    const state = {
      Status: 'created',
      ExitCode: 127,
      OOMKilled: false,
      Error: 'no such entrypoint',
    }
    const err = await failureOf(scripted([0, {}], state).docker, t.signal)
    assert.match(err.message, /is not running .*status=created exitCode=127 .*no such entrypoint/)
  })

  it('of a running one that is not on the bridge names the bridge', async t => {
    const state = { Status: 'running', ExitCode: 0, OOMKilled: false }
    const other = { other: { IPAddress: '172.18.0.2' } }
    const err = await failureOf(scripted([12345, other], state).docker, t.signal)
    assert.match(err.message, /has no address on net .*status=running/)
  })

  it('of an aborted capture is the abort, with nothing more read', async () => {
    const { docker, calls } = scripted([0, {}])
    const reason = new Error('capture aborted')
    assert.equal(await failureOf(docker, AbortSignal.abort(reason)), reason)
    assert.equal(calls.length, 1)
  })

  it('of a running one is its pid and address, in one read', async t => {
    const { docker, calls } = scripted([12345, { net: { IPAddress: '172.18.0.2' } }])
    const endpoint = await endpointOf({ docker }, NAME, 'net', t.signal)
    assert.deepEqual(endpoint, { pid: 12345, ip: '172.18.0.2' })
    assert.equal(calls.length, 1)
  })
})
