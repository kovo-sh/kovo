/**
 * A failed DNS lookup of a Docker control hostname must refuse the dial: without its addresses, the destination cannot be
 * told apart from the Docker control endpoint. A name that does not exist is an answer, and refuses nothing.
 */
import assert from 'node:assert/strict'
import dnsPromises from 'node:dns/promises'
import { syncBuiltinESMExports } from 'node:module'
import { after, beforeEach, describe, test, type TestContext } from 'node:test'
import {
  defaultResolveHost,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway-address.ts'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway-types.ts'
import type { EgressPolicy } from '../src/server/boundary/egress/gateway.ts'

const PROXY_ADDRESS = '172.18.0.3'
const OTHER_ADDRESS = '172.18.0.9'

const dnsError = (code: string) => Object.assign(new Error(`getaddrinfo ${code}`), { code })

/** Replaces the system lookup for one test: a string is the address, an `Error` the failure. */
function systemDns(t: TestContext, answer: string | Error): string[] {
  const asked: string[] = []
  const mocked = t.mock.method(dnsPromises, 'lookup', async (host: string) => {
    asked.push(host)
    if (answer instanceof Error) throw answer
    return [{ address: answer, family: 4 }]
  })
  syncBuiltinESMExports()
  t.after(() => {
    mocked.mock.restore()
    syncBuiltinESMExports()
  })
  return asked
}

function dial(url: string, resolveHost?: EgressPolicy['resolveHost']) {
  const audited: string[] = []
  const result = resolveAndValidateHost(url, {
    allowLocalLab: true,
    allowHttp: true,
    ...(resolveHost ? { resolveHost } : {}),
    onDenied: event => audited.push(event.code),
  })
  return { result, audited }
}

async function assertRefused({ result, audited }: ReturnType<typeof dial>, message: RegExp) {
  await assert.rejects(result, (err: unknown) => {
    assert.ok(err instanceof EgressDeniedError)
    assert.equal(err.code, 'host_denied')
    assert.match(err.message, message)
    return true
  })
  assert.deepEqual(audited, ['host_denied'])
}

describe('Docker control hostname lookup', () => {
  const savedDockerHost = process.env.DOCKER_HOST
  beforeEach(() => {
    delete process.env.DOCKER_HOST
  })
  after(() => {
    if (savedDockerHost !== undefined) process.env.DOCKER_HOST = savedDockerHost
  })

  test('a rejecting resolveHost refuses the dial', async () => {
    const failing = async (): Promise<string[]> => {
      throw dnsError('EAI_AGAIN')
    }
    await assertRefused(
      dial(`http://${PROXY_ADDRESS}:2375/`, async host =>
        host === 'docker-proxy' ? failing() : [host],
      ),
      /docker-proxy:2375\), whose name lookup failed \(getaddrinfo EAI_AGAIN\)/,
    )
  })

  test('a failed lookup of a configured DOCKER_HOST name refuses its port', async () => {
    process.env.DOCKER_HOST = 'tcp://engine.internal:2376'
    const resolveHost = async (host: string) => {
      if (host === 'engine.internal') throw dnsError('EAI_AGAIN')
      return [host]
    }
    await assertRefused(dial(`http://${OTHER_ADDRESS}:2376/`, resolveHost), /engine\.internal:2376/)
  })

  test('a failed system lookup refuses the dial, with the default resolver implicit or passed in', async t => {
    systemDns(t, dnsError('EAI_AGAIN'))
    const failed = /whose name lookup failed/
    await assertRefused(dial(`http://${PROXY_ADDRESS}:2375/`), failed)
    await assertRefused(dial(`http://${PROXY_ADDRESS}:2375/`, defaultResolveHost), failed)
  })

  test('the resolved Docker control address is refused and another address on its port is not', async t => {
    systemDns(t, PROXY_ADDRESS)
    await assertRefused(dial(`http://${PROXY_ADDRESS}:2375/`), /is a Docker control endpoint/)
    const { addresses } = await dial(`http://${OTHER_ADDRESS}:2375/`).result
    assert.deepEqual(addresses, [{ address: OTHER_ADDRESS, family: 4 }])
  })

  test('the Docker control hostname itself is refused without any lookup', async t => {
    const asked = systemDns(t, dnsError('EAI_AGAIN'))
    await assertRefused(dial('http://docker-proxy:2375/'), /is a Docker control endpoint/)
    assert.deepEqual(asked, [])
  })

  test('a Docker control name that does not exist refuses nothing', async t => {
    systemDns(t, dnsError('ENOTFOUND'))
    for (const resolveHost of [undefined, defaultResolveHost]) {
      const { addresses } = await dial(`http://${OTHER_ADDRESS}:2375/`, resolveHost).result
      assert.equal(addresses[0]?.address, OTHER_ADDRESS)
    }
  })

  test('other ports never depend on the Docker control lookup', async t => {
    const asked = systemDns(t, dnsError('EAI_AGAIN'))
    const { addresses } = await dial(`http://${OTHER_ADDRESS}:3000/`).result
    assert.equal(addresses[0]?.address, OTHER_ADDRESS)
    assert.deepEqual(asked, [])
  })
})
