/**
 * A name lookup that failed is never told as a host without an address: the gateway, the scan's broker, the transport of a
 * password and the proxy of a sandboxed build each say that the lookup failed, and why. A name nobody has stays an answer.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { request } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { CredentialTransport } from '../src/server/boundary/auth/credential-transport.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  defaultResolveHost,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway-address.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { isErr, isOk } from '../src/server/core/fx/result.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import {
  startPublicEgressProxy,
  type PublicEgressEvent,
} from '../src/server/runtime/sandbox/public-egress-proxy.ts'
import { dnsError, systemDns } from './helpers/system-dns.ts'
import { makePublicGrant } from './v4-tier-helpers.ts'

const HOST = 'app-a.example.com'
const ORIGIN = `https://${HOST}`
const FAILED = /name lookup failed \(getaddrinfo EAI_AGAIN\)/

test('the gateway refuses and audits a failed lookup by its own code', async t => {
  for (const [dns, code] of [
    ['EAI_AGAIN', 'dns_failed'],
    ['ENOTFOUND', 'dns_empty'],
  ] as const) {
    systemDns(t, dnsError(dns))
    const audited: string[] = []
    const policy = { onDenied: (event: { code: string }) => void audited.push(event.code) }
    const refused = await resolveAndValidateHost(ORIGIN, policy)
    assert.ok(isErr(refused))
    assert.equal(refused.error.code, code)
    assert.deepEqual(audited, [code])
  }
  systemDns(t, '93.184.216.34')
  const found = await resolveAndValidateHost(ORIGIN)
  assert.ok(isOk(found))
  assert.deepEqual(found.value.addresses, [{ address: '93.184.216.34', family: 4 }])
})

test('the broker says that the lookup failed, not that the host is at no public address', async t => {
  const broker = new RequestBroker()
  t.after(() => broker.closeTransport())
  const read = () =>
    broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin: ORIGIN, method: 'GET', pathAndQuery: '/' },
      } as Parameters<RequestBroker['executeHttp']>[0],
      makePublicGrant(ORIGIN) as unknown as Grant,
      AbortSignal.timeout(5_000),
    )
  systemDns(t, dnsError('EAI_AGAIN'))
  await assert.rejects(read(), { reasonCode: 'egress_denied:dns_failed', message: FAILED })
  systemDns(t, dnsError('ENOTFOUND'))
  await assert.rejects(read(), { reasonCode: 'egress_denied:dns_empty' })
})

test('a password is not sent, and the reason is the lookup', async t => {
  const passwords = new CredentialTransport({
    ...{ fetchImpl: undefined, resolveHost: defaultResolveHost, resolveHostInjected: false },
    ...{ egress: defaultEgressBoundary, killSwitch: new GlobalKillSwitch(), timeoutMs: 5_000 },
  })
  const scope = { allowlist: [ORIGIN], plaintext: 'https_only' } as unknown as Parameters<
    CredentialTransport['assertCredentialTarget']
  >[1]
  const refusal = async (code: string) => {
    systemDns(t, dnsError(code))
    const target = passwords.assertCredentialTarget(`${ORIGIN}/login`, scope, 'Login URL')
    const error = await target.then(
      () => assert.fail('no address, and yet a target'),
      (err: unknown) => err,
    )
    assert.ok(error instanceof PersonaAuthError)
    return error.message
  }
  assert.match(await refusal('EAI_AGAIN'), FAILED)
  assert.match(await refusal('ENOTFOUND'), /did not resolve/)
})

test('the proxy of a sandboxed build reports the failed lookup', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kdns-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'p.sock')
  const events: PublicEgressEvent[] = []
  const proxy = await startPublicEgressProxy({
    ...{ network: { kind: 'host' }, hostPolicy: { kind: 'any_public' } },
    ...{ listen: { kind: 'unix_socket', socketPath }, onEgress: event => void events.push(event) },
  })
  t.after(() => proxy.close())
  const connect = async (code: string) => {
    systemDns(t, dnsError(code))
    const req = request({ socketPath, method: 'CONNECT', path: `${HOST}:443` })
    req.end()
    const [res, socket] = await once(req, 'connect')
    socket.destroy()
    const event = events.pop()
    assert.ok(event?.counter === 'lab.build.egress_denied')
    return { status: res.statusCode, reason: event.reason, detail: event.detail }
  }
  const failed = await connect('EAI_AGAIN')
  assert.deepEqual([failed.status, failed.reason], [502, 'dns_failed'])
  assert.match(failed.detail, FAILED)
  assert.deepEqual(await connect('ENOTFOUND'), { status: 502, reason: 'dns_empty', detail: HOST })
})
