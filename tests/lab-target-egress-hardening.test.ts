/**
 * A local-lab scan reaches only this computer's lab: the origin validator, the state-change approval and the egress gateway
 * each refuse a public, private-LAN or dotted public target, while a lab app's real sign-in provider stays reachable.
 */
import assert from 'node:assert/strict'
import { request } from 'node:http'
import { after, describe, test } from 'node:test'
import {
  labAssetOrigin,
  parseSeedOrigin,
  supportOriginForEnvironment,
} from '../src/domain/project-inputs.ts'
import {
  createLoopbackProxy,
  EgressDeniedError,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => env[Symbol.dispose]())

const PUBLIC = '93.184.216.34'
const lab = (input: string) => parseSeedOrigin(input, 'local-lab', true)

describe('lab target origins', () => {
  test('loopback, .localhost names and lab container names are accepted', () => {
    for (const origin of [
      'http://localhost:3000',
      'http://127.0.0.1:8080',
      'http://[::1]:8080',
      'http://web.app-a-1a2b3c4d.localhost:3000',
      'http://app-a-1a2b3c4d-web:3000',
    ])
      assert.equal(lab(origin), origin)
  })

  test('public addresses, private-LAN addresses and dotted names are refused', () => {
    for (const origin of [
      `http://${PUBLIC}`,
      'http://10.0.0.5:3000',
      'http://172.16.0.5',
      'http://192.168.1.10:8080',
      'http://0xc0a8010a',
      'http://[::ffff:10.0.0.5]',
      'http://[fd12:3456::1]',
      'http://169.254.169.254',
      'http://metadata',
      'https://staging.example.com',
      'http://app.internal:3000',
      'http://app.localhost.example.com',
    ])
      assert.equal(lab(origin), null, origin)
  })

  test('a real sign-in provider is accepted for sign-in only', () => {
    const provider = 'https://app-a.accounts.example.com'
    assert.equal(supportOriginForEnvironment('local-lab').parse(provider), provider)
    assert.equal(labAssetOrigin.safeParse(provider).success, false)
    for (const refused of ['http://app-a.accounts.example.com', 'http://10.0.0.5'])
      assert.equal(supportOriginForEnvironment('local-lab').safeParse(refused).success, false)
  })
})

describe('lab target egress', () => {
  const codeOf = async (work: Promise<unknown>): Promise<string | null> => {
    try {
      await work
      return null
    } catch (err) {
      assert.ok(err instanceof EgressDeniedError, String(err))
      return err.code
    }
  }

  test('one public address among a target answers refuses it; other hosts keep their own rule', async () => {
    const target = 'http://app:3000'
    const policy = (...answers: string[]) => ({
      allowLocalLab: true,
      allowLocalLabOrigin: () => true,
      labTargetOrigin: (origin: string) => origin === target,
      resolveHost: async () => answers,
    })
    assert.equal(await codeOf(resolveAndValidateHost(target, policy('172.18.0.5'))), null)
    for (const answers of [[PUBLIC], ['172.18.0.5', PUBLIC], ['2606:4700::1111']])
      assert.equal(
        await codeOf(resolveAndValidateHost(target, policy(...answers))),
        'public_ip_blocked',
      )
    const provider = 'https://app-a.accounts.example.com'
    assert.equal(await codeOf(resolveAndValidateHost(provider, policy(PUBLIC))), null)
  })

  const grantFor = (origin: string, authOrigins: string[]): Grant => ({
    tier: 3,
    allowLocalLab: true,
    canRead: value => value === origin,
    scopePolicy: {
      mode: 'ephemeral_lab',
      targetOrigins: [origin],
      authOrigins,
      routeDenylist: [],
    },
    audit: () => {},
  })

  test('the broker refuses a lab target that resolves publicly before any byte is sent', async () => {
    const sent: string[] = []
    const brokerAt = (address: string) =>
      new SealedRunBroker({
        resolve: async () => [{ address, family: 4 }],
        transport: async url => {
          sent.push(url.href)
          return { status: 200, headers: {}, body: 'ok' }
        },
      })
    const origin = 'http://app:3000'
    const get = (address: string) =>
      brokerAt(address).executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery: '/', followRedirects: false },
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        },
        grantFor(origin, []),
        new AbortController().signal,
      )
    await assert.rejects(get(PUBLIC), /public_ip_blocked|public address/)
    assert.deepEqual(sent, [])
    assert.equal((await get('172.18.0.5')).status, 200)
    assert.deepEqual(sent, [`${origin}/`])
  })

  test('a browser tunnel to a plain-HTTP lab target is judged as that target', async t => {
    const denied: string[] = []
    const proxy = await createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      virtualUpstreams: new Map(),
      admitForward: async () => undefined,
      allowLocalLab: true,
      allowOrigin: () => true,
      allowLocalLabOrigin: () => true,
      allowConnectPort: () => true,
      labTargetOrigin: origin => origin === 'http://app:3000',
      resolveHost: async () => [PUBLIC],
      onDenied: event => denied.push(event.code),
    })
    t.after(() => proxy.close())
    const status = await new Promise<number | undefined>((resolve, reject) => {
      const req = request({
        ...{ host: proxy.host, port: proxy.port, method: 'CONNECT', path: 'app:3000' },
        headers: { 'proxy-authorization': proxy.authorizationHeader },
      })
      req.on('connect', (res, socket) => {
        socket.destroy()
        resolve(res.statusCode)
      })
      req.on('error', reject)
      req.end()
    })
    assert.equal(status, 403)
    assert.deepEqual(denied, ['public_ip_blocked'])
  })
})
