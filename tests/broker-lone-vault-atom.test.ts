/**
 * recall-a86a57f88a: the host-only lone vault credential (`BrokerHttpRequest.hostOnlyVaultAtom`) of a persona read, over
 * a real `RequestBroker` and an in-process transport. The hop carries that one credential and no other vault header,
 * companion header, vault cookie or jar cookie; a hop that cannot carry it is denied and nothing is sent.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'https://app-a.lone-atom.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const COMPANION = 'x-app-companion'

const owner: ResolvedPersona = {
  ...{ id: 'p1', handle: 'owner', roleLabel: 'member', originAllowlist: [ORIGIN] },
  ...{ authKind: 'cookie', headerName: null, canaryMarkers: [] },
  secret: 'sid=vault-sid-0001; csrf=vault-csrf-0001',
  extraHeaders: custodyHeaderMap({ Authorization: 'Bearer vault-token-0001' }),
  session: {
    headers: {},
    headerCustody: { minted: {}, companions: { [ORIGIN]: { [COMPANION]: 'c-1' } }, retired: [] },
  } as unknown as NonNullable<ResolvedPersona['session']>,
}

function harness() {
  const wire: Record<string, string>[] = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const sent = Object.entries(options?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])
    wire.push(Object.fromEntries(sent) as Record<string, string>)
    const setCookie = url.pathname === '/seed' ? { 'set-cookie': 'jar=j-1; Path=/; Secure' } : {}
    return {
      status: 200,
      headers: { 'content-type': 'application/json', ...setCookie },
      body: '{"ok":true}',
    }
  }
  const grant: Grant = {
    ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 1000 },
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([['owner', owner]]),
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  const send = async (pathAndQuery: string, extra: Partial<BrokerHttpRequest> = {}) => {
    const req: BrokerHttpRequest = {
      ...{ hopCustody: 'host_choreography', origin: ORIGIN, method: 'GET', pathAndQuery },
      egress: { plane: 'script_http', roundId: null },
      ...{ runId: 'run-lone-atom', assignmentId: 'a1', persona: 'owner' },
      session: roundSessionBrokerHandle('r1:lone'),
      ...extra,
    }
    await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
    const last = wire.at(-1) ?? {}
    return { cookie: last.cookie, authorization: last.authorization, companion: last[COMPANION] }
  }
  return { send, wire, close: () => broker.closeTransport() }
}

test('a lone vault credential rides without the rest of the login or the jar', async () => {
  const h = harness()
  try {
    await h.send('/seed')
    const whole = {
      cookie: 'jar=j-1; sid=vault-sid-0001; csrf=vault-csrf-0001',
      authorization: 'Bearer vault-token-0001',
      companion: 'c-1',
    }
    const wholeLogin = await h.send('/me')
    assert.deepEqual(
      { ...wholeLogin, cookie: wholeLogin.cookie?.split('; ').sort() },
      { ...whole, cookie: whole.cookie.split('; ').sort() },
    )
    const none = { cookie: undefined, authorization: undefined, companion: undefined }
    for (const [name, value] of [
      ['sid', 'vault-sid-0001'],
      ['csrf', 'vault-csrf-0001'],
    ] as const)
      assert.deepEqual(await h.send('/me', { hostOnlyVaultAtom: { carrier: 'cookie', name } }), {
        ...none,
        cookie: `${name}=${value}`,
      })
    assert.deepEqual(
      await h.send('/me', { hostOnlyVaultAtom: { carrier: 'header', name: 'authorization' } }),
      { ...none, authorization: 'Bearer vault-token-0001' },
    )
    // The next plain hop presents the whole login and the jar again.
    assert.deepEqual(await h.send('/me'), wholeLogin)
  } finally {
    h.close()
  }
})

test('a hop that cannot carry the credential alone is denied before the wire', async () => {
  const h = harness()
  try {
    await h.send('/seed')
    const before = h.wire.length
    const sid = { carrier: 'cookie', name: 'sid' } as const
    for (const [extra, why] of [
      [{ hostOnlyVaultAtom: { carrier: 'cookie', name: 'absent' } }, 'does not hold it'],
      // A jar cookie is no vault credential, and neither is a companion or the raw `Cookie` header.
      [{ hostOnlyVaultAtom: { carrier: 'cookie', name: 'jar' } }, 'does not hold it'],
      [{ hostOnlyVaultAtom: { carrier: 'header', name: COMPANION } }, 'does not hold it'],
      [{ hostOnlyVaultAtom: { carrier: 'header', name: 'cookie' } }, 'does not hold it'],
      [{ hostOnlyVaultAtom: sid, method: 'POST', body: '{}' }, 'not a replay-safe read'],
      [{ hostOnlyVaultAtom: sid, csrfBind: true }, 'binds another credential'],
      [
        { hostOnlyVaultAtom: sid, hostCookieSlotSwap: { name: 'jar', value: 'x-1' } },
        'binds another credential',
      ],
    ] as const satisfies readonly (readonly [Partial<BrokerHttpRequest>, string])[])
      await assert.rejects(h.send('/me', extra), (err: Error) => {
        assert.equal(err.name, 'BrokerDenied')
        assert.ok(err.message.includes(why), `${err.message} / ${why}`)
        return true
      })
    assert.equal(h.wire.length, before, 'a refused hop sends nothing')
  } finally {
    h.close()
  }
})
