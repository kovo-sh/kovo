/**
 * Arm identity beside a persona companion header (rung 1, < 2s, $0): a header the broker itself injects from persona
 * session custody (`headerCustody.companions`, e.g. a static `x-api-key` required beside the session token) is persona
 * custody, never a caller credential, so the persona hop still attests as `persona`. A caller that sends its own value
 * under the companion's name keeps the fail-closed `ambiguous_source` arm.
 * Real loopback: a production broker against one 127.0.0.1 listener. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKEN = 'Bearer tok-owner-a-7f30c1'
const STATIC_KEY = 'static-key-app-a-92be14'
const RUN = 'run-arm-identity-companion'

test('a broker-injected persona companion header is persona custody, not a caller credential', async t => {
  const seen: Record<string, string | undefined>[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    seen.push({
      authorization: req.headers.authorization,
      apiKey: req.headers['x-api-key'] as string,
    })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
  const origin = listener.origin
  const owner = (companion: boolean): ResolvedPersona => ({
    id: 'persona-owner_a',
    handle: 'owner_a',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'Authorization',
    loginConfig: null,
    secret: TOKEN,
    canaryMarkers: [],
    tenantRef: 'tenant-a',
    ...(companion
      ? {
          session: {
            headerCustody: {
              minted: {},
              companions: { [origin]: { 'x-api-key': STATIC_KEY } },
              retired: [],
            },
          } as unknown as ResolvedPersona['session'],
        }
      : {}),
  })
  const grantOf = (companion: boolean): Grant => ({
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['owner_a', owner(companion)]]),
    secrets: [
      { value: TOKEN, placeholder: '[redacted:owner_a]' },
      { value: STATIC_KEY, placeholder: '[redacted:owner_a_key]' },
    ],
  })
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const send = (
    companion: boolean,
    headers: Record<string, string> = {},
  ): Promise<BrokerExchangeResult> =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery: '/api/me', runId: RUN, headers },
        persona: 'owner_a',
      },
      grantOf(companion),
      new AbortController().signal,
    )

  // Baseline: the vault credential alone attests as the persona.
  const bare = (await send(false)).armIdentity
  assert.equal(bare?.kind, 'attested', JSON.stringify(bare))

  // The broker injects the companion beside the vault credential: the hop still attests as the persona.
  const withCompanion = (await send(true)).armIdentity
  assert.deepEqual(
    seen.at(-1),
    { authorization: TOKEN, apiKey: STATIC_KEY },
    'the broker sent the companion',
  )
  assert.ok(withCompanion?.kind === 'attested', JSON.stringify(withCompanion))
  assert.equal(withCompanion.principal.kind, 'persona')
  // systemic-419433a6de: the companion is custody-injected, never principal-bearing, so only the vault credential is
  // an atom (and the principal's whole vault set): the companion never joins two personas' vaults.
  assert.deepEqual(withCompanion.atoms.map(a => [a.name, a.source.kind]).sort(), [
    ['authorization', 'persona_vault'],
  ])
  assert.ok(withCompanion.principal.kind === 'persona')
  assert.equal(withCompanion.principal.vaultAtomHmacs.length, 1)

  // A caller's own value under the companion's name is a caller credential: fail closed.
  const callerKey = (await send(true, { 'x-api-key': 'caller-key-3d1a' })).armIdentity
  assert.equal(seen.at(-1)?.apiKey, 'caller-key-3d1a', 'a caller value is never overwritten')
  assert.deepEqual(callerKey, { kind: 'unattested', reason: 'ambiguous_source' })
})
