/**
 * Two personas sharing one static companion header (rung 1, < 2s, $0): an app requiring one static `x-api-key` beside
 * each persona's own session token. The companion is broker-injected persona session custody, not a vault credential,
 * so it must not make two personas with distinct vault tokens read as sharing a vault: `any_principal` must admit the
 * cross-persona pair exactly as it does without the companion (clean twin).
 * Real loopback: a production broker against one 127.0.0.1 listener. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { armIdentitiesAdmit } from '../src/server/kernel/support/arm-identity-relation.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = { owner_a: 'Bearer tok-owner-a-7f30c1', owner_b: 'Bearer tok-owner-b-41d9e2' }
const STATIC_KEY = 'static-key-app-a-92be14'
const RUN = 'run-arm-identity-shared-companion'

test('two personas sharing one static companion header still admit any_principal', async t => {
  const listener = await listenDisposable(t, (_req: IncomingMessage, res: ServerResponse) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
  const origin = listener.origin
  const persona = (handle: keyof typeof TOKENS, companion: boolean): ResolvedPersona => ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'Authorization',
    loginConfig: null,
    secret: TOKENS[handle],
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
    personas: new Map([
      ['owner_a', persona('owner_a', companion)],
      ['owner_b', persona('owner_b', companion)],
    ]),
    secrets: [
      { value: TOKENS.owner_a, placeholder: '[redacted:owner_a]' },
      { value: TOKENS.owner_b, placeholder: '[redacted:owner_b]' },
      { value: STATIC_KEY, placeholder: '[redacted:app_key]' },
    ],
  })
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const send = (who: keyof typeof TOKENS, companion: boolean): Promise<BrokerExchangeResult> =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery: '/api/me', runId: RUN, headers: {} },
        persona: who,
      },
      grantOf(companion),
      new AbortController().signal,
    )

  // Clean twin: distinct vault tokens, no companion -> cross-persona pairing admits.
  const [bareA, bareB] = [
    (await send('owner_a', false)).armIdentity,
    (await send('owner_b', false)).armIdentity,
  ]
  assert.ok(bareA?.kind === 'attested' && bareA.principal.kind === 'persona', JSON.stringify(bareA))
  assert.ok(bareB?.kind === 'attested' && bareB.principal.kind === 'persona', JSON.stringify(bareB))
  assert.equal(armIdentitiesAdmit(bareA, bareB, 'any_principal'), true, 'clean twin admits')

  // Same personas, same distinct tokens, plus one shared broker-injected static companion.
  const [a, b] = [
    (await send('owner_a', true)).armIdentity,
    (await send('owner_b', true)).armIdentity,
  ]
  assert.ok(a?.kind === 'attested' && a.principal.kind === 'persona', JSON.stringify(a))
  assert.ok(b?.kind === 'attested' && b.principal.kind === 'persona', JSON.stringify(b))
  assert.equal(
    armIdentitiesAdmit(a, b, 'any_principal'),
    true,
    'a shared static companion must not collapse two distinct persona vaults',
  )
})
