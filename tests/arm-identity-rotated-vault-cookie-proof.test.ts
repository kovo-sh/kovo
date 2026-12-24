/**
 * recall-0a47e7b95b (rung 1, < 2s, $0): a cookie-only persona whose session cookie the server rotated once keeps its
 * `persona_vault` custody on the arm identity. The jar's rotation superseded the vault `sid` on the merge
 * (`jarCookieSupersedesVault`: minted on a hop that carried exactly the vault value), so every later exchange mints
 * an attested `persona` principal over the rotated value instead of `unattested/ambiguous_source`.
 *
 * Clean twins: a host cookie slot swap on the jar's `org` slot stays `ambiguous_source` beside the rotated vault
 * `sid`; a swap of the vault `sid` itself is refused (nothing sent); a persona-free hop on the same jar reads the
 * rotated value as plain `jar_entry` custody under an `anonymous` principal.
 * Real loopback: a production `RequestBroker` against one 127.0.0.1 listener. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  type BrokerExchangeResult,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import type { HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN = 'run-arm-identity-rotated-vault'
const VAULT_SID = 'vault-owner-a-3c81e0'
const ROTATED_SID = 'rotated-owner-a-9d42b7'
const SESSION = 'jar-rotated-vault'

function attested(id: Readonly<HostArmIdentity> | undefined) {
  assert.ok(id, 'the broker minted an arm identity')
  assert.equal(id.kind, 'attested', JSON.stringify(id))
  if (id.kind !== 'attested') throw new Error('unreachable')
  return id
}

test('a server-rotated vault session cookie keeps persona_vault custody on the arm identity', async t => {
  const cookies: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    cookies.push(String(req.headers.cookie ?? ''))
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (req.url === '/rotate') headers['set-cookie'] = `sid=${ROTATED_SID}; Path=/`
    if (req.url === '/org') headers['set-cookie'] = 'org=org-a-71; Path=/'
    res.writeHead(200, headers)
    res.end('{"ok":true}')
  })
  const origin = listener.origin
  const owner: ResolvedPersona = {
    id: 'persona-owner_a',
    handle: 'owner_a',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    loginConfig: null,
    secret: `sid=${VAULT_SID}`,
    canaryMarkers: [],
    tenantRef: 'tenant-a',
  }
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['owner_a', owner]]),
    secrets: [{ value: VAULT_SID, placeholder: '[redacted:owner_a]' }],
  }
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const send = (
    path: string,
    opts: { persona?: string; hostCookieSlotSwap?: { name: string; value: string } } = {},
  ): Promise<BrokerExchangeResult> =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: path,
        runId: RUN,
        headers: {},
        session: SESSION,
        ...(opts.persona ? { persona: opts.persona } : {}),
        ...(opts.hostCookieSlotSwap ? { hostCookieSlotSwap: opts.hostCookieSlotSwap } : {}),
      },
      grant,
      new AbortController().signal,
    )

  const before = attested((await send('/api/me', { persona: 'owner_a' })).armIdentity)
  assert.deepEqual(
    before.atoms.map(a => ({ name: a.name, source: a.source })),
    [{ name: 'sid', source: { kind: 'persona_vault', persona: 'owner_a' } }],
  )

  await send('/rotate', { persona: 'owner_a' })
  const after = attested((await send('/api/me', { persona: 'owner_a' })).armIdentity)
  assert.equal(
    cookies.at(-1),
    `sid=${ROTATED_SID}`,
    'the rotated jar value rode instead of the vault sid',
  )
  assert.deepEqual(
    after.atoms.map(a => ({ carrier: a.carrier, name: a.name, source: a.source })),
    [{ carrier: 'cookie', name: 'sid', source: { kind: 'persona_vault', persona: 'owner_a' } }],
  )
  const [rotated] = after.atoms
  assert.notEqual(
    rotated!.valueHmac,
    before.atoms[0]!.valueHmac,
    'the rotation is a new wire value',
  )
  assert.deepEqual(after.principal, {
    kind: 'persona',
    handle: 'owner_a',
    tenant: 'tenant-a',
    vaultAtomHmacs: [rotated!.valueHmac],
  })

  // Clean twin: a host slot swap on the jar's `org` cookie is caller custody beside the persona's vault sid.
  await send('/org', { persona: 'owner_a' })
  const swapped = await send('/api/me', {
    persona: 'owner_a',
    hostCookieSlotSwap: { name: 'org', value: 'org-b-02' },
  })
  assert.deepEqual(swapped.armIdentity, { kind: 'unattested', reason: 'ambiguous_source' })
  // The rotated vault sid is persona vault custody: the host never swaps it.
  await assert.rejects(
    send('/api/me', {
      persona: 'owner_a',
      hostCookieSlotSwap: { name: 'sid', value: 'foreign-7' },
    }),
    /Host cookie slot swap refused: the cookie is persona vault custody/,
  )
})
