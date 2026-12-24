/**
 * COUNCIL-ARM-IDENTITY W1-EGRESS (rung 1, < 2s, $0): the broker mints one `HostArmIdentity` per exchange at egress
 * (Seam Edge E1), the host fact log seals it (signed entry + transcript rebuild), and KIS passes it through (E2).
 *
 * Real loopback: a production `RequestBroker` against one 127.0.0.1 listener, a real `HostFactLog`, and the real KIS
 * capture / hydrate pair. Covers each host custody source (`persona_vault`, `jar_entry`, `caller_supplied` with its
 * `observedInRun` clock), each principal (`persona` with the host-grant tenant, `anonymous`, `caller_principal`), the
 * fail-closed `ambiguous_source` arm (a caller credential beside persona vault custody), the run-scoped `HmacDomainId`
 * (equal within one broker run, distinct across brokers), and the `broker.arm_identity.projected` activation counter.
 * Defensive QA verification only: synthetic personas and a loopback listener.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { ARM_IDENTITY_PROJECTED_EVENT } from '../src/server/boundary/transport/broker-arm-identity.ts'
import {
  RequestBroker,
  type BrokerExchangeResult,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import type { HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { toOracleExchange } from '../src/server/verify/replay/kernel-input-snapshot-hydrator.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisArmIdentityOf } from '../src/server/verify/replay/kis-arm-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OWNER_KEY = 'key-owner-a-51c9e0d4'
const RUN = 'run-arm-identity-w1'
const HEX64 = /^[0-9a-f]{64}$/

type Ev = { kind: string; detail: Record<string, unknown> | undefined }

function persona(over: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `persona-${over.handle ?? 'x'}`,
    handle: 'x',
    roleLabel: 'member',
    originAllowlist: [],
    authKind: 'header',
    headerName: 'X-API-Key',
    loginConfig: null,
    secret: '',
    canaryMarkers: [],
    ...over,
  }
}

function attested(id: Readonly<HostArmIdentity> | undefined) {
  assert.ok(id, 'the broker minted an arm identity')
  assert.equal(id.kind, 'attested', JSON.stringify(id))
  if (id.kind !== 'attested') throw new Error('unreachable')
  assert.match(id.domain, HEX64)
  return id
}

test('the broker mints one host-attested arm identity per exchange; the fact log and KIS carry it', async t => {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (req.url === '/session') headers['set-cookie'] = 'sid=s-7d2e; Path=/'
    res.writeHead(200, headers)
    res.end('{"ok":true}')
  })
  const origin = listener.origin
  const owner = persona({
    handle: 'owner_a',
    originAllowlist: [origin],
    secret: OWNER_KEY,
    tenantRef: 'tenant-a',
  })
  const events: Ev[] = []
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['owner_a', owner]]),
    secrets: [{ value: OWNER_KEY, placeholder: '[redacted:owner_a]' }],
    storage: {
      insertSecondOrderCanary: () => {
        throw new Error('unused')
      },
      event: (_r: string | null, kind: string, _m: string, detail?: Record<string, unknown>) =>
        void events.push({ kind, detail }),
    },
  }
  const newBroker = () => {
    const b = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    t.after(() => b.closeTransport())
    return b
  }
  const broker = newBroker()
  const send = (
    path: string,
    opts: { persona?: string; session?: string; headers?: Record<string, string> } = {},
    via: RequestBroker = broker,
  ): Promise<BrokerExchangeResult> =>
    via.executeHttp(
      {
        hopCustody: 'host_choreography',
        origin,
        method: 'GET',
        pathAndQuery: path,
        runId: RUN,
        headers: opts.headers ?? {},
        ...(opts.persona ? { persona: opts.persona } : {}),
        ...(opts.session ? { session: opts.session } : {}),
      },
      grant,
      new AbortController().signal,
    )

  // persona: the vault header is `persona_vault` custody, the tenant is the host grant's.
  const ownerRes = await send('/api/me', { persona: 'owner_a' })
  const ownerId = attested(ownerRes.armIdentity)
  assert.equal(ownerId.atoms.length, 1)
  const [vaultAtom] = ownerId.atoms
  assert.deepEqual(
    { carrier: vaultAtom!.carrier, name: vaultAtom!.name, source: vaultAtom!.source },
    { carrier: 'header', name: 'x-api-key', source: { kind: 'persona_vault', persona: 'owner_a' } },
  )
  assert.deepEqual(ownerId.principal, {
    kind: 'persona',
    handle: 'owner_a',
    tenant: 'tenant-a',
    vaultAtomHmacs: [vaultAtom!.valueHmac],
  })
  assert.notEqual(vaultAtom!.valueHmac, OWNER_KEY, 'an atom carries an HMAC, never the value')
  assert.ok(Object.isFrozen(ownerId) && Object.isFrozen(ownerId.atoms))

  // anonymous: no credential on the wire is attested anonymous with zero atoms, in the same run domain.
  const anonId = attested((await send('/api/public')).armIdentity)
  assert.deepEqual(anonId.principal, { kind: 'anonymous' })
  assert.deepEqual(anonId.atoms, [])
  assert.equal(anonId.domain, ownerId.domain, 'one broker run, one HmacDomainId')

  // jar: a cookie the session jar supplied is `jar_entry` custody; the jar-only hop stays anonymous.
  await send('/session', { session: 'jar-a' })
  const jarId = attested((await send('/api/notes', { session: 'jar-a' })).armIdentity)
  assert.deepEqual(jarId.principal, { kind: 'anonymous' })
  assert.deepEqual(
    jarId.atoms.map(a => ({ carrier: a.carrier, name: a.name, source: a.source })),
    [{ carrier: 'cookie', name: 'sid', source: { kind: 'jar_entry', guest: false } }],
  )

  // caller_principal: a script-supplied credential header is caller custody; its value is first unseen, then observed.
  const callerHeaders = { 'x-auth-token': 'tok-caller-0b31' }
  const firstCaller = attested((await send('/api/me', { headers: callerHeaders })).armIdentity)
  assert.deepEqual(firstCaller.principal, { kind: 'caller_principal' })
  assert.deepEqual(
    firstCaller.atoms.map(a => a.source),
    [{ kind: 'caller_supplied', observedInRun: false }],
  )
  const againCaller = attested((await send('/api/me', { headers: callerHeaders })).armIdentity)
  assert.deepEqual(
    againCaller.atoms.map(a => a.source),
    [{ kind: 'caller_supplied', observedInRun: true }],
  )
  assert.equal(againCaller.atoms[0]!.valueHmac, firstCaller.atoms[0]!.valueHmac)

  // fail closed: a caller credential beside persona vault custody names no single principal.
  const mixed = await send('/api/me', { persona: 'owner_a', headers: callerHeaders })
  assert.deepEqual(mixed.armIdentity, { kind: 'unattested', reason: 'ambiguous_source' })

  // a second broker instance keys its own run: same wire, distinct HmacDomainId.
  const otherId = attested((await send('/api/public', {}, newBroker())).armIdentity)
  assert.notEqual(otherId.domain, ownerId.domain)

  // E1 activation counter: one projection event per brokered exchange (kinds and counts only, never values).
  const projected = events.filter(e => e.kind === ARM_IDENTITY_PROJECTED_EVENT)
  assert.equal(projected.length, 8)
  assert.equal(JSON.stringify(projected).includes(OWNER_KEY), false)
  assert.deepEqual(projected[0]!.detail, {
    runId: RUN,
    kind: 'attested',
    principal: 'persona',
    atoms: 1,
  })

  // Host fact log: the identity is sealed on the fact and survives a signed transcript round trip verbatim.
  const factLog = new HostFactLog({ signingKey: 'arm-identity-w1-signing-key' })
  const fact = factLog.recordBrokerExchange(
    'ex-owner',
    { origin, method: 'GET', pathAndQuery: '/api/me', persona: 'owner_a' },
    { ...ownerRes, bodyTruncated: false },
    {
      actorTenant: 'tenant-a',
      ...(ownerRes.armIdentity ? { armIdentity: ownerRes.armIdentity } : {}),
    },
  )
  assert.deepEqual(fact.armIdentity, ownerId)
  assert.ok(Object.isFrozen(fact.armIdentity))
  // The host signature covers the whole entry (canonical HMAC), so the projected identity is sealed beside it. The
  // kernel entry type gains the field with W1-KERNEL; the projected entry already carries it.
  const entry = factLog.toHostSignedTranscript().entries?.[0]
  assert.deepEqual((entry as { readonly armIdentity?: unknown } | undefined)?.armIdentity, ownerId)
  assert.match(entry?.hostSignature ?? '', HEX64)
  const rebuilt = HostFactLog.fromTranscript(factLog.toHostSignedTranscript())
  assert.deepEqual(rebuilt.getExchange('ex-owner')?.armIdentity, ownerId)
  // The fact keeps a deep-frozen copy: it never aliases the recorded identity object.
  assert.notEqual(fact.armIdentity, ownerRes.armIdentity)
  assert.ok(fact.armIdentity?.kind === 'attested' && Object.isFrozen(fact.armIdentity.atoms[0]))

  // KIS (E2): capture keeps the identity through JSON persistence; hydrate re-seals it onto the kernel exchange, and
  // a tampered persisted record replays `unattested`, never as a partial attestation.
  const kisFact: KisFact = JSON.parse(
    JSON.stringify({
      exchangeId: 'ex-owner',
      seq: 1,
      origin,
      method: 'GET',
      path: '/api/me',
      status: 200,
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      ...kisArmIdentityOf({ armIdentity: ownerId }),
    }),
  ) as KisFact
  assert.deepEqual(kisArmIdentityOf(toOracleExchange(kisFact)), { armIdentity: ownerId })
  assert.deepEqual(kisArmIdentityOf({}), {}, 'an absent identity stays absent (legacy snapshot)')
  assert.deepEqual(
    kisArmIdentityOf({ armIdentity: { ...ownerId, atoms: [vaultAtom, vaultAtom] } }),
    { armIdentity: { kind: 'unattested', reason: 'duplicate_carrier' } },
  )
  assert.deepEqual(kisArmIdentityOf({ armIdentity: { ...ownerId, domain: 'not-a-domain' } }), {
    armIdentity: { kind: 'unattested', reason: 'malformed_record' },
  })
})
