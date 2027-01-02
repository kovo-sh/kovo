/**
 * C104a W0-B handshake carrier sessions:
 *  - Move 1: the seam vault's `loginPersona` resolves to the 4-state `PersonaLoginOutcome` — `minted` ONLY when the
 *    persona's declared liveness read was denied to the anonymous control and succeeded on the minted session,
 *    `mint_unconfirmed` (never a denial: the generation still registers), `wire_auth_denied`, `mint_fault`;
 *  - Edge E2: every handshake hop (here a `persona_login` liveness read + its anonymous control) lands on the round's
 *    `RoundState.exchanges` under the `auth_handshake` role, minted values masked, counted;
 *  - Edge E3: a cookie-less captured carrier projects to `carrier_isolated` (fresh jar, script `Cookie` dropped,
 *    broker re-auth off), counted; a cookie-setting flow keeps its `anonymous_jar` ride.
 * Hermetic, `$0`, <2s.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { RoundPersonaLoginOutcome } from '../src/server/broker-session-isolation.ts'
import {
  RUN_SESSION_CALLER,
  type RuntimeHttpRequest,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { PersonaLoginConfig } from '../src/domain/persona.ts'
import { seamCredentialVaultPort } from '../src/server/engine/coding-swarm/seam-credential-vault.ts'
import type { V9ProveRoundBroker } from '../src/server/engine/index.ts'
import type {
  PersonaLivenessPair,
  ProveCredentialVaultPort,
} from '../src/server/verify/coding-prove/prove-auth-handshake.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import {
  PERSONA_RIDE_CARRIER_ISOLATED_COUNTER,
  projectPersonaCarrier,
  rideAutoReauth,
} from '../src/server/verify/coding-prove/prove-carrier-projection.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  HANDSHAKE_HOP_ROLE,
  HANDSHAKE_LEDGER_RECORDED_COUNTER,
  remaskHandshakeHops,
} from '../src/server/verify/coding-prove/prove-handshake-ledger.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  hostPersonaSessionSend,
  type HostPersonaSessions,
} from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:41904'
/** A router with no run fact log: nothing to attribute (the hop's custody under test is its carrier, not its fact). */
const UNBOUND_HOP_CUSTODY = {
  evidence: { kind: 'unbound', reason: 'carrier_unit_test' },
  onCounter: () => {},
} as const
const MINTED_SID = 'sid=c104a-generation-session-value'
const LATE_TOKEN = 'late-captured-token-value'

function vaultPersona(loginConfig: PersonaLoginConfig | null): ResolvedPersona {
  return {
    ...{ id: 'alice', handle: 'alice', roleLabel: 'member', originAllowlist: [ORIGIN] },
    ...{ authKind: 'login', headerName: null, loginConfig, secret: 'pw', canaryMarkers: [] },
  }
}

const VERIFY_ME = { verifyPath: '/me' } as PersonaLoginConfig

function vaultOf(
  persona: ResolvedPersona,
  mint: RoundPersonaLoginOutcome,
  counters: string[],
): Extract<ProveCredentialVaultPort, { kind: 'bound' }> {
  const unused = (): never => assert.fail('the vault drives only mintRoundPersonaLogin')
  const broker: V9ProveRoundBroker['broker'] = {
    runtime: liveHostRuntime,
    mintRoundPersonaLogin: async () => mint,
    ...{ acquireQuiesceHold: unused, releaseQuiesceLease: unused, quiesceHoldDeadline: unused },
    ...{ renewQuiesceHold: unused },
    ...{ yieldQuiesceLease: unused },
    ...{ releaseRoundSessionJar: unused, quiesceTelemetry: unused },
    ...{ snapshotQuiesceLease: unused, registerRedeemedTokenDigests: unused },
    ...{ bindRedeemedBearer: unused },
    ...{ openSessionEndingRound: unused, addressesSharedPrincipal: unused },
    ...{ verifyRoundSessions: unused },
  }
  const personas = new Map([[persona.handle, persona]])
  const seam: Parameters<typeof seamCredentialVaultPort>[0] = {
    onEvent: null,
    swarmRuntime: { personas, persistSwarmLead: unused },
    v9ProveRoundBroker: { workerId: 'c104a-worker', broker },
  }
  const port = seamCredentialVaultPort(seam, 'c104a-run', [ORIGIN], n => counters.push(n))
  assert.equal(port.kind, 'bound')
  return port
}

const pair = (anon: number, own: number): PersonaLivenessPair => ({
  anonControl: { exchangeId: 'x-anon', status: anon },
  minted: { exchangeId: 'x-own', status: own },
})
const CALLER = RUN_SESSION_CALLER
const MINTED: RoundPersonaLoginOutcome = { kind: 'minted', headers: { cookie: MINTED_SID } }
const WAITS = new AbortController().signal

describe('C104a Move 1: PersonaLoginOutcome (seam credential vault)', () => {
  it('minted ONLY after a liveness read denied to the anonymous control succeeds', async () => {
    const reads: string[] = []
    const vault = vaultOf(vaultPersona(VERIFY_ME), MINTED, [])
    const out = await vault.loginPersona(
      'alice',
      'k',
      CALLER,
      async url => {
        reads.push(url)
        return pair(401, 200)
      },
      null,
      'r1:1',
      WAITS,
    )
    assert.equal(out.kind, 'minted')
    assert.deepEqual(reads, [`${ORIGIN}/me`])
    assert.ok(out.kind === 'minted' && out.livenessExchange.minted.exchangeId === 'x-own')
  })

  it('mint_unconfirmed when the anon control is not denied, the read is inconclusive, or none is declared', async () => {
    const vault = vaultOf(vaultPersona(VERIFY_ME), MINTED, [])
    const open = await vault.loginPersona(
      'alice',
      'k',
      CALLER,
      async () => pair(200, 200),
      null,
      'r1:1',
      WAITS,
    )
    assert.ok(open.kind === 'mint_unconfirmed' && open.exchange.kind === 'anon_not_denied')
    const moved = await vault.loginPersona(
      'alice',
      'k',
      CALLER,
      async () => pair(401, 302),
      null,
      'r1:1',
      WAITS,
    )
    assert.ok(
      moved.kind === 'mint_unconfirmed' && moved.exchange.kind === 'minted_read_inconclusive',
    )
    let called = false
    const bare = vaultOf(vaultPersona(null), MINTED, [])
    const none = await bare.loginPersona(
      'alice',
      'k',
      CALLER,
      async () => {
        called = true
        return pair(401, 200)
      },
      null,
      'r1:1',
      WAITS,
    )
    assert.ok(none.kind === 'mint_unconfirmed' && none.exchange.kind === 'no_liveness_read')
    assert.equal(called, false, 'no guessed liveness path is ever read')
    assert.ok(none.kind === 'mint_unconfirmed' && none.headers?.['cookie'] === MINTED_SID)
  })

  it('wire_auth_denied when the minted session read is itself auth-denied', async () => {
    const vault = vaultOf(vaultPersona(VERIFY_ME), MINTED, [])
    const out = await vault.loginPersona(
      'alice',
      'k',
      CALLER,
      async () => pair(401, 403),
      null,
      'r1:1',
      WAITS,
    )
    assert.ok(out.kind === 'wire_auth_denied' && out.status === 403)
  })

  it('mint_fault for an absent persona or a failed / unisolatable mint (never a wire denial)', async () => {
    const counters: string[] = []
    const failed = vaultOf(vaultPersona(VERIFY_ME), { kind: 'mint_failed', error: 'e' }, counters)
    const read = async () => assert.fail('a faulted mint is never liveness-read')
    assert.deepEqual(await failed.loginPersona('alice', 'k', CALLER, read, null, 'r1:1', WAITS), {
      kind: 'mint_fault',
      fault: 'mint_failed',
    })
    assert.deepEqual(await failed.loginPersona('bob', 'k', CALLER, read, null, 'r1:1', WAITS), {
      kind: 'mint_fault',
      fault: 'persona_absent',
    })
    const unisolatable = vaultOf(vaultPersona(VERIFY_ME), { kind: 'unisolatable' }, [])
    const out = await unisolatable.loginPersona('alice', 'k', CALLER, read, null, 'r1:1', WAITS)
    assert.ok(out.kind === 'mint_fault' && out.fault === 'unisolatable')
    assert.ok(counters.includes('kernel.credential_vault.login.mint_failed'))
  })
})

describe('C104a Edge E2: handshake ledger on RoundState.exchanges', () => {
  it('a persona_login handshake records the liveness read + anonymous control, minted values masked', async () => {
    const counters = new Map<string, number>()
    const sends: { persona: string; req: RuntimeHttpRequest }[] = []
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      runId: `c104a-ledger-${randomUUID()}`,
      targetOrigin: ORIGIN,
      onCounter: (name: string, n = 1) => void counters.set(name, (counters.get(name) ?? 0) + n),
      send: async (persona, req) => {
        sends.push({ persona, req })
        return persona === 'alice'
          ? { status: 200, headers: {}, body: `{"echo":"${MINTED_SID}"}` }
          : { status: 401, headers: {}, body: LATE_TOKEN }
      },
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      credentialVault: vaultOf(vaultPersona(VERIFY_ME), MINTED, []),
    })
    const { state } = openRoundSandbox(
      core,
      1,
      1,
      { args: {} },
      new Set(),
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    const api = openRoundAuthHandshake(core, state, {})
    const out = await api.loginAs({ kind: 'persona_login', persona: 'alice' }, state.signal)
    assert.equal(out.id, 'alice#g0', JSON.stringify(out))
    const ledger = state.exchanges.filter(e => e.roleTag === HANDSHAKE_HOP_ROLE)
    assert.equal(ledger.length, 2, 'anonymous control + minted liveness read')
    assert.deepEqual(
      ledger.map(e => [e.method, e.path, e.status]),
      [
        ['GET', '/me', 401],
        ['GET', '/me', 200],
      ],
    )
    assert.ok(
      ledger.every(e => e.actorPersona !== 'anonymous'),
      'never a script anon control',
    )
    assert.ok(!JSON.stringify(ledger).includes(MINTED_SID), 'the minted session value is masked')
    assert.ok(
      sends.every(s => s.req.disableAutoReauth === true),
      'a liveness read never re-logs in',
    )
    assert.ok((counters.get(HANDSHAKE_LEDGER_RECORDED_COUNTER) ?? 0) > 0)
    assert.equal(counters.get('coding_prove.auth_handshake.minted_generation'), 1)
    // A credential learned only after its hop was recorded is masked retroactively.
    assert.ok(JSON.stringify(state.exchanges).includes(LATE_TOKEN))
    remaskHandshakeHops(state, new Set(ledger.map(e => e.exchangeId)), new Set([LATE_TOKEN]))
    assert.ok(!JSON.stringify(state.exchanges).includes(LATE_TOKEN))
  })
})

describe('C104a Edge E3: carrier-isolated persona rides', () => {
  const BEARER = 'Bearer c104a-carrier-token-value'

  it('a cookie-less captured carrier projects to carrier_isolated (counted); a cookie flow does not', () => {
    const counters: string[] = []
    const base = {
      persona: 'auth-handshake:api',
      flowJarKey: 'ns:auth-handshake:flow',
      flowHeaders: new Map([['authorization', BEARER]]),
      onCounter: (n: string) => void counters.push(n),
    }
    const isolated = projectPersonaCarrier({
      ...base,
      observed: { lastExchangeId: 'hs7', cookiesSet: false },
    })
    assert.deepEqual(isolated.rides, {
      kind: 'carrier_isolated',
      ownerPersona: 'auth-handshake:api',
      issuanceExchangeId: 'hs7',
      autoReauth: 'disabled',
    })
    assert.notEqual(isolated.jarKey, base.flowJarKey, 'never the flow jar')
    assert.equal(rideAutoReauth(isolated.rides), 'disabled')
    const cookieFlow = projectPersonaCarrier({
      ...base,
      observed: { lastExchangeId: 'hs8', cookiesSet: true },
    })
    assert.deepEqual(cookieFlow, { rides: { kind: 'anonymous_jar' }, jarKey: base.flowJarKey })
    assert.equal(rideAutoReauth(cookieFlow.rides), 'broker')
    assert.deepEqual(counters, [PERSONA_RIDE_CARRIER_ISOLATED_COUNTER])
  })

  it('a carrier_isolated send carries only the carrier: script Cookie dropped, broker re-auth off', async () => {
    const sent: { persona: string; req: RuntimeHttpRequest }[] = []
    const sessions: HostPersonaSessions = new Map()
    const send = hostPersonaSessionSend(
      async (persona, req) => {
        sent.push({ persona, req })
        return { status: 200, headers: {}, body: `token ${BEARER}` }
      },
      sessions,
      UNBOUND_HOP_CUSTODY,
    )
    sessions.set('auth-handshake:api', {
      kind: 'registered',
      incarnation: {
        tenant: null,
        role: null,
        fingerprint: null,
        creationSeq: 0,
        previous: null,
        mintedBearer: { kind: 'none' as const },
      },
      rides: {
        kind: 'carrier_isolated',
        ownerPersona: 'auth-handshake:api',
        issuanceExchangeId: 'hs7',
        autoReauth: 'disabled',
      },
      jarKey: 'ns:auth-handshake:flow:carrier',
      headerOrigin: ORIGIN,
      headers: new Map([['authorization', BEARER]]),
      secrets: new Set([BEARER]),
      owner: {} as never,
    })
    const res = await send(
      'auth-handshake:api',
      {
        round: { kind: 'no_round', reason: 'test' },
        method: 'GET',
        url: `${ORIGIN}/api/items`,
        headers: { Cookie: 'sid=vault-cookie-value', 'x-a': '1' },
        hopCustody: 'isolated_prove',
      },
      new AbortController().signal,
    )
    assert.equal(sent.length, 1)
    const [{ persona, req }] = sent as [{ persona: string; req: RuntimeHttpRequest }]
    assert.equal(persona, 'anonymous')
    assert.deepEqual(req.headers, { 'x-a': '1', authorization: BEARER })
    assert.equal(req.disableAutoReauth, true)
    assert.equal(req.session, 'ns:auth-handshake:flow:carrier')
    assert.ok(!res.body.includes(BEARER), 'the carrier is masked out of the response')
  })
})
