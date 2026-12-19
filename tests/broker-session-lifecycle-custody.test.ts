/**
 * Broker lifecycle custody (Auth Broker Gap 2): positive + clean-twin pins for
 *  1. `egress_no_address`: a DNS-pinned hop with no dialable validated address fails closed with a typed code;
 *  2. `round_owned_account`: a round-owned hop's account sub-judgement in `sessionGuardOutcome`;
 *  3. typed principal match: a cross-principal revocation's caller credential headers are attributed to the target
 *     generation by provenance, never by comparing the caller's own header values against themselves;
 *  4. the `credential_redemption` redeemed token leaf sealed to `(run, round, origin)`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { UNADDRESSED_SHARED_PRINCIPAL } from '../src/server/boundary/transport/broker-session-generations.ts'
import { preferredPinnedAddress } from '../src/server/boundary/transport/broker-helpers.ts'
import { BrokerDenied, type PublicAddress } from '../src/server/boundary/transport/broker-types.ts'
import { sessionGuardOutcome } from '../src/server/boundary/transport/session-destructive-path.ts'
import {
  type IsolatedRevocationCustody,
  isolatedGenerationId,
  isolatedRevocationTarget,
  SHARED_SESSION_END_CUSTODY,
  type SessionEndRequest,
  unboundRequestAccountCustody,
} from '../src/server/boundary/transport/session-end-carriers.ts'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveEvidenceBinding } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  shapeSessionLifecycle,
  type SessionLifecycleRound,
} from '../src/server/verify/coding-prove/prove-protocol-session-lifecycle.ts'
import { contractOf } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { oracleModeContractsOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  roundSessionLifecycleOf,
  sealRedeemedTokenLeafPath,
  sessionEndingPersonaSession,
  type SessionLifecycleRunCustody,
} from '../src/server/verify/coding-prove/prove-session-lifecycle-custody.ts'
import { transportReasonCodeOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'

describe('preferredPinnedAddress: egress_no_address', () => {
  const v4: PublicAddress = { address: '93.184.216.34', family: 4 }
  const v6: PublicAddress = { address: '2606:2800:220:1::1', family: 6 }

  test('positive: IPv4 preferred, IPv6 when only IPv6 is dialable', () => {
    assert.deepEqual(preferredPinnedAddress([v6, v4]), v4)
    assert.deepEqual(preferredPinnedAddress([v6]), v6)
    assert.deepEqual(preferredPinnedAddress([{ address: 'not-an-ip', family: 4 }, v6]), v6)
  })

  test('clean twins: empty, malformed and family-mismatched sets fail closed as egress_no_address', () => {
    const sets: readonly PublicAddress[][] = [
      [],
      [{ address: '', family: 4 }],
      [{ address: 'app.example', family: 4 }],
      [{ address: '93.184.216.34', family: 6 }],
      [{ address: '::1', family: 4 }],
    ]
    for (const set of sets) {
      let err: unknown
      assert.throws(
        () => preferredPinnedAddress(set),
        (e: unknown) => ((err = e), true),
      )
      assert.ok(err instanceof BrokerDenied, JSON.stringify(set))
      assert.equal(err.reasonCode, 'egress_no_address')
      assert.equal(transportReasonCodeOf(err), 'egress_no_address', 'surfaced to the prove script')
    }
  })
})

const GEN_TOKEN = 'gen_tok_round_owned_0001'
const VAULT_TOKEN = 'vault_tok_cccccccccccc'
const G0 = isolatedGenerationId({ personaHandle: 'alice', entryHandle: 'h', label: 'G0' })
const held: IsolatedRevocationCustody = {
  kind: 'held',
  roundOwnedGenerations: new Map([[G0, new Set([GEN_TOKEN])]]),
  hostCustody: [{ placeholder: '[redacted:alice]', value: VAULT_TOKEN }],
}

describe('sessionGuardOutcome: round_owned_account vs round_owned_generation', () => {
  const judge = (path: string, body: unknown) => {
    const request: SessionEndRequest = {
      pathAndQuery: path,
      body: { kind: 'json', text: JSON.stringify(body) },
      callerHeaders: { authorization: 'Bearer wire_minted_round_account_tok' },
    }
    return sessionGuardOutcome({
      account: unboundRequestAccountCustody(
        request,
        held.hostCustody,
        UNADDRESSED_SHARED_PRINCIPAL,
      ),
      request,
      method: 'POST',
      allowSessionDestructive: false,
      hasAuthMutation: false,
      session: SHARED_SESSION_END_CUSTODY,
      revocation: held,
    })
  }

  test('positive: a wire-minted round-owned account may tear itself down', () => {
    assert.deepEqual(judge('/account/change-password', { confirm: 'yes' }), {
      kind: 'round_owned_admitted',
      effect: 'account_wide_teardown',
    })
  })

  test("clean twin: a round-owned generation's credential is judged as the persona account", () => {
    assert.equal(judge('/account/change-password', { token: GEN_TOKEN }).kind, 'blocked')
  })
})

describe('isolatedRevocationTarget: typed principal match', () => {
  const logout = (callerHeaders: Record<string, string>): SessionEndRequest => ({
    pathAndQuery: '/logout',
    body: { kind: 'none' },
    callerHeaders,
  })
  const custody = held as Extract<IsolatedRevocationCustody, { kind: 'held' }>

  test("positive: a credential header carrying the target generation's minted value", () => {
    assert.equal(
      isolatedRevocationTarget(logout({ authorization: `Bearer ${GEN_TOKEN}` }), custody),
      G0,
    )
    assert.equal(isolatedRevocationTarget(logout({ cookie: `sid=${GEN_TOKEN}` }), custody), G0)
  })

  test('clean twin: a second credential header naming another principal fails closed', () => {
    const headers = { cookie: `sid=${GEN_TOKEN}`, authorization: 'Bearer other_principal_tok_9' }
    assert.equal(isolatedRevocationTarget(logout(headers), custody), null)
  })
})

describe('credential_redemption: redeemed token leaf sealed to (run, round, origin)', () => {
  const ORIGIN = 'https://app-a.example'
  const ROLES = [
    'actorBaselineDenied',
    'anonControl',
    'leakWrite',
    'wrongSecretControl',
    'redeem',
    'ownRedeem',
    'ownProbe',
    'probe',
  ] as const
  const exchangeOf = (role: string, origin = ORIGIN): RecordedProveExchange =>
    ({ exchangeId: `ex-${role}`, origin, roleTag: role }) as unknown as RecordedProveExchange
  const recorded = (ids: readonly string[]): ProveEvidenceBinding => ({
    kind: 'recorded',
    factLog: {} as HostFactLog,
    recordedIds: new Set(ids),
  })
  const roundOf = (
    exchanges: RecordedProveExchange[],
    patch: Partial<SessionLifecycleRunCustody> = {},
  ): SessionLifecycleRound => ({
    contract: contractOf('credential_redemption'),
    armOf: ex => ({ exchangeId: ex.exchangeId }) as unknown as ProtocolReadArm,
    exchanges,
    privilegeOf: () => 'low',
    pathParam: key => (key === 'secretLeafPath' ? ['client_secret'] : ['access_token']),
    custody: {
      runId: 'run-1',
      round: 1,
      evidence: recorded(exchanges.map(e => e.exchangeId)),
      roundExchanges: exchanges,
      ...patch,
    },
  })
  const gapOf = (shaped: ReturnType<typeof shapeSessionLifecycle>): string | null =>
    shaped !== null && 'gap' in shaped ? shaped.gap : null

  test('positive: a same-run, same-round, same-origin chain shapes the sealed leaf path', () => {
    const shaped = shapeSessionLifecycle(
      'credential_redemption',
      roundOf(ROLES.map(r => exchangeOf(r))),
    )
    assert.ok(shaped !== null && !('gap' in shaped))
    const { input } = shaped.request as { input: { input: { secretLeafPath: readonly string[] } } }
    assert.deepEqual(input.input.secretLeafPath, ['client_secret'])
  })

  test('clean twin: a cross-origin redeem fails closed', () => {
    const exchanges = ROLES.map(r =>
      exchangeOf(r, r === 'redeem' ? 'https://app-b.example' : ORIGIN),
    )
    const gap = gapOf(shapeSessionLifecycle('credential_redemption', roundOf(exchanges)))
    assert.match(gap ?? '', /arm 'redeem' left the leaked token's origin/)
  })

  test('clean twin: an arm from another round fails closed', () => {
    const exchanges = ROLES.map(r => exchangeOf(r))
    const other = exchanges.filter(e => e.roleTag !== 'probe')
    const gap = gapOf(
      shapeSessionLifecycle('credential_redemption', roundOf(exchanges, { roundExchanges: other })),
    )
    assert.match(gap ?? '', /arm 'probe' is not an exchange of proof round 1/)
  })

  test('clean twins: unrecorded and unbound fact logs seal nothing', () => {
    const exchanges = ROLES.map(r => exchangeOf(r))
    const leak = exchanges.find(e => e.roleTag === 'leakWrite')
    assert.ok(leak)
    const chain = exchanges.map(exchange => ({ role: exchange.roleTag ?? '', exchange }))
    const base = { runId: 'run-1', round: 1, roundExchanges: exchanges }
    const unrecorded = recorded(
      exchanges.filter(e => e.roleTag !== 'leakWrite').map(e => e.exchangeId),
    )
    const outcomes = [
      sealRedeemedTokenLeafPath({ ...base, evidence: unrecorded }, leak, chain, ['s']),
      sealRedeemedTokenLeafPath(
        { ...base, evidence: { kind: 'unbound', reason: 'no fact log' } },
        leak,
        chain,
        ['s'],
      ),
    ]
    for (const outcome of outcomes) {
      assert.equal(outcome.kind, 'unsealed')
      assert.equal(outcome.kind === 'unsealed' && outcome.breach, 'cross_run')
    }
  })
})

describe('roundSessionLifecycleOf: which rounds ride per-round upstream logins', () => {
  const lifecycleOf = (oracle: string, mode: string | undefined) =>
    roundSessionLifecycleOf(oracleModeContractsOf(oracle, mode))

  test('session-ending contracts: temporal revocation and forced_session_invalidation', () => {
    const fsi = lifecycleOf('forced_session_invalidation', 'isolated_generation_target')
    assert.equal(fsi.kind, 'session_ending')
    if (fsi.kind !== 'session_ending') return
    assert.equal(fsi.endingRole, 'victimAfter')
    // An FSI persona may be the victim: no bound `revocationKind` moves it onto the plain round jar.
    for (const kind of ['grant_revoke', 'share_revoke', 'logout', undefined])
      assert.equal(sessionEndingPersonaSession(fsi, kind), 'upstream_login')
    const revocation = lifecycleOf('temporal_revocation', 'same_surface_reuse')
    assert.equal(revocation.kind, 'session_ending')
    if (revocation.kind !== 'session_ending') return
    assert.equal(sessionEndingPersonaSession(revocation, ' grant_revoke '), 'round_jar')
    assert.equal(sessionEndingPersonaSession(revocation, 'logout'), 'upstream_login')
    assert.equal(sessionEndingPersonaSession(revocation, 'not-a-kind'), 'upstream_login')
  })

  test('clean twins: credential_redemption and step_up_bypass preserve the existing session', () => {
    assert.deepEqual(lifecycleOf('credential_redemption', 'leaked_secret'), {
      kind: 'session_preserving',
    })
    assert.deepEqual(lifecycleOf('protocol_state', 'step_up_bypass'), {
      kind: 'session_preserving',
    })
  })
})
