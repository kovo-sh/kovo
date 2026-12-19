/**
 * C92 M1: frozen per-login session generations and the account-custody partition of the session shield.
 *
 *  - Own credential values are masked by PROVENANCE (every value the login minted, minus the shared never-credential
 *    wire grammar), never by a header-name wordlist; each isolated login is a frozen generation (`G0`, re-login `G1`).
 *  - Isolation is structural (`control` role, `upstream_login` scope, role-less named session): label text is never read.
 *  - `shared_immutable` scan persona accounts keep the logout / rotation / teardown shield; a hop granted
 *    `round_owned_rotatable` on the wire (no persona, no host-custody value on any carrier) rotates freely and is
 *    recorded as `broker.session_guard.round_owned_admitted`. Clean twins: a vault value smuggled into an unbound hop
 *    stays shielded; persona hops never become round-owned.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import {
  mintSessionGeneration,
  ROUND_OWNED_ADMITTED_EVENT,
  SHARED_IMMUTABLE_ACCOUNT,
  sessionOwnSecrets,
  UNBOUND_DECLARED_ACCOUNT,
  UNADDRESSED_SHARED_PRINCIPAL,
} from '../src/server/boundary/transport/broker-session-generations.ts'
import { sessionGuardOutcome } from '../src/server/boundary/transport/session-destructive-path.ts'
import {
  NO_SESSION_END_BODY,
  unboundRequestAccountCustody,
  SHARED_SESSION_END_CUSTODY,
  UNHELD_ISOLATED_REVOCATION,
} from '../src/server/boundary/transport/session-end-carriers.ts'
import {
  IsolatedSessionCache,
  resolveIsolatedSessionKey,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'

const values = (headers: Record<string, string>): string[] =>
  sessionOwnSecrets('t', headers).map(secret => secret.value)

const jsonHop = (text: string) => ({
  pathAndQuery: '/account/change-password',
  body: { kind: 'json' as const, text },
  callerHeaders: {},
})

describe('provenance-masked own credential values', () => {
  test('every minted credential-capable header is own custody, whatever its name', () => {
    assert.deepEqual(values({ 'Private-Token': 'pt-1234567890' }), ['pt-1234567890'])
    assert.deepEqual(values({ apikey: 'k-abcdef' }), ['k-abcdef'])
    assert.deepEqual(values({ Authorization: 'Bearer tok-abcdef12' }), [
      'Bearer tok-abcdef12',
      'tok-abcdef12',
    ])
    assert.deepEqual(values({ Cookie: 'sid=sess-0123456789; theme=dark' }), ['sess-0123456789'])
  })

  test('clean twin: never-credential wire grammar (tenant / CSRF / negotiation) is never own custody', () => {
    assert.deepEqual(
      values({
        'X-Tenant-Id': 'tenant-acme-01',
        'X-CSRF-Token': 'csrf-nonce-1',
        Accept: 'application/json',
      }),
      [],
    )
  })
})

describe('frozen per-login generations', () => {
  test('a generation is frozen and labelled by its login ordinal', () => {
    const g0 = mintSessionGeneration({
      ordinal: 0,
      personaHandle: 'alice',
      mintedAt: 1,
      headers: { Authorization: 'Bearer g0-token-aaaa' },
      loginObserved: [],
    })
    assert.equal(g0.label, 'G0')
    assert.ok(
      Object.isFrozen(g0) && Object.isFrozen(g0.ownSecrets) && Object.isFrozen(g0.ownSecrets[0]),
    )
    assert.match(g0.ownSecrets[0]!.placeholder, /^\[redacted:isolated:alice:G0:authorization\]$/)
    assert.throws(
      () =>
        mintSessionGeneration({
          ...{ ordinal: -1, personaHandle: 'a', mintedAt: 1, headers: {}, loginObserved: [] },
        }),
      RangeError,
    )
  })

  test('cache: first login is G0, a re-mint after eviction is G1, run disposal restarts at G0', async () => {
    const cache = new IsolatedSessionCache()
    let n = 0
    const mint = async () => ({ headers: { Authorization: `Bearer login-${++n}-token` } })
    const key = {
      runId: 'run-gen',
      sessionKey: 'session:a1:x',
      personaHandle: 'alice',
      origin: 'https://a.test',
    }
    const label = async (): Promise<string> => {
      const outcome = await cache.getOrMint(key, mint)
      assert.equal(outcome.kind, 'session')
      return outcome.kind === 'session' ? outcome.lookup.generation.label : ''
    }
    assert.equal(await label(), 'G0')
    assert.equal(await label(), 'G0', 'a cache hit is the same frozen generation')
    cache.evictEntry(key.runId, key.sessionKey, key.personaHandle, key.origin)
    assert.equal(await label(), 'G1')
    cache.disposeRun(key.runId)
    assert.equal(await label(), 'G0')
  })
})

describe('structural isolation (no label wordlist)', () => {
  const opts = { personaHandle: 'alice' }
  test('a role-bound named session never isolates on its label text', () => {
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'probe', session: 'control-1' }, opts),
      null,
    )
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'setup', session: 'fresh_iso' }, opts),
      null,
    )
  })
  test('control role, upstream-login scope and role-less named sessions isolate', () => {
    const login = upstreamLoginSessionKey('r1:2')
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'probe', session: login }, opts),
      `session:default:${login}`,
    )
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'cleanup', session: login }, opts),
      null,
    )
    assert.ok(resolveIsolatedSessionKey({ sessionGroupRole: 'control', session: 'x' }, opts))
    assert.equal(
      resolveIsolatedSessionKey({ session: 'anything' }, opts),
      'session:default:anything',
    )
  })
})

describe('account-custody partition of the shield', () => {
  const verdict = (account: Parameters<typeof sessionGuardOutcome>[0]['account'], path: string) =>
    sessionGuardOutcome({
      account,
      request: { pathAndQuery: path, body: NO_SESSION_END_BODY, callerHeaders: {} },
      method: 'POST',
      allowSessionDestructive: false,
      hasAuthMutation: false,
      session: SHARED_SESSION_END_CUSTODY,
      revocation: UNHELD_ISOLATED_REVOCATION,
    })
  test('shared_immutable keeps rotation, teardown and logout shielded', () => {
    for (const path of ['/account/change-password', '/api/tokens/revoke-all', '/logout'])
      assert.equal(verdict(SHARED_IMMUTABLE_ACCOUNT, path).kind, 'blocked', path)
  })
  test('round_owned_rotatable rotates freely; unbound_declared defers to the wire', () => {
    const rotatable = unboundRequestAccountCustody(
      { pathAndQuery: '/account/change-password', body: NO_SESSION_END_BODY, callerHeaders: {} },
      [],
      UNADDRESSED_SHARED_PRINCIPAL,
    )
    assert.deepEqual(verdict(rotatable, '/account/change-password'), {
      kind: 'round_owned_admitted',
      effect: 'account_wide_teardown',
    })
    assert.deepEqual(verdict(rotatable, '/logout'), {
      kind: 'round_owned_admitted',
      effect: 'single_session_end',
    })
    assert.equal(verdict(UNBOUND_DECLARED_ACCOUNT, '/account/change-password').kind, 'admitted')
    assert.equal(
      verdict(rotatable, '/settings').kind,
      'admitted',
      'non-destructive: no grant needed',
    )
  })
  test('clean twin: an unbound hop carrying a host-custody value is shared_immutable', () => {
    const custody = [{ placeholder: '[redacted:p]', value: 'vault-secret-123' }]
    assert.equal(
      unboundRequestAccountCustody(
        jsonHop('{"token":"vault-secret-123"}'),
        custody,
        UNADDRESSED_SHARED_PRINCIPAL,
      ).kind,
      'shared_immutable',
    )
    assert.equal(
      unboundRequestAccountCustody(
        jsonHop('{"token":"wire-minted-9"}'),
        custody,
        UNADDRESSED_SHARED_PRINCIPAL,
      ).kind,
      'round_owned_rotatable',
    )
  })
})

describe('broker end to end', () => {
  const ORIGIN = 'https://app.generations.example'
  const ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
  const VAULT_TOKEN = 'vault_tok_cccccccccccc'
  function harness() {
    const runId = `run-${randomUUID()}`
    const persona: ResolvedPersona = {
      ...{ id: 'persona-alice', handle: 'alice', roleLabel: 'member', originAllowlist: [ORIGIN] },
      ...{ authKind: 'bearer', headerName: null, secret: VAULT_TOKEN, canaryMarkers: [] },
    }
    const grant: Grant = {
      ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
      ...{
        canRead: (o: string) => o === ORIGIN,
        audit: () => {},
        isStateChangeApproved: () => true,
      },
      personas: new Map([['alice', persona]]),
    }
    const wire: string[] = []
    const events: { kind: string; detail: unknown }[] = []
    const broker = new RequestBroker({
      resolve: async () => [ADDR],
      storage: {
        event: (_run: string | null, kind: string, _m: string, detail: unknown) =>
          void events.push({ kind, detail }),
      } as never,
      transport: async url => {
        wire.push(url.pathname)
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
      },
    })
    const send = (req: {
      method: 'POST'
      pathAndQuery: string
      persona?: string
      headers?: Record<string, string>
      body?: string
    }) =>
      broker.executeHttp(
        { origin: ORIGIN, runId, assignmentId: 'a1', ...req },
        grant,
        AbortSignal.timeout(2_000),
      )
    return { wire, events, send, dispose: () => broker.disposeRun(runId) }
  }

  test('a wire-minted round account rotates its own password; the grant is recorded', async t => {
    const h = harness()
    t.after(h.dispose)
    const res = await h.send({
      method: 'POST',
      pathAndQuery: '/account/change-password',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'round-pw-1', newPassword: 'round-pw-2' }),
    })
    assert.equal(res.status, 200)
    assert.deepEqual(h.wire, ['/account/change-password'])
    const granted = h.events.filter(e => e.kind === ROUND_OWNED_ADMITTED_EVENT)
    assert.equal(granted.length, 1)
    assert.deepEqual((granted[0]!.detail as { effect: string }).effect, 'account_wide_teardown')
  })

  test('clean twins: the scan persona and a smuggled vault value stay shielded before the wire', async t => {
    const h = harness()
    t.after(h.dispose)
    const shielded = (err: unknown): boolean =>
      err instanceof BrokerDenied && /self-credential rotation/.test(err.message)
    await assert.rejects(
      h.send({ method: 'POST', pathAndQuery: '/account/change-password', persona: 'alice' }),
      shielded,
    )
    await assert.rejects(
      h.send({
        method: 'POST',
        pathAndQuery: '/account/change-password',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: VAULT_TOKEN }),
      }),
      shielded,
    )
    assert.deepEqual(h.wire, [])
    assert.equal(h.events.filter(e => e.kind === ROUND_OWNED_ADMITTED_EVENT).length, 0)
  })
})
