/**
 * `round_owned_account` narrowing: a destructive hop riding NO persona and carrying no host-custody credential value
 * (`round_owned_rotatable`) is still refused when its target names a shared scan persona's differentially attested own
 * principal id (`DELETE /users/<sharedId>/sessions`): the effect lands on that persona's account, whatever the caller
 * authenticates as. Another principal's id (a wire-minted round account) keeps the round-owned grant.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  BrokerDenied,
  type Grant,
  type PublicAddress,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  ROUND_OWNED_ADMITTED_EVENT,
  roundOwnedRotatableAccount,
  UNADDRESSED_SHARED_PRINCIPAL,
} from '../src/server/boundary/transport/broker-session-generations.ts'
import { PersonaSelfPrincipalLedger } from '../src/server/boundary/transport/persona-self-principal.ts'
import { sessionGuardOutcome } from '../src/server/boundary/transport/session-destructive-path.ts'
import {
  NO_SESSION_END_BODY,
  SHARED_SESSION_END_CUSTODY,
  UNHELD_ISOLATED_REVOCATION,
} from '../src/server/boundary/transport/session-end-carriers.ts'

const ORIGIN = 'https://app-a.principal.example'
const IDS = { alice: 'usr-alice-7f3a9c', bob: 'usr-bob-2e8d41' }
const TOKENS = { alice: 'tok_alice_aaaaaaaaaaaa', bob: 'tok_bob_bbbbbbbbbbbb' }

describe('PersonaSelfPrincipalLedger.sharedPrincipalAddressedBy', () => {
  test('names the persona whose attested own id the path carries, in its run only', () => {
    const ledger = new PersonaSelfPrincipalLedger()
    const host = { event: () => undefined }
    for (const handle of ['alice', 'bob'] as const)
      ledger.observe(
        {
          runKey: 'run-a',
          handle,
          origin: ORIGIN,
          pathAndQuery: '/api/me',
          method: 'GET',
          status: 200,
        },
        { body: JSON.stringify({ id: IDS[handle] }), mediaType: 'application/json' },
        host,
      )
    assert.deepEqual(ledger.sharedPrincipalAddressedBy('run-a', `/users/${IDS.alice}/sessions`), {
      kind: 'addressed',
      handle: 'alice',
    })
    assert.deepEqual(
      ledger.sharedPrincipalAddressedBy('run-a', '/users/usr-round-owned-91/sessions'),
      UNADDRESSED_SHARED_PRINCIPAL,
    )
    assert.deepEqual(
      ledger.sharedPrincipalAddressedBy('run-b', `/users/${IDS.alice}/sessions`),
      UNADDRESSED_SHARED_PRINCIPAL,
    )
  })
})

describe('sessionGuardOutcome: a round-owned hop addressing a shared principal', () => {
  const judge = (account: ReturnType<typeof roundOwnedRotatableAccount>, path: string) =>
    sessionGuardOutcome({
      account,
      request: { pathAndQuery: path, body: NO_SESSION_END_BODY, callerHeaders: {} },
      method: 'DELETE',
      allowSessionDestructive: false,
      hasAuthMutation: false,
      session: SHARED_SESSION_END_CUSTODY,
      revocation: UNHELD_ISOLATED_REVOCATION,
    })

  test('DELETE /users/<sharedId>/sessions is refused; another principal keeps the round-owned grant', () => {
    const path = `/users/${IDS.alice}/sessions`
    assert.deepEqual(
      judge(roundOwnedRotatableAccount({ kind: 'addressed', handle: 'alice' }), path),
      {
        kind: 'blocked',
      },
    )
    assert.equal(
      judge(roundOwnedRotatableAccount(UNADDRESSED_SHARED_PRINCIPAL), path).kind,
      'round_owned_admitted',
    )
  })
})

describe('broker end to end', () => {
  const ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
  const personaOf = (handle: 'alice' | 'bob'): ResolvedPersona => ({
    ...{ id: `persona-${handle}`, handle, roleLabel: 'member', originAllowlist: [ORIGIN] },
    ...{ authKind: 'bearer', headerName: null, secret: TOKENS[handle], canaryMarkers: [] },
  })

  function harness() {
    const runId = `run-${randomUUID()}`
    const grant: Grant = {
      ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
      ...{
        canRead: (o: string) => o === ORIGIN,
        audit: () => {},
        isStateChangeApproved: () => true,
      },
      personas: new Map([
        ['alice', personaOf('alice')],
        ['bob', personaOf('bob')],
      ]),
    }
    const wire: string[] = []
    const events: string[] = []
    const broker = new RequestBroker({
      resolve: async () => [ADDR],
      storage: { event: (_run: string | null, kind: string) => void events.push(kind) } as never,
      transport: async (url, _addr, _signal, req) => {
        wire.push(`${req?.method ?? 'GET'} ${url.pathname}`)
        const auth = Object.entries(req?.headers ?? {}).find(
          ([k]) => k.toLowerCase() === 'authorization',
        )?.[1]
        const who = (['alice', 'bob'] as const).find(h => auth === `Bearer ${TOKENS[h]}`)
        const body = url.pathname === '/api/me' && who ? { id: IDS[who] } : { ok: true }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        }
      },
    })
    const send = (method: 'GET' | 'DELETE', pathAndQuery: string, persona?: string) =>
      broker.executeHttp(
        {
          origin: ORIGIN,
          runId,
          assignmentId: 'a1',
          method,
          pathAndQuery,
          ...(persona ? { persona } : {}),
        },
        grant,
        AbortSignal.timeout(2_000),
      )
    return { wire, events, send, dispose: () => broker.disposeRun(runId) }
  }

  test('an anonymous DELETE of a shared persona principal sessions never reaches the wire', async t => {
    const h = harness()
    t.after(h.dispose)
    // Differential attestation: two personas read the same caller-relative path and get different ids.
    await h.send('GET', '/api/me', 'alice')
    await h.send('GET', '/api/me', 'bob')
    await assert.rejects(
      h.send('DELETE', `/users/${IDS.alice}/sessions`),
      err => err instanceof BrokerDenied,
    )
    assert.ok(!h.wire.includes(`DELETE /users/${IDS.alice}/sessions`), h.wire.join(', '))
    assert.equal(h.events.filter(e => e === ROUND_OWNED_ADMITTED_EVENT).length, 0)
    // Clean twin: a wire-minted round account's principal keeps the round-owned grant.
    assert.equal((await h.send('DELETE', '/users/usr-round-owned-91/sessions')).status, 200)
    assert.equal(h.events.filter(e => e === ROUND_OWNED_ADMITTED_EVENT).length, 1)
  })
})
