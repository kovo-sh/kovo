/**
 * 30m–60m durability suite (synthetic, < 5s): batched WAL transcript commits under concurrent workers and soft-200
 * RPC session-expiry reauth with the `PersonaSessionKeeper`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'
import {
  createV9DurableTranscriptWriter,
  type Option7TurnEntry,
} from '../src/server/engine/live-transcript-writer.ts'
import { detectSessionExpiry } from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaSessionKeeper } from '../src/server/boundary/auth/session-liveness.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { SOFT200_RPC_REAUTH_CHECKED_EVENT } from '../src/server/boundary/transport/broker-exchange-stages.ts'

const entry = (
  callId: string,
  tool: string,
  args: Record<string, unknown>,
  result: unknown,
): Option7TurnEntry => ({
  callId,
  tool,
  arguments: args,
  result: typeof result === 'string' ? result : JSON.stringify(result),
})

describe('batched WAL transcript commits', () => {
  it('persists 100% of 200 concurrent worker turns on close in batched transactions', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-wal-batch-'))
    try {
      const writer = createV9DurableTranscriptWriter({
        directory: dir,
        sessionId: 'session-wal-batch',
      })
      await Promise.all(
        Array.from({ length: 25 }, async (_, w) => {
          for (let turn = 1; turn <= 8; turn += 1) {
            writer.recordTurn({
              assetId: 'swarm:hunter',
              branchId: `w${w}`,
              turn,
              turnsExecuted: turn,
              text: `worker ${w} turn ${turn}`,
              entries: [entry(`w${w}_${turn}`, 'http_send', { method: 'GET' }, { ok: true })],
            })
            await Promise.resolve()
          }
        }),
      )
      await writer.close()
      assert.equal(writer.turnsWritten(), 200)
      const db = new DatabaseSync(writer.sessionPath, { readOnly: true })
      try {
        const tables = db
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
          .all() as Array<{ name: string }>
        const entries = tables.find(t => /entries$/.test(t.name))!.name
        const row = db.prepare(`SELECT COUNT(*) AS n FROM ${entries}`).get() as { n: number }
        assert.equal(Number(row.n), 200)
      } finally {
        db.close()
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('soft-200 RPC session expiry', () => {
  it('detects GraphQL / tRPC envelopes and a Next.js action redirect to the login page', () => {
    const json = { 'content-type': 'application/json' }
    const gql = JSON.stringify({
      data: null,
      errors: [{ message: 'x', extensions: { code: 'UNAUTHENTICATED' } }],
    })
    const trpc = JSON.stringify([
      { error: { json: { message: 'x', data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } },
    ])
    assert.equal(
      detectSessionExpiry({ status: 200, headers: json, body: gql }).reason,
      'protocol_unauthenticated',
    )
    assert.equal(
      detectSessionExpiry({ status: 200, headers: json, body: trpc }).reason,
      'protocol_unauthenticated',
    )
    const action = { method: 'POST', pathAndQuery: '/dashboard', headers: { 'next-action': 'a1' } }
    const actionRedirect = { 'x-action-redirect': '/login;push' }
    const loginUrl = 'https://app.durability.example/login'
    const requestOrigin = new URL(loginUrl).origin
    assert.equal(
      detectSessionExpiry({
        status: 200,
        headers: actionRedirect,
        body: '',
        request: action,
        loginUrl,
        requestOrigin,
      }).expired,
      true,
    )
    const rsc = { method: 'GET', pathAndQuery: '/dashboard', headers: { rsc: '1' } }
    const next = detectSessionExpiry({
      status: 200,
      headers: { 'x-nextjs-redirect': '/login' },
      body: '',
      request: rsc,
      loginUrl,
      requestOrigin,
    })
    assert.equal(next.reason, 'rpc_login_redirect')
    assert.equal(
      detectSessionExpiry({
        status: 200,
        headers: { 'x-nextjs-redirect': '/login' },
        body: '',
        loginUrl,
        requestOrigin,
      }).expired,
      false,
    )
    const elsewhere = detectSessionExpiry({
      status: 200,
      headers: { 'x-nextjs-redirect': '/items/3' },
      body: '',
      request: rsc,
      loginUrl,
      requestOrigin,
    })
    assert.equal(elsewhere.expired, false)
  })

  it('keeper refreshes only unexpected soft-200 failures, paces them, and single-flights refreshes', async () => {
    let now = 0
    const keeper = new PersonaSessionKeeper({ now: () => now })
    assert.equal(keeper.gate('run\0p', 'T1', 'soft200').refresh, false)
    keeper.noteSuccess('run\0p', 'T2')
    assert.equal(keeper.gate('run\0p', 'T2', 'soft200').reason, 'known_good_template')
    now += 1_000
    assert.equal(keeper.gate('run\0p', 'T2', 'soft200').reason, 'paced')
    assert.equal(keeper.gate('run\0p', 'T9', 'status').refresh, true)
    let runs = 0
    const run = async () => {
      runs += 1
      await new Promise(r => setTimeout(r, 5))
      return { ok: true }
    }
    const joined = await Promise.all([
      keeper.refresh('run\0p', run, undefined),
      keeper.refresh('run\0p', run, undefined),
      keeper.refresh('run\0p', run, undefined),
    ])
    assert.equal(runs, 1)
    assert.equal(joined.filter(j => j.joined).length, 2)
  })

  it('broker re-authenticates on a soft-200 RSC redirect of a previously-2xx template only', async t => {
    const origin = 'https://app.durability.example'
    let validToken = 'tok_v1_abcdef1234567890'
    let reauthCalls = 0
    const events: string[] = []
    const persona: ResolvedPersona = {
      id: 'persona-member',
      handle: 'member',
      roleLabel: 'member',
      originAllowlist: [origin],
      authKind: 'login',
      loginConfig: { adapter: 'json', loginUrl: `${origin}/login` },
      headerName: 'Authorization',
      secret: 'pw',
      canaryMarkers: [],
      session: { headerType: 'bearer', value: validToken, adapterUsed: 'json' },
    }
    const broker = new RequestBroker({
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      reauth: async () => {
        reauthCalls += 1
        persona.session = {
          headerType: 'bearer',
          value: validToken,
          adapterUsed: 'json',
          updatedAt: Date.now(),
        }
        return { kind: 'refreshed' } as const
      },
      transport: async (_url, _addr, _sig, opts) => {
        const auth = opts?.headers?.Authorization ?? opts?.headers?.authorization ?? ''
        if (auth === `Bearer ${validToken}`)
          return { status: 200, headers: { 'content-type': 'text/x-component' }, body: '0:{}' }
        return {
          status: 200,
          headers: { 'x-nextjs-redirect': '/login', 'content-type': 'text/x-component' },
          body: '',
        }
      },
    })
    t.after(() => broker.closeTransport())
    const grant: Grant = {
      origin,
      tier: 2,
      allowLocalLab: false,
      maxRpsPerOrigin: 50,
      canRead: o => o === origin,
      audit: () => {},
      personas: new Map([['member', persona]]),
      storage: {
        event: (_run: unknown, kind: string) => events.push(kind),
      } as unknown as Grant['storage'],
    }
    const send = (path: string) =>
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: path,
          persona: 'member',
          headers: { rsc: '1' },
        },
        grant,
        AbortSignal.timeout(5_000),
      )
    const ok = await send('/dashboard')
    assert.equal(ok.body, '0:{}')
    validToken = 'tok_v2_abcdef1234567890'
    const firstSeen = await send('/settings')
    assert.equal(firstSeen.body, '', 'the expired soft-200 answer is returned unrefreshed')
    assert.equal(reauthCalls, 0, 'a first-seen template never triggers a soft-200 reauth')
    const retried = await send('/dashboard')
    assert.equal(reauthCalls, 1)
    assert.equal(retried.body, '0:{}', 'retried with the refreshed session')
    assert.ok(events.includes(SOFT200_RPC_REAUTH_CHECKED_EVENT))
  })
})

describe('PersonaSessionKeeper.disposeRun', () => {
  it('releases only the disposed run entries', async () => {
    const keeper = new PersonaSessionKeeper()
    keeper.noteSuccess('run-a\0member', 'GET /x')
    keeper.noteSuccess('run-b\0member', 'GET /x')
    keeper.disposeRun('run-a')
    const state = keeper as unknown as { knownGood: Map<string, true> }
    assert.deepEqual([...state.knownGood.keys()], ['run-b\0member\0GET /x'])
  })
})
