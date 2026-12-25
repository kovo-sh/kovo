/**
 * Run refresher recovery for JSON bearer personas: when the refresh-token grant is rejected
 * (invalid_grant), the pool-owned reauth must fall back to a full credential login (the password is
 * held in custody) instead of failing every tick until the circuit opens. Clean twin: a working
 * refresh grant never triggers an extra login.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'

const APP = 'https://app.refresh-relogin.example'

function makeJwt(payload: Record<string, unknown>, tag: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig_${tag}_00112233445566778899`
}

function requestUrl(input: Parameters<typeof fetch>[0]): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
}

async function startJsonPersonaRun(
  t: { after: (fn: () => void) => void },
  refreshAccepts: boolean,
  reloginAccepts = true,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-json-relogin-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'JSON refresh relogin fallback',
    seeds: [APP],
    environment: 'public',
  })
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'bearer_member',
    roleLabel: 'Member',
    originAllowlist: [APP],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'member@refresh-relogin.example',
      loginUrl: `${APP}/api/login`,
      tokenJsonPath: 'access_token',
      refreshUrl: `${APP}/api/refresh`,
      refreshIntervalSec: 3600,
    },
    secret: 'MemberPassword!42',
    canaryMarkers: [],
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'json refresh relogin fallback',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [created.id],
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  const exp = Math.floor(Date.now() / 1000) + 3600
  const counts = { login: 0, refresh: 0 }
  const failuresAtRelogin: number[] = []
  const refreshBodies: string[] = []
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      const url = requestUrl(input)
      if (url.endsWith('/api/login')) {
        counts.login += 1
        if (counts.login > 1) {
          storage.flushNow()
          failuresAtRelogin.push(
            storage.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.refresh_failed')
              .length,
          )
          if (!reloginAccepts)
            return new Response('{"error":"invalid_credentials"}', {
              status: 401,
              headers: { 'content-type': 'application/json' },
            })
        }
        return Response.json({
          access_token: makeJwt({ exp, login: counts.login }, `login${counts.login}`),
          refresh_token: `refresh_login_${counts.login}_value`,
        })
      }
      if (url.endsWith('/api/refresh')) {
        counts.refresh += 1
        refreshBodies.push(String(init?.body))
        if (!refreshAccepts)
          return new Response('{"error":"invalid_grant"}', {
            status: 400,
            headers: { 'content-type': 'application/json' },
          })
        return Response.json({
          access_token: makeJwt({ exp, refresh: counts.refresh }, `refresh${counts.refresh}`),
          refresh_token: `refresh_rotated_${counts.refresh}_value`,
        })
      }
      return new Response('not found', { status: 404 })
    },
    sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 },
  })
  t.after(() => manager.stopAll())
  const [result] = await manager.startRunRefreshers(storage, runId, projectId, [created.id])
  assert.ok(result?.refresh, 'JSON bearer login with a refresh_token exposes a refresh closure')
  assert.equal(counts.login, 1)
  const currentBearer = () =>
    resolveRunPersonas(storage, projectId, [created.id]).get('bearer_member')?.session?.value ?? ''
  const refreshFailures = () => {
    storage.flushNow()
    return storage.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.refresh_failed')
  }
  return {
    manager,
    runId,
    counts,
    currentBearer,
    refreshFailures,
    failuresAtRelogin,
    refreshBodies,
  }
}

test('rejected JSON refresh grant falls back to a full credential login on reauth', async t => {
  const { manager, runId, counts, currentBearer, refreshFailures, refreshBodies } =
    await startJsonPersonaRun(t, false)
  const before = currentBearer()

  const outcome = await manager.requestReauthOutcome('bearer_member', expiredAt(1), runId)

  assert.equal(counts.refresh, 1, 'the refresh grant is attempted first')
  assert.deepEqual(
    refreshBodies,
    ['{"refresh_token":"refresh_login_1_value"}'],
    'the default grant is one JSON body, never re-sent in another format',
  )
  assert.deepEqual(
    outcome,
    { kind: 'refreshed' },
    'a revoked refresh token must not leave the persona unauthenticated while the password is in custody',
  )
  assert.equal(counts.login, 2, 'reauth re-runs the credential login after invalid_grant')
  assert.notEqual(currentBearer(), before, 'the re-minted bearer replaces the stale one')
  assert.equal(
    refreshFailures().length,
    1,
    'the rejected refresh grant still surfaces as persona.refresh_failed',
  )
})

test('rejected grant + failed relogin: one persona.refresh_failed per rejection, grant cause first', async t => {
  const { manager, runId, counts, refreshFailures, failuresAtRelogin } = await startJsonPersonaRun(
    t,
    false,
    false,
  )

  const outcome = await manager.requestReauthOutcome('bearer_member', expiredAt(1), runId)

  assert.notDeepEqual(outcome, { kind: 'refreshed' }, 'both renewal paths were rejected')
  assert.equal(counts.refresh, 1)
  assert.equal(counts.login, 2, 'exactly one credential relogin fallback, never a retry storm')
  assert.deepEqual(
    failuresAtRelogin,
    [1],
    'the grant rejection is recorded BEFORE the fallback login',
  )
  const events = refreshFailures()
  assert.equal(events.length, 2, 'one event for the rejected grant, one for the rejected relogin')
  assert.match(events[0]!.message, /JSON refresh failed \(400\)/)
  assert.doesNotMatch(events[1]!.message, /JSON refresh failed/)
})

test('clean twin: an accepted JSON refresh grant never triggers an extra login', async t => {
  const { manager, runId, counts, currentBearer, refreshFailures } = await startJsonPersonaRun(
    t,
    true,
  )
  const before = currentBearer()

  const outcome = await manager.requestReauthOutcome('bearer_member', expiredAt(1), runId)

  assert.deepEqual(outcome, { kind: 'refreshed' })
  assert.equal(counts.refresh, 1)
  assert.equal(counts.login, 1, 'a working refresh grant must not re-post credentials')
  assert.notEqual(currentBearer(), before)
  assert.equal(refreshFailures().length, 0)
})
