/**
 * An account is edited while a scan runs, and then its session is renewed. Real: the edit, the credential files,
 * the scan's sign-in, its renewal, the session pool, the store and the network. Stand-in: the app on 127.0.0.1.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createPersona, updatePersona } from '../src/domain.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { expiredAt, PERIODIC } from './helpers/refresh-trigger.ts'
import { withEnv } from './helpers/with-env.ts'
import { startHttpFixture } from './v4-tier-helpers.ts'

const HANDLE = 'member'
const NEW_PASSWORD = 'MemberPassword!43'

/**
 * A scan has signed its account in; the operator then edits the account, and the app refuses the session. `when`: the edit
 * comes before the renewal, or while the app answers it.
 */
async function renewAfterEdit(
  t: TestContext,
  edit: { roleLabel: string; secret?: string },
  when: 'before' | 'during' = 'before',
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  // The app takes either password and every refresh token it gave: nothing on its side ends the session.
  let issued = 0
  let duringRenewal = () => {}
  let refusal: string | null = null
  const app = await startHttpFixture(t, (req, _body, res) => {
    issued += 1
    if (req.url === '/refresh') duringRenewal()
    if (refusal !== null) return void res.writeHead(401).end(refusal)
    res.writeHead(200, { 'content-type': 'application/json' })
    const tokens = { access_token: `access-${issued}-0123456789abcdef` }
    res.end(JSON.stringify({ ...tokens, refresh_token: `refresh-${issued}-0123456789abcdef` }))
  })
  const runId = 'run-edited-account'
  const { store, projectId, events } = realRunStore(close => t.after(close), {
    runs: [runId],
    project: { seeds: [app.origin] },
  })
  const account = {
    ...{ projectId, originAllowlist: [app.origin], authKind: 'login' as const },
    loginConfig: {
      ...{ adapter: 'json', email: 'member@app-a.test', loginUrl: `${app.origin}/login` },
      ...{ refreshUrl: `${app.origin}/refresh`, tokenJsonPath: 'access_token' },
      refreshIntervalSec: 3600,
    },
  }
  const made = { requestId: randomUUID(), handle: HANDLE, roleLabel: 'Member' }
  const { id } = createProjectPersona(
    store,
    createPersona.parse({ ...account, ...made, secret: 'MemberPassword!42' }),
  )
  store.updateRun(runId, { approvedPersonaIds: [id] })
  const manager = new PersonaAuthManager()
  t.after(() => manager.stopAll())
  await manager.startRunRefreshers(store, runId, projectId, [id])

  const editAccount = () =>
    updateProjectPersona(
      store,
      updatePersona.parse({ ...account, requestId: randomUUID(), personaId: id, ...edit }),
    )
  if (when === 'before') editAccount()
  else duringRenewal = editAccount
  const outcome = await manager.requestReauthOutcome(HANDLE, expiredAt(1), runId)

  const credentials = join(store.directory, 'credentials')
  const current = resolveRunPersonas(store, projectId, [id]).get(HANDLE)
  assert.ok(current?.secretPath)
  const last = `access-${issued}-0123456789abcdef`
  return {
    isSignedIn: outcome.kind === 'refreshed',
    hasMessage: events('persona.refresh_failed').length > 0,
    messages: events('persona.refresh_failed').length,
    asked: app.requests.map(({ url }) => url),
    passwords: app.requests.map(({ body }) => JSON.parse(body).password),
    /** One more renewal, asked for by the clock. */
    renewAgain: () => manager.requestReauthOutcome(HANDLE, PERIODIC, runId),
    app,
    last,
    /** From now on the app refuses every request with `text`. */
    refuse: (text: string) => void (refusal = text),
    told: () => events('persona.refresh_failed').map(({ message }) => message),
    /** Files with the renewed session that belong to no account any more. */
    orphans: readdirSync(credentials, { recursive: true, encoding: 'utf8' })
      .filter(name => name.endsWith('.session') && !current.sessionPath?.endsWith(name))
      .filter(name => readFileSync(join(credentials, name), 'utf8').includes(last)),
  }
}

test('an account given a new password during a scan is signed in again, or the scan says that it is not', async t => {
  const after = await renewAfterEdit(t, { roleLabel: 'Member', secret: NEW_PASSWORD })
  assert.ok(after.asked.length >= 2, 'the scan asked the app for a new session')
  assert.ok(
    after.isSignedIn || after.hasMessage,
    `signed out without a message; the renewed session went to ${after.orphans.join()}`,
  )
})

test('works: an account whose role name alone was edited is signed in again', async t => {
  const after = await renewAfterEdit(t, { roleLabel: 'Member (renamed)' })
  const { isSignedIn, hasMessage, asked, orphans } = after
  assert.deepEqual(asked, ['/login', '/refresh'])
  assert.deepEqual([isSignedIn, hasMessage, orphans], [true, false, []])
})

test('the new password signs the account in, and that sign-in is the one renewed from then on', async t => {
  const after = await renewAfterEdit(t, { roleLabel: 'Member', secret: NEW_PASSWORD })
  assert.deepEqual(after.asked, ['/login', '/login'])
  assert.equal(after.passwords[1], NEW_PASSWORD)
  assert.deepEqual([after.isSignedIn, after.messages, after.orphans], [true, 0, []])
  assert.equal((await after.renewAgain()).kind, 'refreshed')
  const last = after.app.requests.at(-1)
  assert.equal(last?.url, '/refresh')
  assert.match(last.body, /refresh-2-/)
})

test('a password edited while the app answers the renewal: the scan says that the account has no session', async t => {
  const edit = { roleLabel: 'Member', secret: NEW_PASSWORD }
  const after = await renewAfterEdit(t, edit, 'during')
  assert.deepEqual(after.asked, ['/login', '/refresh'])
  assert.deepEqual([after.isSignedIn, after.messages], [false, 1])
})

test('a failed renewal shows neither the password nor the session an edited account got', async t => {
  const after = await renewAfterEdit(t, { roleLabel: 'Member', secret: NEW_PASSWORD })
  after.refuse(`The app refused ${NEW_PASSWORD} and ${after.last}`)
  assert.equal((await after.renewAgain()).kind, 'failed')
  const told = after.told()
  assert.ok(told.length > 0, 'the failure is told')
  for (const message of told) {
    assert.equal(message.includes('The app refused'), true, 'the reason is shown')
    for (const secret of [NEW_PASSWORD, 'MemberPassword!42', after.last])
      assert.equal(message.includes(secret), false, 'the event shows a secret of the account')
  }
})
