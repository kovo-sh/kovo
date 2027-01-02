/**
 * The audit log page names one person by one id. Sign-in, sign-out and the page itself go through the real local server;
 * only GitHub is faked.
 */
import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { AuditPageEntry } from '../src/server/storage/repos/team-auth.ts'
import { mintLicense } from './helpers/license-keys.ts'
import { openTeamWorkspace, startFakeGithub, TEAM_NOW_SEC } from './helpers/team-workspace.ts'
import type { FakeGithub } from './helpers/team-workspace.ts'

const OWNER = { id: 4101, login: 'acme-owner' }
const ANNA = { id: 4102, login: 'acme-anna' }
const VISITOR = { id: 4103, login: 'acme-visitor' }

let github: FakeGithub
before(async () => {
  github = await startFakeGithub()
})
after(() => github.close())

/** A licensed workspace whose owner is signed in and has invited Anna. */
async function workspaceWithInvite(t: TestContext) {
  const { store, browser } = await openTeamWorkspace(t, github)
  const owner = browser()
  const activated = await owner.call('activateLicenseAction', { key: mintLicense(TEAM_NOW_SEC) })
  assert.equal(activated.status, 200, activated.text)
  assert.equal((await owner.signIn(OWNER.id, OWNER.login)).json.status, 'authorized')
  const invited = await owner.call('inviteMemberAction', {
    githubLogin: ANNA.login,
    role: 'viewer',
  })
  assert.equal(invited.status, 200, invited.text)
  const readPage = async () => {
    const page = (await owner.call('readAuditLogAction', { beforeSeq: null })).json
    assert.equal(page.kind, 'entries')
    return page as { entries: AuditPageEntry[]; chain: { valid: boolean; count: number } }
  }
  /** Sign-in and sign-out rows of one GitHub login, oldest first, as the page shows them. */
  const rowsOf = async (login: string) =>
    (await readPage()).entries
      .filter(e => e.actor === login && e.action.startsWith('team.sign_'))
      .map(e => [e.action, e.outcome, e.resourceKind, e.resourceId])
      .reverse()
  const userId = (login: string) =>
    store.teamAuth.listMembers().find(m => m.githubLogin === login)!.userId
  return { store, browser, owner, readPage, rowsOf, userId }
}

test('every sign-in and sign-out of a member shows the same Kovo user id', async t => {
  const { browser, rowsOf, userId } = await workspaceWithInvite(t)
  const anna = browser('fresh')
  // First by invite, then as a member.
  for (let i = 0; i < 2; i += 1) {
    assert.equal((await anna.pageSignIn(ANNA.id, ANNA.login)).json.status, 'authorized')
    assert.equal((await anna.call('signOutAction')).status, 200)
  }
  const id = userId(ANNA.login)
  assert.deepEqual(await rowsOf(ANNA.login), [
    ['team.sign_in', 'allowed', 'user', id],
    ['team.sign_out', 'allowed', 'user', id],
    ['team.sign_in', 'allowed', 'user', id],
    ['team.sign_out', 'allowed', 'user', id],
  ])
  // The first admin signs in on another path through `teamAuth.signIn`.
  assert.deepEqual(await rowsOf(OWNER.login), [
    ['team.sign_in', 'allowed', 'user', userId(OWNER.login)],
  ])
})

test('a visitor who is not invited gets one denied row that names the GitHub account', async t => {
  const { browser, rowsOf } = await workspaceWithInvite(t)
  const refused = await browser('fresh').pageSignIn(VISITOR.id, VISITOR.login)
  assert.equal(refused.json.status, 'denied')
  assert.deepEqual(await rowsOf(VISITOR.login), [
    ['team.sign_in', 'denied', 'github_account', String(VISITOR.id)],
  ])
})

test('the hash chain holds for a log with older sign-in rows, which stay as written', async t => {
  const { store, browser, readPage, rowsOf, userId } = await workspaceWithInvite(t)
  // The row earlier versions wrote: the kind `user` with the GitHub number.
  store.appendTenantAuditLog({
    tenantId: 'default',
    actor: ANNA.login,
    action: 'team.sign_in',
    resourceKind: 'user',
    resourceId: String(ANNA.id),
    outcome: 'allowed',
    detail: { via: 'membership', role: 'viewer' },
  })
  const anna = browser('fresh')
  assert.equal((await anna.pageSignIn(ANNA.id, ANNA.login)).json.status, 'authorized')
  assert.deepEqual(await rowsOf(ANNA.login), [
    ['team.sign_in', 'allowed', 'user', String(ANNA.id)],
    ['team.sign_in', 'allowed', 'user', userId(ANNA.login)],
  ])
  const { chain, entries } = await readPage()
  assert.deepEqual(chain, { valid: true, count: entries.length })
})
