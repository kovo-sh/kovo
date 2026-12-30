/**
 * The CLI's side of a test account of the lab's Firebase sign-in service: what `.kovo/lab.json` says of it to Kovo alone never
 * reaches the service nor counts as a change of it, and `kovo persona test` names the lab file when the service refused the account.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const cli = (file: string) =>
  import(pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src', file)).href)
const { readLabFirebase }: any = await cli('lab-firebase-config.mjs')
const { firebaseReports }: any = await cli('lab-firebase.mjs')
const { signInObservationFix }: any = await cli('persona-sign-in-observed.mjs')

const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1', id: 'ada' }

function read(t: TestContext, accounts: object[]) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-firebase-accounts-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const firebase = { projectId: 'app-a', webKey: `AIza${'Ab1_-'.repeat(7)}`, accounts }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ firebase }))
  return readLabFirebase(repo)
}

test('what the lab file says of an account to Kovo alone is no part of what the service runs with', t => {
  const plain = read(t, [ADA])
  const labelled = read(t, [{ ...ADA, persona: { tenant: 'org-a', privilege: 'admin' } }])
  assert.equal(labelled.kind, 'on', labelled.reason)
  assert.deepEqual(labelled, plain)
  const wrong = read(t, [{ ...ADA, persona: { privilege: 'boss' } }])
  assert.match(wrong.reason, /firebase\.accounts\[0\]\.persona\.privilege must be one of/)
  const [{ note }] = firebaseReports(plain, [])
  assert.match(note, /`kovo persona add --all-lab-accounts` adds them/)
  assert.doesNotMatch(note, /cannot sign in/)
})

test("`kovo persona test` says that the lab's own service refused the account, and where to look", () => {
  const advice = (url: string): string => {
    const answer = {
      ...{ responder: 'identity_provider', method: 'POST', url, status: 400 },
      ...{ codes: ['INVALID_ARGUMENT'], message: 'INVALID_LOGIN_CREDENTIALS' },
    }
    const seen = { cause: { kind: 'error_answer', answer }, errorResponses: [answer] }
    return signInObservationFix(seen, ['ada'], 'project-1', null)[0].text
  }
  for (const url of [
    'https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword',
    'https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword',
  ])
    assert.match(advice(url), /lab's Firebase sign-in service .*`firebase\.accounts` of \.kovo/)
  for (const url of ['https://www.googleapis.com/oauth2/v3/token', 'https://idp.example.test/'])
    assert.match(advice(url), /the app's identity provider settings/)
})
