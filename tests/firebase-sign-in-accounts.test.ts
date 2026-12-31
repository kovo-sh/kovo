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
const { FIREBASE }: any = await cli('lab-firebase.mjs')
const { signInObservationFix }: any = await cli('persona-sign-in-observed.mjs')
const { hostsRefusedToApp, signInLab }: any = await cli('persona-sign-in-lab.mjs')
const { labProjectName }: any = await cli('lab-engine.mjs')
const { recordPath }: any = await cli('lab-record.mjs')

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
  const { note } = FIREBASE.report(plain)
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

test('a lab with a `firebase` block never advises a session made by hand, and any other lab does', () => {
  const refused = { method: 'POST', url: 'http://app-a-web:3000/api/audit', reason: 'why' }
  const update = { kind: 'current' }
  const none = { kind: 'read', hosts: [] }
  for (const cause of [
    { kind: 'write_refused', refused, requests: 1, lost: 'sign_in' },
    { kind: 'refused_by_kovo', refused, requests: 1, lost: 'sign_in' },
    { kind: 'mail_not_requested', scriptHosts: [] },
  ]) {
    const said = (firebase: boolean): string =>
      JSON.stringify(
        signInObservationFix({ cause }, ['ada'], 'project-1', update, undefined, {
          ...{ firebase, refusedToApp: none },
        }),
      )
    assert.match(said(false), /--storage-state <file>/, cause.kind)
    assert.doesNotMatch(said(true), /storage-?state|--kind cookie/i, cause.kind)
    assert.match(said(true), /[Tt]ell the user that Kovo cannot sign in to this account/)
    // The guide forbids that for whatever the lab's service cannot do.
    assert.doesNotMatch(said(true), /change that in the app/)
  }
})

test("what the app's own server asked in vain is read from the lab's gate, since the check began", async () => {
  const line = (host: string, phase = 'runtime') =>
    JSON.stringify({ kovoEgress: 'blocked', phase, host, via: 'proxy' })
  const asked: string[][] = []
  const engine = (logs: { code: number; stdout: string; stderr: string }) => ({
    docker: async (args: string[]) => {
      asked.push(args)
      return args[0] === 'ps' ? { code: 0, stdout: 'gate-1\n', stderr: '' } : logs
    },
  })
  const since = new Date('2026-01-31T09:30:00Z')
  const stdout = [
    ...['firestore.googleapis.com', 'api.mail.example.test', 'firestore.googleapis.com'].map(host =>
      line(host),
    ),
    ...[line('registry.example.test', 'build'), 'a line of something else'],
  ].join('\n')
  const read = await hostsRefusedToApp(engine({ code: 0, stdout, stderr: '' }), 'lab-a', since)
  const hosts = ['api.mail.example.test', 'firestore.googleapis.com']
  assert.deepEqual(read, { kind: 'read', hosts })
  assert.ok(asked[0]?.includes('label=com.docker.compose.project=lab-a'))
  assert.ok(asked[0]?.includes('label=com.docker.compose.service=kovo-egress'))
  assert.deepEqual(asked[1], ['logs', '--since', '2026-01-31T09:30:00.000Z', 'gate-1'])
  const broken = engine({ code: 1, stdout: '', stderr: 'no such container' })
  assert.deepEqual(await hostsRefusedToApp(broken, 'lab-a', since), {
    ...{ kind: 'unread', reason: 'no such container' },
  })

  const answer = {
    ...{ responder: 'app', method: 'POST', url: 'http://app-a-web:3000/api/session', status: 401 },
    ...{ codes: [], message: null },
  }
  const fixes = (refusal: object | null) =>
    signInObservationFix(
      {
        cause: {
          ...{ kind: 'app_did_not_finish', service: 'Firebase', took: 'password' },
          ...{ answer: refusal, missingHosts: ['firestore.googleapis.com'] },
        },
      },
      ['ada'],
      'project-1',
      null,
      undefined,
      { firebase: true, refusedToApp: read },
    ).map(({ text }: { text: string }) => text)
  const [missing, own] = fixes(null)
  assert.match(
    missing,
    /^The app may wait .*turn it on in the lab, as "Firestore" in `kovo guide firebase` .*api\.mail\.example\.test/,
  )
  assert.match(own, /^Firebase accepted the password, so do not change the secret/)
  assert.deepEqual(fixes(answer).length, 2)
  assert.match(fixes(answer)[0], /why the app answered POST \/api\/session with HTTP 401/)
})

test('the service whose log says why the app failed is the one the lab was booted for', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sign-in-lab-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, home] = [join(root, 'shop'), join(root, 'home')]
  for (const dir of [join(repo, '.kovo'), join(home, 'labs')]) mkdirSync(dir, { recursive: true })
  const project = labProjectName(repo)
  const projectId = '11111111-1111-4111-8111-111111111111'
  const origin = 'http://shop-web:3000'
  const paths = { override: 'o', network: 'n', alias: 'a', root: repo, composeFile: 'c' }
  const record = { projectId, origin, restore: { args: [], service: 'web', ...paths } }
  writeFileSync(recordPath(home, project), JSON.stringify(record), { mode: 0o600 })
  const ctx = { cwd: repo, platform: 'linux', env: {}, homedir: root, now: () => 0 }
  const serviceFor = async (at: string) => {
    const returned = { method: 'GET', url: `${at}/callback`, status: 500 }
    const seen = { cause: { kind: 'no_session_after_provider', returned } }
    const lab = await signInLab(ctx, { dir: home }, { projectId }, seen, new Date(0))
    assert.equal(lab.project, project)
    const [fix] = signInObservationFix(seen, ['ada'], projectId, null, undefined, lab)
    return [lab.service, /`kovo lab logs [^`]*`/.exec(fix.text)?.[0]]
  }
  assert.deepEqual(await serviceFor(origin), ['web', '`kovo lab logs web --json`'])
  assert.deepEqual(await serviceFor('http://shop-api:4000'), [null, '`kovo lab logs --json`'])
})
