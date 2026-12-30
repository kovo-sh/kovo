/**
 * Group V: what a message may say that its address does not, and an access token for Firestore alone. Asked mostly as a user whom the
 * rules refuse: whatever a message names, the rules must still decide.
 */
import type { Lab, Who } from './lab.ts'
import type { Json } from './values.ts'
import { fieldsOf, from, signJwt } from './values.ts'

const TOKENS = 'https://oauth2.googleapis.com/token'
const SIGN_IN = 'https://identitytoolkit.googleapis.com'

export async function messageQuestions(lab: Lab, asks: (group: string) => boolean): Promise<void> {
  if (!asks('V')) return
  const { q, seed, get, look, plain, send, runQuery, commit, nameOf, personOf, place, wants } = lab
  const ada = personOf('ada').uid
  const bob = personOf('bob').uid

  // An access token of the service account for one scope alone.
  const tokenFor = (scope: string) => {
    const iat = place.now()
    const { email, key } = place.serviceAccount
    const about = { iss: email, aud: TOKENS, iat, exp: iat + 3600 }
    const claims = { ...about, scope: `https://www.googleapis.com/auth/${scope}` }
    const grant_type = 'urn:ietf:params:oauth:grant-type:jwt-bearer'
    return send('POST', TOKENS, {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type, assertion: signJwt(claims, key) }).toString(),
    })
  }
  const accounts = (call: string, token: string, body: object) =>
    send('POST', `${SIGN_IN}/v1/projects/${place.project}/accounts:${call}`, {
      headers: { authorization: `Bearer ${token}` },
      body,
    })
  if (['V01', 'V02', 'V03', 'V04', 'V05', 'V06'].some(wants)) {
    await seed({ 'kc_elsewhere/v': { a: 1 } })
    const given = await tokenFor('datastore')
    const token: string = given.body?.access_token ?? ''
    await q('V01', 'An access token for the scope "datastore" alone', async () => given)
    await q('V02', 'With it: a document no rule allows', () => get(token, 'kc_elsewhere/v'))
    await q('V03', 'With it: a change no rule allows', async () => {
      const change = { fields: fieldsOf({ a: 2 }) }
      const answer = await plain(token, 'PATCH', '/kc_elsewhere/v', change)
      return { ...answer, fields: false, facts: { now: await look('kc_elsewhere/v') } }
    })
    await q('V04', 'With it: accounts:lookup', () => accounts('lookup', token, { localId: [ada] }))
    await q('V05', 'With it: accounts:update', () =>
      accounts('update', token, { localId: ada, displayName: 'Ada' }),
    )
    await q('V06', 'A token for the scope "identitytoolkit" alone, at Firestore', async () => {
      const { body } = await tokenFor('identitytoolkit')
      return get(body?.access_token ?? '', 'kc_elsewhere/v')
    })
  }

  // The message of `patch` and `createDocument` is a document, and a document has a name.
  await seed({
    'kc_notes/v-ada': { owner: ada, text: 'ada' },
    'kc_notes/v-ada2': { owner: ada, text: 'ada2' },
    'kc_notes/v-bob': { owner: bob, text: 'bob' },
  })
  const texts = async () => ({
    ada: (await look('kc_notes/v-ada'))?.text,
    ada2: (await look('kc_notes/v-ada2'))?.text,
    bob: (await look('kc_notes/v-bob'))?.text,
  })
  const patchAs = async (path: string, name: string, text: string) => {
    const body = { name, fields: fieldsOf({ text }) }
    const answer = await plain('ada', 'PATCH', `/${path}?updateMask.fieldPaths=text`, body)
    return { ...answer, fields: false, facts: { now: await texts() } }
  }
  const elsewhere = 'projects/kovo-check-no-such-project/databases/(default)/documents'
  await q('V10', 'patch: the message names the document of the address', () =>
    patchAs('kc_notes/v-ada', nameOf('kc_notes/v-ada'), 'V10'),
  )
  await q('V11', 'patch: the message names another document of the same user', () =>
    patchAs('kc_notes/v-ada', nameOf('kc_notes/v-ada2'), 'V11'),
  )
  await q('V12', "patch: the address is the user's own document, the message names Bob's", () =>
    patchAs('kc_notes/v-ada', nameOf('kc_notes/v-bob'), 'V12'),
  )
  await q('V13', "patch: the address is Bob's document, the message names the user's own", () =>
    patchAs('kc_notes/v-bob', nameOf('kc_notes/v-ada'), 'V13'),
  )
  await q('V14', 'patch: the message names a document of another project', () =>
    patchAs('kc_notes/v-ada', `${elsewhere}/kc_notes/v-ada`, 'V14'),
  )
  await q('V15', 'patch: the message has a name that is none', () =>
    patchAs('kc_notes/v-ada', 'kovo-check', 'V15'),
  )
  /** Creates `kc_signed/<id>`, which the rules allow. Is it there, and is the document the message names? */
  const createAs = async (id: string, name: string, named: string) => {
    const body = { name, fields: fieldsOf({ text: id }) }
    const answer = await plain('ada', 'POST', `/kc_signed?documentId=${id}`, body)
    const made = async (path: string) => (await look(path)) !== null
    const facts = { asked: await made(`kc_signed/${id}`), named: await made(named) }
    return { ...answer, fields: false, facts }
  }
  await q('V16', 'createDocument: the message names another document', () =>
    createAs('v16', nameOf('kc_signed/v16-named'), 'kc_signed/v16-named'),
  )
  await q('V17', 'createDocument: the message names a document the rules refuse', () =>
    createAs('v17', nameOf('kc_elsewhere/v17'), 'kc_elsewhere/v17'),
  )
  await q('V18', 'createDocument: the message names a document of another project', () =>
    createAs('v18', `${elsewhere}/kc_signed/v18-named`, 'kc_signed/v18-named'),
  )

  // A query whose collection id is a path.
  await seed({
    [`kc_users/${bob}`]: { role: 'member' },
    [`kc_users/${ada}`]: { role: 'member' },
    [`kc_users/${bob}/saved/v`]: { a: 1 },
    [`kc_users/${ada}/saved/v`]: { a: 1 },
  })
  const saved = (uid: string): string => `kc_users/${uid}/saved`
  const query = (who: Who, structured: Json) => runQuery(who, structured)
  await q('V20', "A collection id with slashes: Bob's list, asked by Ada", () =>
    query('ada', from(saved(bob))),
  )
  await q('V21', 'The same for her own list', () => query('ada', from(saved(ada))))
  await q('V22', 'The same as the service account', () => query('admin', from(saved(bob))))
  await q('V23', 'The same for every collection of that name', () =>
    query('ada', from(saved(bob), { all: true })),
  )

  // References to documents of another project, another database and another collection.
  const inProject = (path: string): Json => ({ referenceValue: `${elsewhere}/${path}` })
  const inDatabase = (path: string): Json => ({
    referenceValue: `projects/${place.project}/databases/kc-other/documents/${path}`,
  })
  const here = (path: string): Json => ({ referenceValue: nameOf(path) })
  const named = (op: string, value: Json): Json => ({
    fieldFilter: { field: { fieldPath: '__name__' }, op, value },
  })
  const startingAt = (collection: string, value: Json): Json => ({
    ...from(collection, { orderBy: [{ field: { fieldPath: '__name__' } }] }),
    startAt: { values: [value], before: true },
  })
  await seed({ 'kc_signed/v': { a: 1 } })
  await q('V30', 'Document id == a reference to another project, the rule refuses', () =>
    query('ada', from('kc_notes', { where: named('EQUAL', inProject('kc_notes/v-bob')) })),
  )
  await q('V31', 'The same where the rule allows', () =>
    query('ada', from('kc_signed', { where: named('EQUAL', inProject('kc_signed/v')) })),
  )
  await q('V32', 'Document id == a reference to another database, the rule refuses', () =>
    query('ada', from('kc_notes', { where: named('EQUAL', inDatabase('kc_notes/v-bob')) })),
  )
  await q('V33', 'The same where the rule allows', () =>
    query('ada', from('kc_signed', { where: named('EQUAL', inDatabase('kc_signed/v')) })),
  )
  await q('V34', 'Starting at a reference to another project, the rule refuses', () =>
    query('ada', startingAt('kc_notes', inProject('kc_notes/a'))),
  )
  await q('V35', 'The same where the rule allows', () =>
    query('ada', startingAt('kc_signed', inProject('kc_signed/a'))),
  )
  await q('V36', 'A refused collection, document id == a document of one the rules allow', () =>
    query('ada', from('kc_notes', { where: named('EQUAL', here('kc_signed/v')) })),
  )
  await q('V37', 'A refused collection, document id <= a document of one the rules allow', () =>
    query('ada', from('kc_notes', { where: named('LESS_THAN_OR_EQUAL', here('kc_signed/v')) })),
  )
  await q('V38', 'The same for every collection of that name', () =>
    query(
      'ada',
      from('kc_notes', { all: true, where: named('LESS_THAN_OR_EQUAL', here('kc_signed/v')) }),
    ),
  )
  await q('V39', "Document id in a list: the user's own document and one the rules refuse", () => {
    const values = [here(`kc_users/${ada}`), here(`kc_users/${bob}`)]
    return query('ada', from('kc_users', { where: named('IN', { arrayValue: { values } }) }))
  })
  const store = async (id: string, link: Json) => {
    const update = { name: nameOf(`kc_open/${id}`), fields: { link } }
    return { ...(await commit('ada', [{ update }])), facts: { now: await look(`kc_open/${id}`) } }
  }
  await q('V50', 'A field that holds a reference to another project is stored', () =>
    store('v50', inProject('kc_notes/v-bob')),
  )
  await q('V51', 'A field that holds a reference to another database is stored', () =>
    store('v51', inDatabase('kc_notes/v-bob')),
  )

  // Numbers JavaScript cannot carry through `JSON.parse` and `JSON.stringify`: sent and read as text.
  const numbers = [
    ['V40', 'doubleValue 1e400, a number', '1e400'],
    ['V41', 'doubleValue "1e400", a text', '"1e400"'],
    ['V42', 'doubleValue "Infinity", a text', '"Infinity"'],
    ['V43', 'doubleValue -0, a number', '-0'],
    ['V44', 'doubleValue -0.0, a number', '-0.0'],
    ['V45', 'doubleValue "-0", a text', '"-0"'],
  ] as const
  for (const [id, question, number] of numbers)
    await q(id, question, async () => {
      const body = `{"fields":{"n":{"doubleValue":${number}}}}`
      const path = `/kc_open/${id}`
      const json = { 'content-type': 'application/json' }
      const answer = await plain('ada', 'PATCH', path, body, json)
      const { text } = await plain('ada', 'GET', path)
      const [, comesBack = null] =
        /"n":\s*\{\s*"doubleValue":\s*("[^"]*"|[^\s,}]+)/.exec(text) ?? []
      return { ...answer, fields: false, facts: { comesBack } }
    })
}
