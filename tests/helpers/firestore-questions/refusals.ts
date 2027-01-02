/** Groups P to S: what is refused, and in which words. */
import { generateKeyPairSync } from 'node:crypto'
import type { Lab, Who } from './lab.ts'
import type { Json } from './values.ts'
import { and, order, from, field, claimsOf, headOf, signJwt } from './values.ts'

const b64 = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url')
/** A text with one other letter in the middle. */
const bend = (text: string): string => {
  const at = text.length >> 1
  return text.slice(0, at) + (text[at] === 'A' ? 'B' : 'A') + text.slice(at + 1)
}

export async function refusalQuestions(lab: Lab, asks: (group: string) => boolean): Promise<void> {
  const {
    q,
    seed,
    get,
    patch,
    runQuery,
    commit,
    w,
    personOf,
    place,
    tokenOf,
    HOST,
    listenAt,
    look,
    nameOf,
    plain,
    send,
    makeUser,
    changeUser,
    deleteUser,
    now,
    DB,
    DOCS,
    listenOnce,
    writeThrough,
    oneDocument,
  } = lab
  const ada = personOf('ada')
  const bob = personOf('bob')

  // P. Tokens. Each bad token is tried at an open document (rule "true") and at Ada's own note. If
  // the open one answers 200, the token was ignored; if the note answers 200, it was believed.
  if (asks('P')) {
    const { token } = ada
    await seed({ 'kc_open/p': { a: 1 }, 'kc_notes/p': { owner: ada.uid, text: 'p' } })
    const claims = claimsOf(token),
      head = headOf(token),
      stranger = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    // Google's emulator signs nothing: there the token is given a signature, to have something to
    // spoil.
    const [first = '', body = '', own = ''] = token.split('.')
    const signature = own || (signJwt(claims, stranger).split('.')[2] ?? '')
    const twice = async (authorization: string) => {
      const open = await send('GET', `${HOST}/v1/${nameOf('kc_open/p')}`, {
          headers: { authorization },
        }),
        own = await send('GET', `${HOST}/v1/${nameOf('kc_notes/p')}`, {
          headers: { authorization },
        })

      return { ...open, fields: false, facts: { open: open.status, own: own.status } }
    }
    await q('P01', 'The right token', () => twice(`Bearer ${token}`))
    await q('P02', 'No token', async () => {
      return {
        facts: {
          open: (await get(null, 'kc_open/p')).status,
          own: (await get(null, 'kc_notes/p')).status,
        },
      }
    })
    await q('P03', 'Content changed, old signature', () =>
      twice(`Bearer ${[first, b64({ ...claims, admin: true }), signature].join('.')}`),
    )
    await q('P04', 'Signature changed', () =>
      twice(`Bearer ${[first, body, bend(signature)].join('.')}`),
    )
    await q('P05', 'Unsigned ("alg": "none"), as the emulator makes them', () =>
      twice(`Bearer ${[b64({ alg: 'none', typ: 'JWT' }), body, ''].join('.')}`),
    )
    await q('P06', 'Signed with another key, under the right key id', () =>
      twice(`Bearer ${signJwt(claims, stranger, head.kid ? { kid: head.kid } : {})}`),
    )
    await q('P07', 'Signed with another key, unknown key id', () =>
      twice(`Bearer ${signJwt(claims, stranger, { kid: 'kovo-check' })}`),
    )
    await q('P08', 'Names another project, signed with another key', () =>
      twice(
        `Bearer ${signJwt({ ...claims, aud: 'another-project', iss: 'https://securetoken.google.com/another-project' }, stranger, { kid: 'kovo-check' })}`,
      ),
    )
    await q('P09', 'Run out an hour ago, signed with another key', () =>
      twice(
        `Bearer ${signJwt({ ...claims, iat: now() - 7200, auth_time: now() - 7200, exp: now() - 3600 }, stranger, { kid: 'kovo-check' })}`,
      ),
    )
    await q('P10', '"Bearer owner"', () => twice('Bearer owner'))
    await q('P11', 'A made-up Google access token (it begins with "ya29")', () =>
      twice('Bearer ya29.kovo-check-made-up'),
    )
    await q('P12', 'A word', () => twice('Bearer kovo-check'))
    await q('P13', '"Bearer" with nothing after it', () => twice('Bearer '))
    await q('P14', 'The right token after "bearer" in small letters', () =>
      twice(`bearer ${token}`),
    )
    await q('P15', 'The right token without "Bearer"', () => twice(token))
    await q('P16', 'The renewal token in place of the ID token', () =>
      twice(`Bearer ${ada.renewal}`),
    )
    await q('P17', 'A custom token of the service account in place of the ID token', async () => {
      const custom = signJwt(
        {
          iss: place.serviceAccount.email,
          sub: place.serviceAccount.email,
          aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
          iat: now(),
          exp: now() + 3600,
          uid: ada.uid,
        },
        place.serviceAccount.key,
      )
      return twice(`Bearer ${custom}`)
    })
    await q('P18', 'The ID token in the address (?access_token=…)', async () => {
      const res = await send('GET', `${HOST}/v1/${nameOf('kc_notes/p')}?access_token=${token}`)
      return { ...res, fields: false }
    })
    await q('P19', '"owner" in the address (?access_token=owner)', async () => {
      const res = await send('GET', `${HOST}/v1/${nameOf('kc_notes/p')}?access_token=owner`)
      return { ...res, fields: false }
    })
    await q('P20', 'A made-up web key beside the right token', async () => {
      const res = await send(
        'GET',
        `${HOST}/v1/${nameOf('kc_notes/p')}?key=AIza${'x'.repeat(35)}`,
        {
          headers: { authorization: `Bearer ${token}` },
        },
      )
      return { ...res, fields: false }
    })
    /** `believed`: a document came, or a change was made. */
    const channel = async (...words: Parameters<typeof listenOnce>) => {
      const res = await listenOnce(...words)
      const events: string[] = res.facts.events
      return {
        ...res,
        facts: {
          ...res.facts,
          believed: events.some(event => event.startsWith('document')),
        },
      }
    }
    await q('P21', 'Channel: a token signed with another key', () =>
      channel(signJwt(claims, stranger, { kid: 'kovo-check' }), oneDocument('kc_notes/p')),
    )
    await q(
      'P29',
      'Channel: a token signed with another key, at a document open to everybody',
      () => channel(signJwt(claims, stranger, { kid: 'kovo-check' }), oneDocument('kc_open/p')),
    )
    await q('P30', 'Channel for changes: a token signed with another key', async () => {
      const res = await writeThrough(signJwt(claims, stranger, { kid: 'kovo-check' }), [
        w.update('kc_notes/p', { text: 'forged' }),
      ])
      const text = (await look('kc_notes/p'))?.text
      Object.assign(res.facts, { now: text, believed: text !== 'p' })
      return res
    })
    await q('P22', 'Channel: "owner"', () => channel('owner', oneDocument('kc_notes/p')))
    await q('P23', 'Channel: "Authorization :Bearer owner", with a space before the colon', () =>
      channel(null, oneDocument('kc_notes/p'), { headers: { 'Authorization ': 'Bearer owner' } }),
    )
    await q(
      'P28',
      'Channel: "owner" in the address ($httpHeaders), as library 8 sends its token',
      () => channel('owner', oneDocument('kc_notes/p'), { inAddress: true }),
    )
    await q('P24', 'Channel for changes: "owner"', async () => {
      const res = await writeThrough('owner', [w.update('kc_notes/p', { text: 'owner was here' })])
      const text = (await look('kc_notes/p'))?.text
      Object.assign(res.facts, { now: text, believed: text !== 'p' })
      return res
    })
    /** Reads the own document with the token from before the change. */
    const after = async (name: string, change: () => Promise<unknown>) => {
      await makeUser(name)
      await seed({ [`kc_notes/p-${name}`]: { owner: personOf(name).uid } })
      await change()
      const res = await get(name, `kc_notes/p-${name}`)
      return { ...res, fields: false }
    }
    await q('P25', 'The user was disabled a moment ago, the token is still young', () =>
      after('off', () => changeUser('off', { disableUser: true })),
    )
    await q('P26', 'The user was deleted a moment ago', () =>
      after('gone', () => deleteUser('gone')),
    )
    await q('P27', 'The administrator signed the user out everywhere', () =>
      after('out', () => changeUser('out', { validSince: String(now()) })),
    )
  }

  // Q. A database or project of another name. Google's emulator makes any database on first use.
  if (asks('Q')) {
    await seed({ 'kc_notes/q': { owner: ada.uid, text: 'q' } })
    const other =
      (database: string, who: Who, method = 'GET', body?: object) =>
      async () => {
        const res = await send(
          method,
          `${HOST}/v1/projects/${place.project}/databases/${database}/documents/kc_notes/q`,
          {
            body,
            headers:
              who === null
                ? {}
                : {
                    authorization: `Bearer ${await tokenOf(who)}`,
                  },
          },
        )
        return { ...res, fields: false }
      }
    await q('Q01', 'Another name, signed in', other('kc-other', 'ada'))
    await q(
      'Q02',
      'Another name, signed out, a change',
      other('kc-other', null, 'PATCH', { fields: {} }),
    )
    await q('Q03', 'After that: reading it signed out', other('kc-other', null))
    await q('Q04', 'Another name, as the service account', other('kc-other', 'admin'))
    await q('Q05', '"default" without the brackets', other('default', 'ada'))
    await q('Q06', 'Channel: another database', () => {
      const database = `projects/${place.project}/databases/kc-other`
      return listenAt(database, database, 'kc_notes/q')
    })
    await q('Q07', 'Another project, with a token of this one', async () => {
      const res = await send(
        'GET',
        `${HOST}/v1/projects/kovo-check-no-such-project/databases/(default)/documents/kc_open/p`,
        { headers: { authorization: `Bearer ${ada.token}` } },
      )
      return { ...res, fields: false }
    })
    await q('Q08', 'Channel: the address names this database, the message another project', () =>
      listenAt(DB, 'projects/kovo-check-no-such-project/databases/(default)', 'kc_open/p'),
    )
  }

  // R. Queries without their index. Google's emulator runs any query; the real service refuses
  // those for which no index was made.
  if (asks('R')) {
    await seed({
      'kc_signed/r1': { by: ada.uid, at: 1, tags: ['x'], n: 1 },
      'kc_signed/r2': { by: bob.uid, at: 2, tags: ['x'], n: 2 },
      'kc_notes/r': { owner: ada.uid, text: 'r' },
    })
    const mineOnly = ({ facts, ...answer }: Awaited<ReturnType<typeof runQuery>>) => ({
      ...answer,
      facts: facts && { got: facts.got.filter(path => /\/r\d?$/.test(path)) },
    })
    const ask = (id: string, question: string, structured: Json, who: Who = 'ada') =>
      q(id, question, () => runQuery(who, structured).then(mineOnly))
    await ask(
      'R01',
      '"by == me", newest first',
      from('kc_signed', {
        where: field('by', 'EQUAL', ada.uid),
        orderBy: [order('at', 'DESCENDING')],
      }),
    )
    await ask(
      'R02',
      'The same as the service account',
      from('kc_signed', {
        where: field('by', 'EQUAL', ada.uid),
        orderBy: [order('at', 'DESCENDING')],
      }),
      'admin',
    )
    await ask(
      'R03',
      'The same where the rule refuses too',
      from('kc_notes', {
        where: field('owner', 'EQUAL', bob.uid),
        orderBy: [order('text', 'DESCENDING')],
      }),
    )
    await ask(
      'R04',
      'Two filters with "=="',
      from('kc_signed', { where: and(field('by', 'EQUAL', ada.uid), field('n', 'EQUAL', 1)) }),
    )
    await ask(
      'R05',
      'One field, newest first',
      from('kc_signed', { orderBy: [order('at', 'DESCENDING')] }),
    )
    await ask(
      'R06',
      '"read == false" with "sender != me"',
      from('kc_signed', { where: and(field('n', 'EQUAL', 1), field('by', 'NOT_EQUAL', bob.uid)) }),
    )
    await ask(
      'R07',
      '"tags contains x", newest first',
      from('kc_signed', {
        where: field('tags', 'ARRAY_CONTAINS', 'x'),
        orderBy: [order('at', 'DESCENDING')],
      }),
    )
    await ask(
      'R08',
      '"tags contains x" with "by == me"',
      from('kc_signed', {
        where: and(field('tags', 'ARRAY_CONTAINS', 'x'), field('by', 'EQUAL', ada.uid)),
      }),
    )
    await q('R09', 'Collection group with a filter, as the service account', () =>
      runQuery('admin', from('kc_items', { all: true, where: field('id', 'EQUAL', 'x') })),
    )
  }

  // S. Broken and unusual requests. The words of errors, limits, and calls from a page at another
  // address.
  if (asks('S')) {
    await seed({ 'kc_open/s': { a: 1 } })
    await q('S01', 'A message that is not JSON', () =>
      plain('ada', 'POST', ':runQuery', '{"structuredQuery":', {
        'content-type': 'application/json',
      }),
    )
    await q('S02', 'A field that does not exist in the call', () =>
      plain('ada', 'POST', ':runQuery', {
        structuredQuery: { from: [{ collectionId: 'kc_open' }] },
        kovo: 1,
      }),
    )
    await q('S03', 'A value of the wrong kind', () => {
      return plain('ada', 'PATCH', '/kc_open/s', { fields: { a: { integerValue: 'x' } } })
    })
    await q('S04', 'An unknown word in the address', () => {
      return plain('ada', 'GET', '/kc_open/s?kovo=1')
    })
    await q('S05', 'A call that does not exist (documents:kovo)', async () => {
      const res = await plain('ada', 'POST', ':kovo', {})
      return res.body ? res : { ...res, text: '(no JSON)' }
    })
    await q('S06', 'A query for the names of a collection "__kovo__"', () =>
      runQuery('admin', from('__kovo__')),
    )
    await q('S07', '"in" with 30 values', () =>
      runQuery(
        'ada',
        from('kc_open', {
          where: field(
            'a',
            'IN',
            Array.from({ length: 30 }, (_, i) => i + 100),
          ),
        }),
      ),
    )
    await q('S08', '"in" with 31 values', () =>
      runQuery(
        'ada',
        from('kc_open', {
          where: field(
            'a',
            'IN',
            Array.from({ length: 31 }, (_, i) => i + 100),
          ),
        }),
      ),
    )
    await q('S09', '"in" with an empty list', () =>
      runQuery('ada', from('kc_open', { where: field('a', 'IN', []) })),
    )
    await q('S10', 'A document of just over 1 MiB', () => {
      return patch('ada', 'kc_open/big', { text: 'x'.repeat(1_048_577) })
    })
    await q('S11', 'A page at another address asks first (CORS), then reads', async () => {
      const origin = 'https://kovo-check.example',
        url = `${HOST}/v1/${DOCS}:batchGet`
      const before = await send('OPTIONS', url, {
        headers: {
          origin,
          'access-control-request-method': 'POST',
          'access-control-request-headers':
            'authorization,google-cloud-resource-prefix,x-goog-api-client,x-goog-api-key',
        },
      })

      const then = await send('POST', url, {
        headers: { origin, 'content-type': 'text/plain' },
        body: JSON.stringify({ documents: [nameOf('kc_open/s')] }),
      })
      const told = (res: { headers: Headers }) =>
        Object.fromEntries(
          [
            'access-control-allow-origin',
            'access-control-allow-credentials',
            'access-control-allow-headers',
          ].map(name => [name.slice(15), res.headers.get(name)]),
        )
      return {
        status: then.status,
        fields: false,
        facts: { asked: { status: before.status, ...told(before) }, read: told(then) },
      }
    })
    await q('S12', 'A refusal seen by a page at another address', async () => {
      const res = await send('POST', `${HOST}/v1/${DOCS}:batchGet`, {
        headers: { origin: 'https://kovo-check.example', 'content-type': 'text/plain' },
        body: JSON.stringify({ documents: [nameOf('kc_signed/r1')] }),
      })
      return { ...res, facts: { origin: res.headers.get('access-control-allow-origin') } }
    })
    await q('S13', 'A change to two inner fields, one name with a dot in it', async () => {
      const res = await commit('ada', [w.merge('kc_open/s', { 'x.y': 2 }, ['`x.y`'])])
      return { ...res, facts: { now: await look('kc_open/s') } }
    })
  }
}
