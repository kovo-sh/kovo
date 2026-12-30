/** Groups A to H: how rules decide. The rules are `tests/fixtures/firestore-questions.rules`. */
import type { Lab, Reply, Who } from './lab.ts'
import type { Json } from './values.ts'
import { and, order, from, field, toServer, Time } from './values.ts'

export async function rulesQuestions(lab: Lab, asks: (group: string) => boolean): Promise<void> {
  const {
    q,
    seed,
    get,
    list,
    create,
    patch,
    remove,
    runQuery,
    batchGet,
    count,
    commit,
    w,
    personOf,
    look,
    setClaims,
    signIn,
    nameOf,
  } = lab
  const [ada, bob, mia, zoe, kim, eve] = ['ada', 'bob', 'mia', 'zoe', 'kim', 'eve'].map(
    name => personOf(name).uid,
  ) as [string, string, string, string, string, string]
  /** The answer to a write, with what stands in the document afterwards. */
  const andThen = async (asked: Promise<Reply>, path: string): Promise<Reply> => ({
    ...(await asked),
    fields: false,
    facts: { now: await look(path) },
  })

  // A. Whose document is it. One document at a time, over plain REST, with the token of a signed-
  // in user.
  if (asks('A')) {
    await seed({
      'kc_notes/ada1': { owner: ada, text: 'a' },
      'kc_notes/ada2': { owner: ada, text: 'b' },
      'kc_notes/bob1': { owner: bob, text: 'c' },
      'kc_users/ADA': { x: 1 },
      [`kc_users/${bob}`]: { email: 'b', role: 'member', plan: 'free' },
      [`kc_users/${ada}`]: { email: 'a', role: 'manager', plan: 'free' },
      'kc_open/one': { text: 'x' },
      'kc_signed/one': { text: 'x' },
    })
    await q('A01', 'Ada reads her own note', () => get('ada', 'kc_notes/ada1'))
    await q('A02', "Bob reads Ada's note", () => get('bob', 'kc_notes/ada1'))
    await q('A03', "Somebody signed out reads Ada's note", () => get(null, 'kc_notes/ada1'))
    await q('A04', 'Signed out, the rule says "true"', () => get(null, 'kc_open/one'))
    await q('A05', 'Signed out, the rule asks only for a signed-in user', () =>
      get(null, 'kc_signed/one'),
    )
    await q('A06', 'Any other user, the rule asks only for a signed-in user', () =>
      get('bob', 'kc_signed/one'),
    )
    await q('A07', 'Ada creates a note of her own', () =>
      create('ada', 'kc_notes', 'ada3', { owner: ada, text: 'n' }),
    )
    await q('A08', "Ada creates a note in Bob's name", () =>
      create('ada', 'kc_notes', 'ada4', { owner: bob, text: 'n' }),
    )
    await q('A09', 'Ada changes the text of her note', () =>
      andThen(patch('ada', 'kc_notes/ada2', { text: 'new' }, { mask: ['text'] }), 'kc_notes/ada2'),
    )
    await q('A10', 'Ada gives her note to Bob', () =>
      andThen(patch('ada', 'kc_notes/ada2', { owner: bob }, { mask: ['owner'] }), 'kc_notes/ada2'),
    )
    await q('A11', "Bob changes Ada's note", () =>
      andThen(patch('bob', 'kc_notes/ada1', { text: 'bob' }, { mask: ['text'] }), 'kc_notes/ada1'),
    )
    await q('A12', "Bob replaces Ada's note with one of his own (no mask)", () =>
      andThen(patch('bob', 'kc_notes/ada1', { owner: bob, text: 'bob' }), 'kc_notes/ada1'),
    )
    await q('A13', "Bob deletes Ada's note", () =>
      andThen(remove('bob', 'kc_notes/ada1'), 'kc_notes/ada1'),
    )
    await q('A14', 'Ada deletes her note', () =>
      andThen(remove('ada', 'kc_notes/ada2'), 'kc_notes/ada2'),
    )
    await q('A15', 'A note that does not exist, the rule looks at its data', () =>
      get('ada', 'kc_notes/nothing'),
    )
    await q('A16', 'A document that does not exist, the rule says "true"', () =>
      get(null, 'kc_open/nothing'),
    )
    await q('A17', "The user's own profile by id, it is there", () => get('ada', `kc_users/${ada}`))
    await q('A18', "Another user's profile by id", () => get('ada', `kc_users/${bob}`))
    await q('A19', "The user's own profile, not there yet", () => get('zoe', `kc_users/${zoe}`))
    await q('A20', 'updateDoc on a document that does not exist, the rule says "true"', () =>
      patch('ada', 'kc_open/nothing', { a: 1 }, { mask: ['a'], exists: true }),
    )
    await q('A21', 'updateDoc on a document that does not exist, the rule looks at its data', () =>
      patch('ada', 'kc_notes/nothing', { text: 'x' }, { mask: ['text'], exists: true }),
    )
    await q('A22', 'Creating a document whose id is taken', () =>
      create('ada', 'kc_open', 'one', { a: 1 }),
    )
    await q('A23', 'Deleting a document that does not exist, the rule says "true"', () =>
      remove('ada', 'kc_open/nothing'),
    )
    await q('A24', 'Deleting a document that does not exist, the rule looks at its data', () =>
      remove('ada', 'kc_notes/nothing'),
    )
    await q('A25', 'A create rule with types: the entry has no field "text" at all', () =>
      create('ada', 'kc_entries', 't1', { createdBy: ada, images: null }),
    )
    await q('A26', 'The same with text = null', () =>
      create('ada', 'kc_entries', 't2', { createdBy: ada, text: null, images: null }),
    )
    await q('A27', 'The same with 5 pictures where 4 are allowed', () =>
      create('ada', 'kc_entries', 't3', {
        createdBy: ada,
        text: 'x',
        images: ['1', '2', '3', '4', '5'],
      }),
    )
    await q('A28', 'A stranger changes an entry (the rule allows "update" to every user)', () =>
      andThen(
        patch('bob', 'kc_entries/t2', { text: 'by bob' }, { mask: ['text'] }),
        'kc_entries/t2',
      ),
    )
  }

  // B. One document or a list. "get" and "list" are separate rights. A query is allowed only if
  // its own limits prove that every possible result is allowed.
  if (asks('B')) {
    await seed({
      'kc_getonly/one': { a: 1 },
      'kc_listonly/one': { a: 1 },
      'kc_notes/b1': { owner: ada, text: 'b1', done: true },
      'kc_notes/b2': { owner: ada, text: 'b2', done: false },
      'kc_notes/b3': { owner: bob, text: 'b3', done: true },
      'kc_chats/c1': { participants: [ada, bob], type: 'direct' },
      'kc_chats/c2': { participants: [bob, mia], type: 'direct' },
      'kc_chats/c1/messages/m1': { read: false, senderId: bob, text: 'hi' },
      'kc_chats/c1/messages/m2': { read: true, senderId: ada, text: 'ho' },
      [`kc_users/${bob}`]: { email: 'b', role: 'member', plan: 'free' },
      [`kc_users/${ada}`]: { email: 'a', role: 'manager', plan: 'free' },
      'kc_offers/j1': { managerId: ada },
      'kc_offers/j2': { managerId: mia },
      'kc_requests/p1': { userId: bob, offerId: 'j1' },
      'kc_requests/p2': { userId: bob, offerId: 'j2' },
      'kc_requests/p3': { userId: mia, offerId: 'j1' },
      'kc_calls/k1': { callerId: bob, calleeId: ada },
      'kc_entries/b1': { createdBy: ada, text: 'x' },
      'kc_entries/b2': { createdBy: bob, text: 'y' },
    })
    const mine = field('owner', 'EQUAL', ada)
    await q('B01', 'Only "get" is allowed: one document', () => get(null, 'kc_getonly/one'))
    await q('B02', 'Only "get" is allowed: the whole collection by REST', () =>
      list(null, 'kc_getonly'),
    )
    await q('B03', 'Only "get" is allowed: a query', () => runQuery(null, from('kc_getonly')))
    await q('B04', 'Only "list" is allowed: one document', () => get(null, 'kc_listonly/one'))
    await q('B05', 'Only "list" is allowed: the whole collection by REST', () =>
      list(null, 'kc_listonly'),
    )
    await q('B06', 'Only "list" is allowed: a query', () => runQuery(null, from('kc_listonly')))
    await q('B07', 'Ada asks for her notes, with the filter the rule needs', () =>
      runQuery('ada', from('kc_notes', { where: mine })),
    )
    await q('B08', 'Ada asks for all notes, without the filter', () =>
      runQuery('ada', from('kc_notes')),
    )
    await q('B09', "Ada filters for Bob's notes", () =>
      runQuery('ada', from('kc_notes', { where: field('owner', 'EQUAL', bob) })),
    )
    await q('B10', "Signed out, with a filter for Ada's notes", () =>
      runQuery(null, from('kc_notes', { where: mine })),
    )
    await q('B11', "Ada's notes with a second filter", () =>
      runQuery('ada', from('kc_notes', { where: and(mine, field('done', 'EQUAL', true)) })),
    )
    await q('B12', 'Owner "in" a list with only Ada', () =>
      runQuery('ada', from('kc_notes', { where: field('owner', 'IN', [ada]) })),
    )
    await q('B13', 'Owner "in" a list with Ada and Bob', () =>
      runQuery('ada', from('kc_notes', { where: field('owner', 'IN', [ada, bob]) })),
    )
    await q('B14', 'The collection by REST under an owner rule', () => list('ada', 'kc_notes'))
    await q('B15', "Two documents in one call, both Ada's", () =>
      batchGet('ada', ['kc_notes/b1', 'kc_notes/b2']),
    )
    await q('B16', "Two documents in one call, one of them Bob's", () =>
      batchGet('ada', ['kc_notes/b1', 'kc_notes/b3']),
    )
    await q(
      'B17',
      'Chats: the filter "participants contains Ada", the rule "Ada in participants"',
      () =>
        runQuery('ada', from('kc_chats', { where: field('participants', 'ARRAY_CONTAINS', ada) })),
    )
    await q('B18', 'Chats that contain Mia, asked by Ada', () =>
      runQuery('ada', from('kc_chats', { where: field('participants', 'ARRAY_CONTAINS', mia) })),
    )
    await q('B19', 'All chats, without a filter', () => runQuery('ada', from('kc_chats')))
    await q('B20', 'All messages of a chat Ada is in (the rule looks into the chat)', () =>
      runQuery('ada', from('messages'), 'kc_chats/c1'),
    )
    await q('B21', 'All messages of a chat Ada is not in', () =>
      runQuery('ada', from('messages'), 'kc_chats/c2'),
    )
    await q('B22', 'Requests with "userId == me", the rule has three ways joined by "or"', () =>
      runQuery('bob', from('kc_requests', { where: field('userId', 'EQUAL', bob) })),
    )
    await q(
      'B23',
      'Requests for the own offer: "offerId == j1", the rule looks the offer up by the document\'s field',
      () => runQuery('ada', from('kc_requests', { where: field('offerId', 'EQUAL', 'j1') })),
    )
    await q('B24', 'The same with "offerId in [j1]"', () =>
      runQuery('ada', from('kc_requests', { where: field('offerId', 'IN', ['j1']) })),
    )
    await q('B25', "Requests for another manager's offer", () =>
      runQuery('ada', from('kc_requests', { where: field('offerId', 'EQUAL', 'j2') })),
    )
    await q('B26', 'One request, read by the manager', () => get('ada', 'kc_requests/p1'))
    await q('B27', 'Calls: "calleeId == me", the rule says caller or callee', () =>
      runQuery('ada', from('kc_calls', { where: field('calleeId', 'EQUAL', ada) })),
    )
    await q('B28', 'Users with "role == member", the rule allows only the own id', () =>
      runQuery('ada', from('kc_users', { where: field('role', 'EQUAL', 'member') })),
    )
    await q('B29', 'Users with "document id == my id", the same rule', () =>
      runQuery(
        'ada',
        from('kc_users', {
          where: {
            fieldFilter: {
              field: { fieldPath: '__name__' },
              op: 'EQUAL',
              value: { referenceValue: nameOf(`kc_users/${ada}`) },
            },
          },
        }),
      ),
    )
    await q('B30', 'Entries from a document id on, two of them', () =>
      runQuery(
        'ada',
        from('kc_entries', {
          where: {
            fieldFilter: {
              field: { fieldPath: '__name__' },
              op: 'GREATER_THAN_OR_EQUAL',
              value: { referenceValue: nameOf('kc_entries/b') },
            },
          },
          orderBy: [order('__name__')],
          limit: 2,
        }),
      ),
    )
    await q('B31', 'A filter "not equal": documents without the field', () =>
      runQuery(
        'ada',
        from('kc_entries', { where: field('text', 'NOT_EQUAL', 'x'), limit: 20 }),
      ).then(res => ({
        ...res,
        facts: res.facts && { got: res.facts.got.filter(p => p.startsWith('kc_entries/b')) },
      })),
    )
    await q('B32', 'A list that is empty, under a rule on the data', () =>
      runQuery(
        'ada',
        from('kc_notes', { where: and(mine, field('text', 'EQUAL', 'no such text')) }),
      ),
    )
    const either = (...filters: Json[]) => ({ compositeFilter: { op: 'OR', filters } })
    await q('B33', '"owner == Ada or owner == Bob", asked by Ada', () =>
      runQuery('ada', from('kc_notes', { where: either(mine, field('owner', 'EQUAL', bob)) })),
    )
    await q('B34', '"text == b1 or done == false", asked by an ADMIN', () =>
      runQuery(
        'mia',
        from('kc_notes', {
          where: either(field('text', 'EQUAL', 'b1'), field('done', 'EQUAL', false)),
        }),
      ),
    )
    await q('B35', 'Chats that contain Ada or Bob ("array-contains-any"), asked by an ADMIN', () =>
      runQuery(
        'mia',
        from('kc_chats', { where: field('participants', 'ARRAY_CONTAINS_ANY', [ada, bob]) }),
      ),
    )
  }

  // C. A rule that looks at other documents. exists() and get(). Each looked-up document costs a
  // read.
  if (asks('C')) {
    const flags = Object.fromEntries(
      [...'abcdefghijklmnopqrstu'].map(name => [`kc_flags/${name}`, { open: true }]),
    )
    await seed({
      ...flags,
      'kc_teams/t1': { name: 'one' },
      [`kc_teams/t1/people/${ada}`]: { since: 1 },
      'kc_teams/t2': { name: 'two' },
      [`kc_banned/${bob}`]: { why: 'x' },
      'kc_vault/v1': { secret: 'v' },
      [`kc_grants/${ada}`]: { role: 'admin' },
      [`kc_grants/${bob}`]: { role: 'user' },
      'kc_lookups/ten': { a: 1 },
      'kc_lookups/seven1': { a: 1 },
      'kc_lookups/seven2': { a: 1 },
      'kc_lookups/seven3': { a: 1 },
      'kc_lookups/eleven': { a: 1 },
      'kc_lookups/same': { a: 1 },
      [`kc_users/${ada}`]: { email: 'a', role: 'manager', plan: 'free' },
      [`kc_users/${bob}`]: { email: 'b', role: 'member', plan: 'free' },
      [`kc_users/${kim}`]: { email: 'k', role: 'admin', plan: 'free' },
      'kc_chats/big': { participants: [ada, bob] },
      ...Object.fromEntries(
        Array.from({ length: 12 }, (_, i) => [
          `kc_chats/big/messages/m${i}`,
          { read: false, senderId: bob },
        ]),
      ),
    })
    await q('C01', 'exists(): Ada is in the team', () => {
      return get('ada', 'kc_teams/t1')
    })
    await q('C02', 'exists(): Bob is not in the team', () => {
      return get('bob', 'kc_teams/t1')
    })
    await q('C03', '!exists(): Bob is on the list of the banned', () => {
      return patch('bob', 'kc_teams/t1', { name: 'x' }, { mask: ['name'] })
    })
    await q('C04', '!exists(): Ada is not on it', () => {
      return patch('ada', 'kc_teams/t1', { name: 'one' }, { mask: ['name'] })
    })
    await q('C05', 'get().data.role: Ada creates an offer as a manager', () => {
      return create('ada', 'kc_offers', 'new1', { managerId: ada, title: 't' })
    })
    await q('C06', 'get().data.role: Bob tries it as a member', () => {
      return create('bob', 'kc_offers', 'new2', { managerId: bob, title: 't' })
    })
    await q('C07', 'get().data.role: the user has no profile document', () => {
      return create('zoe', 'kc_offers', 'new3', { managerId: zoe, title: 't' })
    })
    await q('C08', 'get().data.role: Kim, admin in the own profile, reads another profile', () => {
      return get('kim', `kc_users/${bob}`)
    })
    await q(
      'C09',
      'Bob makes himself admin in his own document, then opens the vault',
      async () => {
        const before = await get('bob', 'kc_vault/v1'),
          raise = await patch('bob', `kc_grants/${bob}`, { role: 'admin' }),
          after = await get('bob', 'kc_vault/v1')
        return { facts: { before: before.status, raise: raise.status, after: after.status } }
      },
    )
    await seed({ [`kc_grants/${bob}`]: { role: 'user' } })
    await q('C10', 'The same in one batch: raise the role and write to the vault', async () => {
      const res = await commit('bob', [
        w.set(`kc_grants/${bob}`, { role: 'admin' }),
        w.set('kc_vault/v2', { by: 'bob' }),
      ])
      return { ...res, facts: { role: (await look(`kc_grants/${bob}`))?.role } }
    })
    await q('C11', '10 different documents looked up for one read', () => {
      return get(null, 'kc_lookups/ten')
    })
    await q('C12', '11 different documents looked up', () => {
      return get(null, 'kc_lookups/eleven')
    })
    await q('C13', 'The same document looked up 12 times', () => {
      return get(null, 'kc_lookups/same')
    })
    await q(
      'C14',
      '12 messages marked as read in one batch, each rule looks at the same chat',
      () => {
        return commit(
          'ada',
          Array.from({ length: 12 }, (_, i) =>
            w.update(`kc_chats/big/messages/m${i}`, { read: true }),
          ),
        )
      },
    )
    await q(
      'C15',
      'Two documents in one call, whose rules look at 7 different documents each (14 in all)',
      () => {
        return batchGet(null, ['kc_lookups/seven1', 'kc_lookups/seven2'])
      },
    )
    await q('C16', 'Three such documents in one call (21 in all)', () => {
      return batchGet(null, ['kc_lookups/seven1', 'kc_lookups/seven2', 'kc_lookups/seven3'])
    })
  }

  // D. Roles in the token. Custom claims in request.auth.token.
  if (asks('D')) {
    await seed({
      'kc_claim_admin/one': { a: 1 },
      'kc_claim_not_admin/one': { a: 1 },
      'kc_claim_email/ada': { email: personOf('ada').email },
      'kc_claim_verified/one': { a: 1 },
      'kc_claim_password/one': { a: 1 },
      'kc_settings/one': { a: 1 },
      'kc_settings/one/deep/two': { a: 1 },
      'kc_elsewhere/one': { a: 1 },
      [`kc_settings/settings/users/${ada}`]: { theme: 'x' },
    })
    await q('D01', 'token.admin == true, the user has it', () => get('mia', 'kc_claim_admin/one'))
    await q('D02', 'token.admin == true, the user has no such claim', () =>
      get('ada', 'kc_claim_admin/one'),
    )
    await q('D03', 'token.admin != true, the user has no such claim', () =>
      get('ada', 'kc_claim_not_admin/one'),
    )
    await q('D04', 'roles.hasAny([ADMIN, OWNER]) over every collection, the user is ADMIN', () =>
      get('mia', 'kc_elsewhere/one'),
    )
    await q('D05', 'The same, the user has other roles', () => get('eve', 'kc_elsewhere/one'))
    await q('D06', 'The same, the user has no "roles"', () => get('ada', 'kc_elsewhere/one'))
    await q('D07', 'roles.size() > 0, the user has other roles', () =>
      get('eve', 'kc_settings/one'),
    )
    await q('D08', 'roles.size() > 0, the user has no "roles"', () => get('ada', 'kc_settings/one'))
    await q('D09', 'roles.size() > 0, signed out', () => get(null, 'kc_settings/one'))
    await q('D10', 'Settings of the user, by id, with a rule that also looks at resource.id', () =>
      get('ada', `kc_settings/settings/users/${ada}`),
    )
    await q('D11', 'Settings of the user that are not there yet, the same rule', () =>
      get('bob', `kc_settings/settings/users/${bob}`),
    )
    await q('D12', 'token.email equals a field', () => get('ada', 'kc_claim_email/ada'))
    await q('D13', 'token.email_verified, the address is not confirmed', () =>
      get('ada', 'kc_claim_verified/one'),
    )
    await q('D14', 'token.email_verified, the address is confirmed', () =>
      get('eve', 'kc_claim_verified/one'),
    )
    await q('D15', 'token.firebase.sign_in_provider is "password"', () =>
      get('ada', 'kc_claim_password/one'),
    )
    await q('D16', 'The role is taken away: with the old token, then with a new one', async () => {
      await setClaims('gus', {})
      const oldToken = (await get('gus', 'kc_claim_admin/one')).status
      await signIn('gus')
      return { facts: { oldToken, newToken: (await get('gus', 'kc_claim_admin/one')).status } }
    })
  }

  // E. What a write may change. request.resource, diff(), types, lengths, and values the server
  // fills in.
  if (asks('E')) {
    const fresh = { text: 'a', role: 'user' }
    await seed({
      ...Object.fromEntries(['a1', 'a2', 'a3'].map(id => [`kc_affected/${id}`, fresh])),
      ...Object.fromEntries(['c1', 'c2', 'c3', 'c4'].map(id => [`kc_changed/${id}`, fresh])),
      [`kc_users/${ada}`]: { email: 'a', role: 'manager', plan: 'free' },
      [`kc_users/${bob}`]: { email: 'b', role: 'member', plan: 'free' },
      'kc_posts/p1': { userId: ada, content: 'x', likes: 0 },
      'kc_counter/one': { n: 1 },
      'kc_likes/one': { likes: ['someone'] },
      'kc_open/merge': { a: 1, b: { c: 1, d: 2 } },
    })
    await q('E01', 'affectedKeys: a listed field changes', () =>
      andThen(patch('ada', 'kc_affected/a1', { text: 'b' }, { mask: ['text'] }), 'kc_affected/a1'),
    )
    await q('E02', 'affectedKeys: another field changes', () =>
      patch('ada', 'kc_affected/a2', { role: 'admin' }, { mask: ['role'] }),
    )
    await q('E03', 'affectedKeys: a new field is added', () =>
      patch('ada', 'kc_affected/a3', { admin: true }, { mask: ['admin'] }),
    )
    await q('E04', 'changedKeys: a listed field changes', () =>
      patch('ada', 'kc_changed/c1', { text: 'b' }, { mask: ['text'] }),
    )
    await q('E05', 'changedKeys: another field changes', () =>
      patch('ada', 'kc_changed/c2', { role: 'admin' }, { mask: ['role'] }),
    )
    await q('E06', 'changedKeys: a new field is added', () =>
      andThen(patch('ada', 'kc_changed/c3', { admin: true }, { mask: ['admin'] }), 'kc_changed/c3'),
    )
    await q('E07', 'changedKeys: a field is removed', () =>
      andThen(patch('ada', 'kc_changed/c4', {}, { mask: ['role'] }), 'kc_changed/c4'),
    )
    await q('E08', 'The rule "unchanged": the user changes the own plan', () => {
      return patch('ada', `kc_users/${ada}`, { plan: 'pro' }, { mask: ['plan'] })
    })
    await q('E09', 'The rule "unchanged": the user removes the field "plan"', () => {
      return andThen(patch('ada', `kc_users/${ada}`, {}, { mask: ['plan'] }), `kc_users/${ada}`)
    })
    await q('E10', 'The rule "unchanged": the user then writes "plan" again', () => {
      return patch('ada', `kc_users/${ada}`, { plan: 'pro' }, { mask: ['plan'] })
    })
    await q('E11', 'A new user creates the own profile as admin', () =>
      create('zoe', 'kc_users', zoe, { email: 'z', role: 'admin' }),
    )
    await q('E12', 'keys().hasAll: a field is missing', () =>
      create('eve', 'kc_users', eve, { role: 'member' }),
    )
    await q('E13', 'participants.size() == 2, with three', () =>
      create('ada', 'kc_chats', 'three', { participants: [ada, bob, mia] }),
    )
    await q('E14', 'A text of exactly the allowed length', () =>
      create('ada', 'kc_length', 'l1', { text: 'abcde' }),
    )
    await q('E15', 'One character more', () => create('ada', 'kc_length', 'l2', { text: 'abcdef' }))
    await q('E16', 'Five letters that take three bytes each', () =>
      create('ada', 'kc_length', 'l3', { text: '日本語日本' }),
    )
    await q('E17', 'Five pictures (each two units in JavaScript)', () =>
      create('ada', 'kc_length', 'l4', { text: '😀😀😀😀😀' }),
    )
    await q('E18', 'serverTimestamp() equals request.time', () =>
      commit('ada', [
        { ...w.set('kc_stamp/s1', { a: 1 }), updateTransforms: [toServer.time('createdAt')] },
      ]),
    )
    await q('E19', 'A time the page made up', () =>
      commit('ada', [w.set('kc_stamp/s2', { createdAt: new Time(Date.now()) })]),
    )
    await q('E20', 'increment(1), the rule asks for n + 1', () =>
      andThen(
        commit('ada', [
          { ...w.update('kc_counter/one', {}, []), updateTransforms: [toServer.plus('n', 1)] },
        ]),
        'kc_counter/one',
      ),
    )
    await q('E21', 'increment(5), the rule asks for n + 1', () =>
      andThen(
        commit('ada', [
          { ...w.update('kc_counter/one', {}, []), updateTransforms: [toServer.plus('n', 5)] },
        ]),
        'kc_counter/one',
      ),
    )
    await q('E22', 'arrayUnion of the own id, the rule allows only the own id', () =>
      commit('ada', [
        { ...w.update('kc_likes/one', {}, []), updateTransforms: [toServer.union('likes', [ada])] },
      ]),
    )
    await q('E23', 'arrayUnion of another id', () =>
      commit('ada', [
        { ...w.update('kc_likes/one', {}, []), updateTransforms: [toServer.union('likes', [bob])] },
      ]),
    )
    await q('E24', 'arrayRemove, then what is left', () =>
      andThen(
        commit('admin', [
          {
            ...w.update('kc_likes/one', {}, []),
            updateTransforms: [toServer.without('likes', [ada])],
          },
        ]),
        'kc_likes/one',
      ),
    )
    await q('E25', 'setDoc with merge: other fields stay, one inner field changes', () =>
      andThen(commit('ada', [w.merge('kc_open/merge', { b: { c: 9 } }, ['b.c'])]), 'kc_open/merge'),
    )
    await q('E26', 'setDoc without merge: other fields go', () =>
      andThen(commit('ada', [w.set('kc_open/merge', { b: 1 })]), 'kc_open/merge'),
    )
    await q('E27', 'A post of another user: only "likes" may change; the text is changed', () =>
      patch('bob', 'kc_posts/p1', { content: 'by bob', likes: 1 }, { mask: ['content', 'likes'] }),
    )
    await q('E28', 'The same, only "likes"', () =>
      patch('bob', 'kc_posts/p1', { likes: 1 }, { mask: ['likes'] }),
    )
  }

  // F. Time, and errors inside a rule. A part of a rule that fails is not "false": it can stop the
  // rule, or be outweighed by another part.
  if (asks('F')) {
    const errors = [
      'missing',
      'missing_not_equal',
      'error_or_true',
      'true_or_error',
      'not_error',
      'not_error_and_false',
      'not_false_and_error',
      'two_statements',
      'with_default',
      'in_data',
      'other_kind',
      'less_other_kind',
      'int_double',
      'missing_document',
      'missing_document_data',
      'uid_not_null',
      'uid_not_equal',
    ]
    await seed({
      'kc_until/open': { until: new Time(Date.now() + 3600_000) },
      'kc_until/over': { until: new Time(Date.now() - 1000) },
      ...Object.fromEntries(errors.map(id => [`kc_error/${id}`, { a: 1, s: 'x' }])),
      'kc_public/one': { a: 1 },
    })
    const e = (id: string, question: string, name: string, who: Who = 'ada') =>
      q(id, question, () => get(who, `kc_error/${name}`))
    await q('F01', 'request.time before the end stored in the document', () =>
      get(null, 'kc_until/open'),
    )
    await q('F02', 'request.time one second after the end', () => get(null, 'kc_until/over'))
    await e('F03', 'A missing field: none == 1', 'missing')
    await e('F04', 'A missing field: none != 1', 'missing_not_equal')
    await e('F05', '(error) or (true)', 'error_or_true')
    await e('F06', '(true) or (error)', 'true_or_error')
    await e('F07', 'not (error)', 'not_error')
    await e('F08', 'not ((error) and (false))', 'not_error_and_false')
    await e('F09', 'not ((false) and (error))', 'not_false_and_error')
    await e('F10', 'Two statements, the first fails, the second is true', 'two_statements')
    await e('F11', 'get(name, other value) on a missing field', 'with_default')
    await e('F12', '"none" in resource.data', 'in_data')
    await e('F13', 'A text compared with a number: ==', 'other_kind')
    await e('F14', 'A text compared with a number: <', 'less_other_kind')
    await e('F15', '1 == 1.0', 'int_double')
    await e('F16', 'get() of a missing document == null', 'missing_document')
    await e('F17', '(get() of a missing document).data… or (true)', 'missing_document_data')
    await e('F18', 'Signed out: request.auth.uid != null', 'uid_not_null', null)
    await e('F19', 'Signed out: request.auth.uid != "nobody"', 'uid_not_equal', null)
    await q('F20', 'A rule on request.auth.uid: signed out reads, signed out writes', async () => ({
      facts: {
        read: (await get(null, 'kc_public/one')).status,
        write: (await patch(null, 'kc_public/one', { a: 2 })).status,
      },
    }))
  }

  // G. Wildcards and collections of the same name. {id}, {path=**}, rules that overlap, and
  // collection groups.
  if (asks('G')) {
    await seed({
      'kc_wild/one': { a: 1 },
      'kc_wild/one/stats/two': { a: 1 },
      'kc_notes/deep/kc_inner/one': { a: 1 },
      'kc_wide/one': { a: 1 },
      'kc_elsewhere/two': { a: 1 },
      'kc_comments/root': { by: ada },
      'kc_posts/g1/kc_comments/c1': { by: ada, n: 1 },
      'kc_posts/g2/kc_comments/c2': { by: bob, n: 2 },
      'kc_posts/g1/kc_replies/r1': { by: ada },
      'kc_wild/one/kc_items/i1': { owner: ada, n: 1 },
      'kc_teams/t9/kc_items/i2': { owner: bob, n: 2 },
    })
    const all = (name: string) => from(name, { all: true })
    await q('G01', '{document=**}: a document directly below', () => get('bob', 'kc_wild/one'))
    await q('G02', '{document=**}: a document in a collection further down', () =>
      get('bob', 'kc_wild/one/stats/two'),
    )
    await q('G03', '{id}: a document in a collection further down', () =>
      get('ada', 'kc_notes/deep/kc_inner/one'),
    )
    await q('G04', 'A wide rule allows, a narrow one refuses', () => get(null, 'kc_wide/one'))
    await q('G05', 'All comments wherever they are, any signed-in user', () =>
      runQuery('ada', all('kc_comments')),
    )
    await q('G06', 'The same, signed out', () => runQuery(null, all('kc_comments')))
    await q('G07', 'The rule {path=**}/kc_comments for a collection at the top', () =>
      get('ada', 'kc_comments/root'),
    )
    await q('G08', 'All replies, with a rule only at their own place', () =>
      runQuery('ada', all('kc_replies')),
    )
    await q('G09', 'All replies, with a rule over everything, by an ADMIN', () =>
      runQuery('mia', all('kc_replies')),
    )
    await q('G10', 'All items with "owner == me", the rule asks for it; no index was made', () =>
      runQuery('ada', from('kc_items', { all: true, where: field('owner', 'EQUAL', ada) })),
    )
    await q('G11', 'All items without the filter', () => runQuery('ada', all('kc_items')))
    await q('G12', 'The number of all comments', () => count('ada', all('kc_comments')))
    await q('G13', 'A whole collection by an ADMIN', () => runQuery('mia', from('kc_elsewhere')))
  }

  // H. A limit the rule demands. request.query.limit.
  if (asks('H')) {
    await seed(
      Object.fromEntries(Array.from({ length: 3 }, (_, i) => [`kc_limited/l${i}`, { a: i }])),
    )
    await q('H01', 'limit 10, 10 allowed', () => runQuery('ada', from('kc_limited', { limit: 10 })))
    await q('H02', 'limit 11', () => runQuery('ada', from('kc_limited', { limit: 11 })))
    await q('H03', 'No limit', () => runQuery('ada', from('kc_limited')))
    await q('H04', 'The collection by REST with pageSize 5', () =>
      list('ada', 'kc_limited', { pageSize: '5' }),
    )
    await q('H05', 'The number of documents, no limit', () => count('ada', from('kc_limited')))
  }

  // T. A place no rule speaks of. A user with a role from the token could still come in, Ada has
  // none.
  if (asks('T')) {
    await seed({ 'kc_nowhere/t': { a: 1 } })
    await q('T04', 'A place no rule speaks of: one document, signed in', () =>
      get('ada', 'kc_nowhere/t'),
    )
    await q('T05', 'The same, a list', () => runQuery('ada', from('kc_nowhere')))
    await q('T06', 'The same, a change', () => patch('ada', 'kc_nowhere/t', { a: 2 }))
  }
}
