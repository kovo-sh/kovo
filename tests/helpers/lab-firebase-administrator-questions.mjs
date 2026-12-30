/**
 * How each question of `tests/fixtures/firebase-administrator-expected.json` is asked of the lab's Firebase sign-in service, by
 * group and by the question's own words, and the few answers that stay different. `lab` holds no account yet: the record begins
 * with an empty list. The accounts of the list come after that one question, all others are new for each question.
 */
import { TOKEN_ADDRESSES } from '../../packages/cli/assets/lab-firebase/administrator.mjs'
import { OTHER_KEY, partsOf, PROJECT } from './lab-firebase-rig.mjs'

/** @typedef {Awaited<ReturnType<typeof import('./lab-firebase-rig.mjs').startRig>>} Rig */

const ONLY_SIGN_IN = 'https://www.googleapis.com/auth/identitytoolkit'
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer'

const UNKNOWN_FIELD = {
  reason: 'a field the lab does not know is refused by its name',
  status: 400,
  code: 'UNEXPECTED_PARAMETER',
  fields: undefined,
  detail: 'A field of this request is not supported for this call in a Kovo lab.',
}
const wrongKind = (detail, code = 'Invalid JSON payload received.') => ({
  reason: "a value of the wrong kind is refused in Kovo's words",
  status: 400,
  code,
  detail,
})
const NO_PAYLOAD = {
  reason: 'the service behind signBlob was off in the project that was asked',
  status: 400,
  code: 'INVALID_ARGUMENT',
  detail: 'payload must be base64.',
}

/** The questions the lab answers otherwise than the record: why, and what differs. */
export const STAYS_DIFFERENT = {
  'list: 1000 a page': {
    reason: 'the list has no salt and no version of a password',
    facts: {
      inOrderOfId: true,
      all: true,
      hasNextPage: false,
      fieldsOfTheFullOne: [
        'createdAt',
        'disabled',
        'displayName',
        'email',
        'emailVerified',
        'lastLoginAt',
        'lastRefreshAt',
        'localId',
        'passwordHash',
        'passwordUpdatedAt',
        'providerUserInfo',
        'validSince',
      ],
    },
  },
  'list: -1 a page': wrongKind('maxResults is of the wrong kind.'),
  'list: a word as number': wrongKind('maxResults is of the wrong kind.'),
  'create: "disabled" is a text': wrongKind('disabled is of the wrong kind.'),
  'create: a field that does not exist': UNKNOWN_FIELD,
  'change: take away something that does not exist': wrongKind(
    'A Kovo lab removes only DISPLAY_NAME and PHOTO_URL from an account.',
    'UNEXPECTED_PARAMETER',
  ),
  'change: "validSince" an hour back': {
    reason: 'validSince never goes back in time',
    facts: { goesBack: false },
  },
  'change: a field that does not exist': UNKNOWN_FIELD,
  'signBlob: a short text': {
    reason: 'the service behind signBlob was off in the project that was asked',
    status: 200,
    code: null,
    fields: { keyId: 'string', signedBlob: 'string' },
  },
  'signBlob: not base64': wrongKind('payload must be base64.', 'INVALID_ARGUMENT'),
  'signBlob: empty': NO_PAYLOAD,
  'signBlob: nothing to sign named': NO_PAYLOAD,
  'signBlob: a field that does not exist': UNKNOWN_FIELD,
}

/** @param {Rig} lab @returns {Record<string, Record<string, () => Promise<any>>>} */
export function administratorQuestionsFor(lab) {
  let made = 0
  const newAddress = () => `made-${++made}@app-a.test`
  const as = token => ({ authorization: `Bearer ${token}` })
  const onlySignIn = async () =>
    as((await lab.accessToken({ scope: ONLY_SIGN_IN })).body.access_token)
  const held = async localId =>
    (await lab.admin('accounts:lookup', { localId: [localId] })).body.users[0]
  const fieldsOf = user => Object.keys(user).sort()

  const full = { localId: 'z-full', email: 'full@app-a.test', password: 'right-password' }
  /** The 28 accounts of the list, made at the first question that needs them: the last by id has everything, the others nothing. */
  let filling
  const fill = async () => {
    for (let at = 10; at < 37; at++) await lab.create({ localId: `a-${at}` })
    await lab.create({ ...full, displayName: 'Full' })
    return as((await lab.signIn(full.email, full.password)).body.idToken)
  }
  const usersToken = () => (filling ??= fill())
  const list = (query, headers) => async () => {
    await usersToken()
    return lab.list(query, await headers?.())
  }
  const secondPage = async () => {
    const first = (await list({ maxResults: '2' })()).body
    return [first, await lab.list({ maxResults: '2', nextPageToken: first.nextPageToken })]
  }

  const create = (body, headers) => () => lab.create(body, headers)
  /** Create twice: `body` as `first` has it already. */
  const createAfter = (first, body) => async () => {
    await lab.create(first)
    return lab.create(body)
  }
  const createdWith = async body => held((await lab.create(body)).body.localId)

  /**
   * Change a new account that has an address, a password and what `start` says.
   * @param {object} start @param {object} body @param {(then: any, before: any) => object} [factsOf]
   */
  const change = (start, body, factsOf) => async () => {
    const { localId } = (
      await lab.create({ email: newAddress(), password: 'right-password', ...start })
    ).body
    const before = await held(localId)
    const answer = await lab.admin('accounts:update', { localId, ...body })
    return factsOf === undefined
      ? answer
      : { ...answer, facts: factsOf(await held(localId), before) }
  }
  const photoUrl = 'https://app-a.test/a.png'
  const named = { displayName: 'Ada' }
  const nameThen = ({ displayName = 'left out' }) => ({ nameThen: displayName })
  const isDisabled = ({ disabled }) => ({ then: disabled })
  const isConfirmed = ({ emailVerified }) => ({ then: emailVerified })

  const signBlob =
    (body, { account = lab.account.client_email, headers = lab.administrator } = {}) =>
    async () =>
      lab.ask(
        'iamcredentials.googleapis.com',
        `/v1/projects/-/serviceAccounts/${account}:signBlob`,
        { headers: await headers(), body: JSON.stringify(body) },
      )
  const payload = Buffer.from('kovo').toString('base64')

  const seconds = async asked => {
    const answer = await asked
    return { ...answer, facts: { seconds: answer.body.expires_in } }
  }
  const accessTokens = address => {
    const { host, pathname } = new URL(address)
    const send = form => () =>
      lab.ask(host, pathname, { body: new URLSearchParams(form).toString() })
    const claiming = (claims, key) => () => lab.accessToken(claims, key, address)
    const from = (iat, lasts) => () => {
      const at = lab.seconds() + iat
      return lab.accessToken({ iat: at, exp: at + lasts }, undefined, address)
    }
    const another = TOKEN_ADDRESSES.find(one => one !== address)
    const questions = {
      'right assertion': () => seconds(lab.accessToken({}, undefined, address)),
      'made for another of the three addresses': () =>
        seconds(lab.accessToken({ aud: another }, undefined, address)),
      "made for an address that is not Google's": claiming({ aud: 'https://example.com/token' }),
      'signed with another key': claiming({}, OTHER_KEY),
      'run out': from(-7200, 3600),
      'for two hours': from(0, 7200),
      'starts in 10 minutes': from(600, 3600),
      'no scope': claiming({ scope: undefined }),
      'another grant type': send({ grant_type: 'password' }),
      'no assertion': send({ grant_type: JWT_BEARER }),
      'not a token': send({ grant_type: JWT_BEARER, assertion: 'kovo' }),
      'an account that does not exist': claiming({
        iss: `kovo-check-nobody@${PROJECT}.iam.gserviceaccount.com`,
      }),
    }
    return Object.entries(questions).map(([name, ask]) => [`${host}${pathname}: ${name}`, ask])
  }

  return {
    'Listing accounts': {
      'list: no accounts at all': async () => {
        const answer = await lab.list({ maxResults: '1000' })
        return { ...answer, facts: { hasNextPage: 'nextPageToken' in answer.body } }
      },
      'list: 1000 a page': async () => {
        const answer = await list({ maxResults: '1000' })()
        const ids = answer.body.users.map(({ localId }) => localId)
        const facts = {
          inOrderOfId: ids.every((id, at) => at === 0 || ids[at - 1] < id),
          all: ids.length === 28,
          hasNextPage: 'nextPageToken' in answer.body,
          fieldsOfTheFullOne: fieldsOf(answer.body.users.at(-1)),
        }
        return { ...answer, facts }
      },
      'list: 2 a page, first page': list({ maxResults: '2' }),
      'list: 2 a page, second page': async () => (await secondPage())[1],
      'list: do the two pages follow the order without a gap': async () => {
        const [first, second] = await secondPage()
        const { users } = (await lab.list({ maxResults: '4' })).body
        const both = [...first.users, ...second.body.users]
        return { facts: { follow: JSON.stringify(both) === JSON.stringify(users) } }
      },
      'list: a page that holds exactly all': async () => {
        const answer = await list({ maxResults: '28' })()
        const { nextPageToken } = answer.body
        const next = await lab.list({ maxResults: '28', nextPageToken })
        const facts = {
          hasNextPage: nextPageToken !== undefined,
          thenComes: Object.keys(next.body),
        }
        return { ...answer, facts }
      },
      'list: no number of accounts named (more than 20 are there)': async () => {
        const answer = await list({})()
        return { ...answer, facts: { howMany: answer.body.users.length } }
      },
      'list: 0 a page': list({ maxResults: '0' }),
      'list: 1001 a page': list({ maxResults: '1001' }),
      'list: -1 a page': list({ maxResults: '-1' }),
      'list: a word as number': list({ maxResults: 'kovo' }),
      'list: a made-up page mark': list({ maxResults: '2', nextPageToken: 'kovo' }),
      'list: no credential': list({}, () => ({})),
      "list: with a user's ID token": list({}, usersToken),
      'list: with a token only for the sign-in service': list({}, onlySignIn),
    },
    'Creating an account': {
      'create: address, password, name, confirmed': () =>
        lab.create({
          email: newAddress(),
          password: 'right-password',
          displayName: 'Ada',
          emailVerified: true,
        }),
      'what the account then holds': async () => {
        const user = await createdWith({
          email: newAddress(),
          password: 'right-password',
          displayName: 'Ada',
          emailVerified: true,
        })
        const facts = {
          fields: fieldsOf(user),
          emailVerified: user.emailVerified,
          disabled: user.disabled,
          providers: user.providerUserInfo.map(({ providerId }) => providerId),
          idLength: user.localId.length,
        }
        return { facts }
      },
      'create: nothing but an empty message': create({}),
      'what that account holds': async () => ({
        facts: { fields: fieldsOf(await createdWith({})) },
      }),
      'create: only an address': create({ email: newAddress() }),
      'what that account holds, with only an address': async () => ({
        facts: { fields: fieldsOf(await createdWith({ email: newAddress() })) },
      }),
      'create: with an id of its own': create({ localId: 'own-1' }),
      'is it the id asked for': async () => ({
        facts: { same: (await lab.create({ localId: 'own-2' })).body.localId === 'own-2' },
      }),
      'create: an id that is taken': createAfter({ localId: 'twice-1' }, { localId: 'twice-1' }),
      'create: an address that is taken': createAfter(
        { email: 'twice-1@app-a.test' },
        { email: 'twice-1@app-a.test' },
      ),
      'create: that address in capitals': createAfter(
        { email: 'twice-2@app-a.test' },
        { email: 'TWICE-2@APP-A.TEST' },
      ),
      'create: an id and an address that are both taken': createAfter(
        { localId: 'twice-3', email: 'twice-3@app-a.test' },
        { localId: 'twice-3', email: 'twice-3@app-a.test' },
      ),
      'create: an address that is taken, and a weak password': createAfter(
        { email: 'twice-4@app-a.test' },
        { email: 'twice-4@app-a.test', password: '12345' },
      ),
      'create: weak password': create({ email: newAddress(), password: '12345' }),
      'create: empty password': create({ email: newAddress(), password: '' }),
      'create: password without an address': create({ password: 'right-password' }),
      'create: not an address': create({ email: 'kovo' }),
      'create: empty address': create({ email: '' }),
      'create: an id of 128 characters': create({ localId: 'x'.repeat(128) }),
      'create: an id of 129 characters': create({ localId: 'x'.repeat(129) }),
      'create: an empty id': create({ localId: '' }),
      'create: an id with a space and a slash': create({ localId: 'a b/c' }),
      'create: disabled from the start': create({ email: newAddress(), disabled: true }),
      'is it disabled': async () => ({
        facts: { disabled: (await createdWith({ disabled: true })).disabled },
      }),
      'create: with the address of a picture': create({ email: newAddress(), photoUrl }),
      'create: an empty name': create({ email: newAddress(), displayName: '' }),
      'create: "disabled" is a text': create({ disabled: 'kovo' }),
      'create: a field that does not exist': create({ kovo: 1 }),
      'create: no credential': create({}, {}),
      'create: "owner"': create({}, as('owner')),
      "create: with a user's ID token": async () => lab.create({}, await usersToken()),
      'create: in a project that is not ours': () => lab.create({}, undefined, 'another-project'),
    },
    'Changing an account': {
      'change: another name': change({}, named),
      'is the name in the next ID token': async () => {
        const email = newAddress()
        const { localId } = (await lab.create({ email, password: 'right-password' })).body
        await lab.admin('accounts:update', { localId, ...named })
        const { idToken } = (await lab.signIn(email, 'right-password')).body
        return { facts: { name: partsOf(idToken).claims.name === named.displayName } }
      },
      'change: an empty name': change(named, { displayName: '' }, nameThen),
      'change: take the name away': change(named, { deleteAttribute: ['DISPLAY_NAME'] }, nameThen),
      'change: take away a picture that is not there': change(
        {},
        { deleteAttribute: ['PHOTO_URL'] },
      ),
      'change: take away something that does not exist': change({}, { deleteAttribute: ['KOVO'] }),
      'change: the address counts as not confirmed': change(
        { emailVerified: true },
        { emailVerified: false },
        isConfirmed,
      ),
      'change: the address counts as confirmed': change({}, { emailVerified: true }, isConfirmed),
      'change: the address of a picture': change({}, { photoUrl }, then => ({
        then: then.photoUrl === photoUrl,
      })),
      'change: another address': change(
        { photoUrl, emailVerified: true },
        { email: newAddress() },
        ({ emailVerified }) => ({ confirmedThen: emailVerified }),
      ),
      'change: an address that is taken': async () => {
        const email = newAddress()
        await lab.create({ email })
        return change({}, { email })()
      },
      'change: not an address': change({}, { email: 'kovo' }),
      'change: weak password': change({ photoUrl }, { password: '12345' }),
      'change: "validSince" an hour back': change(
        { photoUrl },
        { validSince: String(lab.seconds() - 3600) },
        (then, before) => ({ goesBack: Number(then.validSince) < Number(before.validSince) }),
      ),
      'change: disabled and a name in one call': change(
        { photoUrl },
        { disableUser: true, ...named },
        isDisabled,
      ),
      'change: enabled again': change(
        { photoUrl, ...named, disabled: true },
        { disableUser: false },
        isDisabled,
      ),
      'change: password of an account without an address': async () => {
        const { localId } = (await lab.create({})).body
        return lab.admin('accounts:update', { localId, password: '12345' })
      },
      'change: nothing': change({ photoUrl, ...named }, {}),
      'change: an id that does not exist': () =>
        lab.admin('accounts:update', { localId: 'kovo-check-nobody', ...named }),
      'change: no id': () => lab.admin('accounts:update', named),
      'change: a field that does not exist': change({ photoUrl, ...named }, { kovo: 1 }),
    },
    signBlob: {
      'signBlob: a short text': signBlob({ payload }),
      'signBlob: not base64': signBlob({ payload: '%%%' }),
      'signBlob: empty': signBlob({ payload: '' }),
      'signBlob: nothing to sign named': signBlob({}),
      'signBlob: a field that does not exist': signBlob({ payload, kovo: 1 }),
      'signBlob: another account of this project': signBlob(
        { payload },
        { account: `kovo-check-nobody@${PROJECT}.iam.gserviceaccount.com` },
      ),
      'signBlob: no credential': signBlob({ payload }, { headers: () => ({}) }),
      'signBlob: "owner"': signBlob({ payload }, { headers: () => as('owner') }),
      'signBlob: with a token only for the sign-in service': signBlob(
        { payload },
        { headers: onlySignIn },
      ),
    },
    'Access tokens': {
      ...Object.fromEntries(TOKEN_ADDRESSES.flatMap(accessTokens)),
      'oauth2.googleapis.com/token: right assertion, only for the sign-in service': () =>
        seconds(lab.accessToken({ scope: ONLY_SIGN_IN })),
    },
  }
}
