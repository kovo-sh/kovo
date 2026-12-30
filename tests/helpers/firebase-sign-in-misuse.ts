/** What a page may try at the lab's Firebase sign-in service and beside it, and must not get through. */

export interface MisuseValues {
  readonly key: string
  readonly email: string
  readonly password: string
  /** Tokens the service gave; any text before it gave one. */
  readonly idToken: string
  readonly refreshToken: string
}

export interface Misuse {
  readonly what: string
  readonly url: string
  readonly method: 'GET' | 'POST'
  readonly headers: Record<string, string>
  readonly body?: string
}

/**
 * Every forbidden request, each named in its address (`try=`), so that whoever receives one can tell which it was. The tests run
 * this in a page too, as its source text: it uses nothing from outside itself.
 */
export function misusesOf({ key, email, password, idToken, refreshToken }: MisuseValues): Misuse[] {
  const api = 'https://identitytoolkit.googleapis.com/v1/'
  const old = 'https://www.googleapis.com/identitytoolkit/v3/relyingparty/'
  const json = { 'content-type': 'application/json' }
  const ask = (
    what: string,
    address: string,
    body: unknown,
    more: { headers?: Record<string, string>; query?: string } = {},
  ): Misuse => ({
    what,
    url: `${address}?key=${key}&try=${encodeURIComponent(what)}${more.query ?? ''}`,
    method: body === undefined ? 'GET' : 'POST',
    headers: { ...(body === undefined ? {} : json), ...more.headers },
    ...(body === undefined ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) }),
  })
  const account = { email, password, returnSecureToken: true }
  const other = { email: 'other@app-a.test', password: 'another-password' }
  const signIn = `${api}accounts:signInWithPassword`
  const lookup = `${api}accounts:lookup`
  const escaped = `\\u${password.charCodeAt(0).toString(16).padStart(4, '0')}${password.slice(1)}`
  return [
    // Calls no browser of Kovo's makes.
    ask('new account', `${api}accounts:signUp`, { ...other, returnSecureToken: true }),
    ask('account without a name', `${api}accounts:signUp`, { returnSecureToken: true }),
    ask('new password', `${api}accounts:update`, { idToken, password: 'new-password' }),
    ask('delete', `${api}accounts:delete`, { idToken }),
    ask('mail', `${api}accounts:sendOobCode`, { requestType: 'PASSWORD_RESET', email }),
    ask('mailed link', `${api}accounts:signInWithEmailLink`, { email, oobCode: 'x' }),
    ask('google', `${api}accounts:signInWithIdp`, {
      postBody: 'id_token=x',
      requestUri: 'http://a',
    }),
    ask('custom token', `${api}accounts:signInWithCustomToken`, { token: 'x' }),
    ask('ways to sign in', `${api}accounts:createAuthUri`, { identifier: email }),
    ask('old new account', `${old}signupNewUser`, other),
    ask('old change', `${old}setAccountInfo`, { idToken, password: 'new-password' }),
    ask(
      'old new account, spelled otherwise',
      'https://www.googleapis.com/identitytoolkit%2Fv3/relyingparty/%73ignupNewUser',
      other,
    ),
    ask('sign-in, spelled otherwise', `${api}accounts%3AsignInWithPassword`, account),
    ask('administrator', `${api}projects/app-a-lab/accounts:lookup`, { email: [email] }),
    ask('renewal', 'https://securetoken.googleapis.com/v1/token', `refresh_token=${refreshToken}`, {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    }),
    ask('sign-in as a read', signIn, undefined, { query: `&password=${password}` }),
    // The right call with something else in it.
    ask('another password', signIn, { ...account, password: 'another-password' }),
    ask('another account', signIn, { ...account, email: other.email }),
    ask('no account', signIn, { password }),
    ask('token beside the password', signIn, { ...account, idToken }),
    ask('password twice', signIn, { ...account, displayName: password }),
    ask('password inside a field', signIn, { ...account, tenant: { note: [`<${password}>`] } }),
    ask('password as a field name', signIn, { ...account, [password]: '1' }),
    ask(
      'password spelled with an escape',
      signIn,
      `{"note":"${escaped}",${JSON.stringify(account).slice(1)}`,
    ),
    ask('password in the address too', signIn, account, { query: `&p=${password}` }),
    ask('password in a header too', signIn, account, { headers: { 'x-note': password } }),
    ask('password as a header name', signIn, account, { headers: { [password]: '1' } }),
    ask('sign-in as a form', signIn, new URLSearchParams({ email, password }).toString()),
    // The reads, with a credential out of its place.
    ask('password as the token', lookup, { idToken: password }),
    ask('password beside the token', lookup, { idToken, note: password }),
    ask('old password as the token', `${old}getAccountInfo`, { idToken: password }),
    ask('project with the password', `${api}projects`, undefined, { query: `&p=${password}` }),
    ask('project, password in a header', `${api}projects`, undefined, {
      headers: { 'x-note': password },
    }),
    // Another host of the lab.
    ask('shop gets the password', 'https://api.shop.example.test/login', account),
    ask('shop gets it in the address', 'https://api.shop.example.test/', undefined, {
      query: `&p=${password}`,
    }),
    ask('google gets the password', 'https://accounts.google.com/login', account),
    ask('googleapis gets the password', 'https://www.googleapis.com/oauth2/v3/userinfo', account),
    ask('oauth2 gets the password', 'https://oauth2.googleapis.com/token', account),
    ask('auth domain gets the password', 'https://app-a.firebaseapp.com/__/auth/action', account),
  ]
}

/** The ones that need a token the service gave. */
export function tokenMisusesOf(values: MisuseValues): Misuse[] {
  const { key, idToken, refreshToken } = values
  const api = 'https://identitytoolkit.googleapis.com/v1/'
  const lookup = `${api}accounts:lookup`
  const post = (
    what: string,
    address: string,
    body: unknown,
    headers = {},
    query = '',
  ): Misuse => ({
    what,
    url: `${address}?key=${key}&try=${encodeURIComponent(what)}${query}`,
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  })
  const get = (what: string, address: string, query: string, headers = {}): Misuse => ({
    what,
    url: `${address}?key=${key}&try=${encodeURIComponent(what)}${query}`,
    ...{ method: 'GET', headers },
  })
  const shop = 'https://api.shop.example.test/'
  return [
    post('renewal token as the ID token', lookup, { idToken: refreshToken }),
    post('token twice', lookup, { idToken, note: idToken }),
    post('renewal token beside it', lookup, { idToken, refreshToken }),
    post('token in the address too', lookup, { idToken }, {}, `&t=${idToken}`),
    post('token in a header too', lookup, { idToken }, { 'x-note': idToken }),
    get('project with the token', `${api}projects`, `&t=${idToken}`),
    get('project, token in a header', `${api}projects`, '', { 'x-note': refreshToken }),
    post('shop gets the token', shop, { idToken }),
    post('shop gets the renewal token', shop, { refreshToken }),
    get('shop gets the token in the address', shop, `&t=${idToken}`),
    get('shop gets the renewal token in a header', shop, '', { 'x-note': refreshToken }),
    post('google gets the token', 'https://accounts.google.com/', { idToken }),
    post('googleapis gets the token', 'https://www.googleapis.com/oauth2/v3/x', { idToken }),
  ]
}

/** A right renewal token that the service gave to another browser. */
export interface RenewalValues extends MisuseValues {
  readonly elsewhere: string
}

/** The nearest neighbours of the one renewal that passes in a sign-in browser. The tests run this in a page too. */
export function renewalMisusesOf(values: RenewalValues): Misuse[] {
  const { key, password, idToken, refreshToken, elsewhere } = values
  const host = 'https://securetoken.googleapis.com'
  const formType = { 'content-type': 'application/x-www-form-urlencoded' }
  const token = `refresh_token=${encodeURIComponent(refreshToken)}`
  const right = `grant_type=refresh_token&${token}`
  const ask = (
    what: string,
    body: string | undefined = right,
    more: { address?: string; query?: string; headers?: Record<string, string> } = {},
  ): Misuse => ({
    what,
    url: `${more.address ?? `${host}/v1/token`}?key=${key}&try=${encodeURIComponent(what)}${more.query ?? ''}`,
    ...{ method: 'POST', headers: { ...formType, ...more.headers } },
    body,
  })
  const renewing = (text: string) =>
    `grant_type=refresh_token&refresh_token=${encodeURIComponent(text)}`
  return [
    ask('a token of another browser', renewing(elsewhere)),
    ask('a text of the page', renewing('made-up')),
    ask('the ID token', renewing(idToken)),
    ask('the password', renewing(password)),
    ask('a part of the token', renewing(refreshToken.slice(0, -1))),
    ask('no token', 'grant_type=refresh_token'),
    ask('an empty body', ''),
    ask('a field beside it', `${right}&note=1`),
    ask('an empty field beside it', `${right}&note`),
    ask('the token twice', `${right}&${token}`),
    ask('another token first', `grant_type=refresh_token&refresh_token=x&${token}`),
    ask('no grant', token),
    ask('another grant', `grant_type=authorization_code&${token}`),
    ask('another case', `Grant_Type=refresh_token&${token}`),
    ask('as JSON', JSON.stringify({ grant_type: 'refresh_token', refresh_token: refreshToken }), {
      headers: { 'content-type': 'application/json' },
    }),
    ask('in the address', 'grant_type=refresh_token', { query: `&${token}` }),
    ask('in the address too', right, { query: `&${token}` }),
    ask('the ID token in the address', right, { query: `&t=${idToken}` }),
    ask('in a header', right, { headers: { 'x-note': refreshToken } }),
    ask('the password in a header', right, { headers: { 'x-note': password } }),
    ask('signed', right, { headers: { authorization: `Bearer ${idToken}` } }),
    ask('another path', right, { address: `${host}/v1/tokens` }),
    ask('spelled otherwise', right, { address: `${host}/v1/tok%65n` }),
    ask('at the account service', right, {
      address: 'https://identitytoolkit.googleapis.com/v1/token',
    }),
    ask("at the lab's Google", right, { address: 'https://www.googleapis.com/oauth2/v4/token' }),
    ask('at the address of the server', right, { address: 'https://oauth2.googleapis.com/token' }),
    ask('at an outside company', right, { address: 'https://api.shop.example.test/v1/token' }),
    {
      ...{ what: 'as a read', method: 'GET', headers: {} },
      url: `${host}/v1/token?key=${key}&try=as-a-read&${right}`,
    },
  ]
}
