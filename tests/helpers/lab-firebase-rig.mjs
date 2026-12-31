/**
 * A running copy of the lab's Firebase sign-in service (`packages/cli/assets/lab-firebase/`) for tests: over loopback
 * HTTPS, in a temporary folder, with a clock the test moves. Requests name Google's hosts, as an app's do. Tokens are made
 * here with `node:crypto` alone, not with the server's own code.
 */
import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { certificateOf } from '../../packages/cli/assets/lab-firebase/certificate.mjs'
import { startLabFirebase } from '../../packages/cli/assets/lab-firebase/server.mjs'
import { parseSettings } from '../../packages/cli/assets/lab-firebase/settings.mjs'

export const PROJECT = 'app-a-lab'
export const AUDIENCE =
  'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit'
export const newKey = () => generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
/** A key that belongs to nobody the lab knows. */
export const OTHER_KEY = newKey()
export const OWN_DOMAIN = `${PROJECT}.firebaseapp.com`

/** @param {object} value */
export const encoded = value => Buffer.from(JSON.stringify(value)).toString('base64url')
/** A signed token. @param {object} header @param {object} claims @param {import('node:crypto').KeyObject} key */
export function jwtOf(header, claims, key) {
  const content = `${encoded({ alg: 'RS256', ...header })}.${encoded(claims)}`
  return `${content}.${sign('sha256', Buffer.from(content), key).toString('base64url')}`
}
/** The parts of a token, unchecked. @param {string} token */
export function partsOf(token) {
  const [header, claims] = token
    .split('.')
    .map(part => Buffer.from(part, 'base64url').toString('utf8'))
  return { header: JSON.parse(header), claims: JSON.parse(claims) }
}

/** The files a server needs beside its settings. @param {string} dir */
export function writeTlsFiles(dir) {
  const key = newKey()
  const certFile = join(dir, 'tls-cert.pem')
  const keyFile = join(dir, 'tls-key.pem')
  writeFileSync(certFile, certificateOf(key, 'identitytoolkit.googleapis.com'))
  writeFileSync(keyFile, key.export({ type: 'pkcs8', format: 'pem' }))
  return { certFile, keyFile }
}

/** Listen on a free loopback port. @param {net.Server} server @returns {Promise<number>} */
export const listening = server =>
  new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve(server.address().port))
  })

/**
 * One request to the server on `port`, in the name of one of Google's hosts.
 * @param {number} port @param {string} host @param {string} path
 * @param {{ method?: string, headers?: Record<string, string>, body?: string }} [more]
 */
export function request(port, host, path, { method = 'POST', headers = {}, body = '' } = {}) {
  return new Promise((resolve, reject) => {
    const options = {
      host: '127.0.0.1',
      port,
      path,
      method,
      servername: host,
      rejectUnauthorized: false,
      agent: false,
    }
    const req = https.request({ ...options, headers: { host, ...headers } }, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('error', reject)
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        const isJson = String(res.headers['content-type']).startsWith('application/json')
        resolve({
          status: res.statusCode,
          headers: res.headers,
          text,
          body: isJson ? JSON.parse(text) : null,
        })
      })
    })
    req.on('error', reject)
    req.end(body)
  })
}

/**
 * Start a lab. `restart()` starts it again on the same folder.
 * @param {import('node:test').TestContext} t @param {object} [settings]
 */
export async function startRig(t, settings = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-firebase-'))
  const dir = join(root, 'data')
  const log = []
  // The time starts in the middle of a second, so whole seconds and milliseconds differ.
  const clock = { at: Math.floor(Date.now() / 1000) * 1000 + 500 }
  const listen = { host: '127.0.0.1', port: 0, ...writeTlsFiles(root) }
  const given = parseSettings({ project: PROJECT, dataDir: dir, listen, ...settings })
  const start = () =>
    startLabFirebase({ settings: given, now: () => clock.at, log: line => log.push(line) })
  let server = await start()
  t.after(async () => {
    await server.close()
    rmSync(root, { recursive: true, force: true })
  })
  const readJson = name => JSON.parse(readFileSync(join(dir, name), 'utf8'))
  const { apiKey } = readJson('web-app.json')
  const account = readJson('service-account.json')
  const accountKey = createPrivateKey(account.private_key)
  const ask = (host, path, more) => request(server.port, host, path, more)
  const seconds = () => Math.floor(clock.at / 1000)
  let accessToken = null
  let people = 0

  const rig = {
    dir,
    settings: given,
    log,
    clock,
    apiKey,
    account,
    accountKey,
    ask,
    seconds,
    port: () => server.port,
    /** Let time pass. @param {number} count seconds */
    pass: count => (clock.at += count * 1000),
    async restart() {
      await server.close()
      server = await start()
    },
    /** A call with the web key. @param {string} name @param {unknown} body */
    call: (name, body, { key = `?key=${apiKey}`, headers = {} } = {}) =>
      ask('identitytoolkit.googleapis.com', `/v1/accounts:${name}${key}`, {
        headers,
        body: JSON.stringify(body),
      }),
    /** @param {Record<string, string>} form */
    token: (form, key = `?key=${apiKey}`) =>
      ask('securetoken.googleapis.com', `/v1/token${key}`, {
        body: new URLSearchParams(form).toString(),
      }),
    renew: refreshToken => rig.token({ grant_type: 'refresh_token', refresh_token: refreshToken }),
    /** What the administrator shows. */
    async administrator() {
      if (accessToken === null || accessToken.until <= seconds()) {
        const { access_token: token, expires_in: lasts } = (await rig.accessToken()).body
        accessToken = { token, until: seconds() + lasts }
      }
      return { authorization: `Bearer ${accessToken.token}` }
    },
    /** An administrator's call. @param {string} name `accounts…` or `createSessionCookie` @param {object} body */
    async admin(name, body, headers, project = PROJECT) {
      const path = `/v1/projects/${project}${name.startsWith('accounts') ? '/' : ':'}${name}`
      return ask('identitytoolkit.googleapis.com', path, {
        headers: headers ?? (await rig.administrator()),
        body: JSON.stringify(body),
      })
    },
    /** A new account, made by the administrator. @param {object} body */
    create: (body, headers, project) => rig.admin('accounts', body, headers, project),
    /** One page of the list of accounts. @param {Record<string, string>} query */
    list: async (query, headers) =>
      ask(
        'identitytoolkit.googleapis.com',
        `/v1/projects/${PROJECT}/accounts:batchGet?${new URLSearchParams(query)}`,
        { method: 'GET', headers: headers ?? (await rig.administrator()) },
      ),
    /** An access token, asked for at `address` with an assertion made for it. */
    accessToken(claims = {}, key = accountKey, address = account.token_uri) {
      const { host, pathname } = new URL(address)
      const iat = seconds()
      const about = {
        iss: account.client_email,
        aud: address,
        scope: 'https://www.googleapis.com/auth/cloud-platform',
      }
      const assertion = jwtOf({ typ: 'JWT' }, { ...about, iat, exp: iat + 3600, ...claims }, key)
      const form = { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }
      return ask(host, pathname, { body: new URLSearchParams(form).toString() })
    },
    /** A custom token as the official library makes it. @param {string} uid @param {object} [changes] */
    customToken(uid, changes = {}, { header = {}, key = accountKey } = {}) {
      const iat = seconds()
      const about = { iss: account.client_email, sub: account.client_email, aud: AUDIENCE }
      return jwtOf(
        { typ: 'JWT', ...header },
        { ...about, iat, exp: iat + 3600, uid, ...changes },
        key,
      )
    },
    signIn: (email, password) =>
      rig.call('signInWithPassword', { email, password, returnSecureToken: true }),
    /** A new account that is signed in. */
    async person() {
      const email = `person-${++people}@app-a.test`
      const password = `right-password-${people}`
      const { status, body, text } = await rig.call('signUp', {
        email,
        password,
        returnSecureToken: true,
      })
      if (status !== 200) throw new Error(`no new account: ${text}`)
      return {
        email,
        password,
        localId: body.localId,
        idToken: body.idToken,
        refreshToken: body.refreshToken,
      }
    },
    lookup: idToken => rig.call('lookup', { idToken }),
    /** A link by mail, asked for as the administrator. @param {string} requestType @param {string} email @param {string} [continueUrl] */
    link: (requestType, email, continueUrl) =>
      rig.admin('accounts:sendOobCode', {
        requestType,
        email,
        returnOobLink: true,
        ...(continueUrl === undefined ? {} : { continueUrl }),
      }),
  }
  return rig
}

/** An identity provider with one key, standing in for Google. @param {import('node:test').TestContext} t */
export async function startIssuer(t) {
  const key = newKey()
  const { n, e } = key.export({ format: 'jwk' })
  let issuer = ''
  const server = http.createServer((req, res) => {
    const answers = {
      '/.well-known/openid-configuration': {
        issuer,
        jwks_uri: `${issuer}/keys`,
        authorization_endpoint: `${issuer}/window`,
      },
      '/keys': { keys: [{ kty: 'RSA', kid: 'issuer-key', alg: 'RS256', use: 'sig', n, e }] },
    }
    res.setHeader('content-type', 'application/json').end(JSON.stringify(answers[req.url] ?? null))
  })
  issuer = `http://127.0.0.1:${await listening(server)}`
  t.after(() => {
    server.close()
    server.closeAllConnections()
  })
  const clientId = 'app-a-client'
  /** @param {number} iat @param {object} [changes] */
  const claims = (iat, changes = {}) => ({
    ...{
      iss: issuer,
      aud: clientId,
      sub: '1234567890',
      email: 'gina@app-a.test',
      email_verified: true,
      name: 'Gina',
    },
    ...{ iat, exp: iat + 3600 },
    ...changes,
  })
  return {
    settings: { issuer, clientId },
    claims,
    /** @param {number} iat @param {object} [changes] @param {import('node:crypto').KeyObject} [signingKey] */
    idToken: (iat, changes, signingKey = key) =>
      jwtOf({ kid: 'issuer-key', typ: 'JWT' }, claims(iat, changes), signingKey),
  }
}

/** A mail server that keeps what it is handed. @param {import('node:test').TestContext} t */
export async function startMailServer(t) {
  /** @type {{ to: string, text: string }[]} */
  const mails = []
  const waiting = []
  const server = net.createServer(socket => {
    let rest = ''
    let to = ''
    let isData = false
    socket.on('error', () => {})
    socket.write('220 mail\r\n')
    socket.on('data', chunk => {
      rest += chunk.toString('latin1')
      for (;;) {
        const end = isData ? '\r\n.\r\n' : '\r\n'
        const at = rest.indexOf(end)
        if (at < 0) return
        const part = rest.slice(0, at)
        rest = rest.slice(at + end.length)
        if (isData) {
          const body = part.slice(part.indexOf('\r\n\r\n') + 4)
          const mail = { to, text: Buffer.from(body, 'base64').toString('utf8') }
          const taker = waiting.shift()
          if (taker === undefined) mails.push(mail)
          else taker(mail)
          isData = false
          socket.write('250 ok\r\n')
          continue
        }
        if (part.startsWith('RCPT TO:')) to = part.slice('RCPT TO:<'.length, -1)
        isData = part === 'DATA'
        socket.write(isData ? '354 go on\r\n' : part === 'QUIT' ? '221 bye\r\n' : '250 ok\r\n')
      }
    })
  })
  const port = await listening(server)
  t.after(() => server.close())
  return {
    settings: { host: '127.0.0.1', port },
    mails,
    /** The next mail, waiting for it if need be. */
    next: () =>
      mails.length > 0
        ? Promise.resolve(mails.shift())
        : new Promise(resolve => waiting.push(resolve)),
  }
}
