/**
 * Credential placeholder custody on prove hops, over the real prove host, broker and a 127.0.0.1 login app:
 *  - `kovo.jar().fetch` puts the real `user.secret()` / `kovo.users.disposable()` value on the wire, from a JSON or a
 *    url-encoded body, while the recorded request holds its label and an echoed value is masked;
 *  - every refusal (raw `user.fetch`, URL, multipart, foreign origin, retired account) sends nothing and names its own
 *    cause and the call that works. The proof rounds run the login replay of a
 *    `temporal_revocation` round and the form login of a `browser_csrf` round.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { requestFactors } from '../src/server/verify/coding-prove/prove-secret-placeholders.ts'
import type {
  SecretPlaceholderCustody,
  SecretPlaceholderEntry,
} from '../src/server/verify/coding-prove/prove-secret-placeholders.ts'
import { OWNER_SENDER } from '../src/server/boundary/auth/factor-custody.ts'
import { UNSUBSTITUTED_PLACEHOLDER_COUNTER } from '../src/server/verify/coding-prove/prove-hop-placeholder-guard.ts'
import {
  JAR_VAULT_SECRET_SUBSTITUTED_COUNTER,
  substituteHopVaultSecrets,
} from '../src/server/verify/coding-prove/prove-hop-vault-secrets.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** Holds characters a form and a JSON string each spell their own way. */
const VAULT_VALUE = 'vault+pw&7"c1'
const LABEL = '[redacted:kovo.secret:alice:secret]'
const REASON = 'secret_placeholder_unsubstituted'

interface Hit {
  readonly url: string
  readonly type: string
  readonly body: string
}

/** A login app that echoes each request body back as it was sent. */
async function loginApp(t: TestContext, scope: 'target' | 'with_sibling' = 'target') {
  const hits: Hit[] = []
  const listen = async (): Promise<string> => {
    const srv = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        const type = req.headers['content-type'] ?? ''
        hits.push({ url: req.url ?? '/', type, body })
        res.writeHead(200, {
          'content-type': type.split(';')[0] || 'text/plain',
          'set-cookie': `sid=fresh-session-${hits.length}; Path=/`,
        })
        res.end(body)
      })
    })
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
    return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  }
  const target = await listen()
  const sibling = scope === 'with_sibling' ? await listen() : null
  const rt = await createSeamScanRuntime({
    target,
    siblingOrigins: sibling === null ? [] : [sibling],
    personas: { alice: { headers: { authorization: `Bearer ${VAULT_VALUE}` } } },
  })
  t.after(() => rt.dispose())
  const record = rt.cell.seam.swarmRuntime?.personas?.get('alice')
  assert.ok(record, 'the run vault holds alice')
  // The sibling is in the run's scope, but alice's credential is registered on the target alone.
  Object.assign(record, { originAllowlist: [target] })
  const explore = (script: string) =>
    rt.kernel.runExploreScript({
      timeoutMs: 10_000,
      script: `const alice = kovo.user('alice')\nconst anon = kovo.users.anon\n${script}`,
    })
  const prove = (oracle: string, script: string) =>
    rt.kernel.runProofScript({
      ...{ oracle, args: {} },
      script: `const alice = kovo.user('alice')\n${script}`,
    })
  return { rt, hits, target, sibling, explore, prove }
}

function fieldsOf({ type, body }: Hit): Record<string, unknown> {
  if (body === '') return {}
  return type.includes('x-www-form-urlencoded')
    ? Object.fromEntries(new URLSearchParams(body))
    : (JSON.parse(body) as Record<string, unknown>)
}

/** Every spelling of `value` a carrier gives it. */
const spellings = (value: string): readonly string[] => [
  value,
  encodeURIComponent(value),
  new URLSearchParams({ v: value }).toString().slice(2),
  JSON.stringify(value).slice(1, -1),
]

function assertNoLeak(surface: unknown, values: readonly string[]): void {
  const text = JSON.stringify(surface)
  for (const leak of values.flatMap(spellings))
    for (const held of [leak, JSON.stringify(leak).slice(1, -1)])
      assert.ok(!text.includes(held), `plaintext reached the script view: ${text}`)
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

test('kovo.jar() sends user.secret() in a JSON and a form login, recording and echoing only its label', async t => {
  const app = await loginApp(t)
  const out = await app.explore(`
    const password = alice.secret('secret')
    for (const init of [
      { json: { user: 'alice', password } },
      { form: { user: 'alice', password } },
      { body: new URLSearchParams({ user: 'alice', password }) },
    ]) {
      const res = await kovo.jar().fetch('/login', { method: 'POST', ...init })
      console.log(res.status + ' ' + await res.text())
    }`)
  assert.equal(out.ok, true, JSON.stringify(out))
  assert.deepEqual(
    app.hits.map(h => [h.type.split(';')[0], fieldsOf(h)]),
    ['application/json', ...Array(2).fill('application/x-www-form-urlencoded')].map(type => [
      type,
      { user: 'alice', password: VAULT_VALUE },
    ]),
  )
  const json = JSON.stringify({ user: 'alice', password: LABEL })
  const form = `user=alice&password=${LABEL}`
  assert.deepEqual(
    out.exchanges.map(x => x.requestBody),
    [json, form, form].map(body => ({ bytes: Buffer.byteLength(body), sha256: sha256(body) })),
  )
  assert.equal(out.consoleLines.length, 3)
  // The broker and the round each mask an echo under their own label of the slot.
  for (const line of out.consoleLines)
    assert.match(line, /^200 .*\[(?:persona|redacted:kovo\.secret):alice:secret\]/)
  assertNoLeak(out, [VAULT_VALUE])
  assert.equal(app.rt.counters()[JAR_VAULT_SECRET_SUBSTITUTED_COUNTER], 3)
  assert.equal(app.rt.counters()[UNSUBSTITUTED_PLACEHOLDER_COUNTER] ?? 0, 0)
})

test('kovo.jar() signs a disposable account up and in, from JSON and form bodies', async t => {
  const app = await loginApp(t)
  const out = await app.explore(`
    const account = kovo.users.disposable()
    const jar = kovo.jar()
    await jar.fetch('/signup', { method: 'POST', json: account })
    console.log(await (await jar.fetch('/login', { method: 'POST', form: account })).text())`)
  assert.equal(out.ok, true, JSON.stringify(out))
  const [signup, login] = app.hits.map(fieldsOf)
  assert.ok(signup)
  assert.deepEqual(login, signup, 'both bodies name one account')
  const { email, password } = signup
  assert.ok(typeof email === 'string' && typeof password === 'string')
  assert.ok(!`${email}${password}`.includes('kovo-secret-'), 'the wire holds real values')
  assert.match(out.consoleLines.join('\n'), /\[redacted:kovo\.disposable:d\d+:ephemeralPassword\]/)
  assertNoLeak(out, [email, password])
})

const ARMS = [
  {
    oracle: 'temporal_revocation',
    arm: "kovo.control('freshLoginGranted', send)",
    init: 'json: { user: "alice", password }',
  },
  {
    oracle: 'browser_csrf',
    arm: 'kovo.probe(send)',
    init: 'form: { user: "alice", password }',
  },
] as const

for (const { oracle, arm, init } of ARMS) {
  test(`${oracle}: a proof round's login reaches the wire on a jar and never on user.fetch`, async t => {
    const app = await loginApp(t)
    const round = (sender: string) =>
      app.prove(
        oracle,
        `const password = alice.secret('secret')
        const sender = ${sender}
        const send = () => sender.fetch('/login', { method: 'POST', ${init} })
        await ${arm}`,
      )
    const jar = await round('kovo.jar()')
    assert.notEqual(jar.reasonCode, REASON, JSON.stringify(jar))
    assert.ok(app.hits.length >= 1)
    assert.equal(fieldsOf(app.hits[0]!)['password'], VAULT_VALUE)
    assertNoLeak(jar, [VAULT_VALUE])

    app.hits.length = 0
    const raw = await round('kovo.users.anon')
    assert.equal(raw.reasonCode, REASON, JSON.stringify(raw))
    assert.match(raw.hint ?? '', /kovo\.jar\(\)\.fetch\(url, \{ method: 'POST', json: /)
    assert.match(raw.hint ?? '', /anon\.loginAs\(/)
    assert.deepEqual(app.hits, [])
    assertNoLeak(raw, [VAULT_VALUE])
  })
}

test('a raw user.fetch refuses a credential placeholder in every carrier with zero hops', async t => {
  const app = await loginApp(t)
  const out = await app.explore(`
    const post = init => ({ method: 'POST', ...init })
    for (const secret of [alice.secret('secret'), kovo.users.disposable().password])
      for (const sender of [anon, alice])
        for (const [url, init] of [
          ['/login', post({ json: { password: secret } })],
          ['/login', post({ form: { password: secret } })],
          ['/login', { headers: { 'x-key': secret } }],
          ['/login?password=' + secret, {}],
        ])
          await sender.fetch(url, init).then(() => console.log('SENT'), e => console.log(e.message))`)
  assert.equal(out.consoleLines.length, 16, JSON.stringify(out))
  for (const line of out.consoleLines) {
    assert.match(line, /^user\.fetch: .*never substitutes, so nothing was sent/)
    assert.match(line, /signs in on that jar first/)
    assert.match(line, /Usage: kovo\.jar\(\)\.fetch\(url, .*anon\.loginAs\(/)
  }
  assert.deepEqual(app.hits, [])
  assert.equal(app.rt.counters()[UNSUBSTITUTED_PLACEHOLDER_COUNTER], 16)
  assertNoLeak(out, [VAULT_VALUE])
})

test('the secret a user.fetch refused rides a signed-in jar, as the refusal says', async t => {
  const app = await loginApp(t)
  const out = await app.prove(
    'temporal_revocation',
    `const password = alice.secret('secret')
    const jar = kovo.jar()
    await jar.fetch('/login', { method: 'POST', json: { user: 'alice', password } })
    await jar.fetch('/password', { method: 'POST', json: { current: password, next: 'n3xt-value' } })`,
  )
  assert.notEqual(out.reasonCode, REASON, JSON.stringify(out))
  assert.deepEqual(app.hits.slice(0, 2).map(fieldsOf), [
    { user: 'alice', password: VAULT_VALUE },
    { current: VAULT_VALUE, next: 'n3xt-value' },
  ])
})

test('a jar refuses a placeholder in the URL, a multipart body or at a foreign origin, each by its own cause', async t => {
  const app = await loginApp(t, 'with_sibling')
  const out = await app.explore(`
    const password = alice.secret('secret')
    const multipart = new FormData()
    multipart.set('password', password)
    for (const [url, init] of [
      ['/login?password=' + password, {}],
      ['/login', { body: multipart }],
      ['${app.sibling}/login', { json: { password } }],
    ])
      await kovo.jar().fetch(url, { method: 'POST', ...init }).then(
        () => console.log('SENT'), e => console.log(e.message))`)
  const [url, multipart, foreign, ...rest] = out.consoleLines
  assert.deepEqual(rest, [], JSON.stringify(out))
  assert.match(
    url ?? '',
    /^kovo\.jar: a .* placeholder in the URL is never .* move it to a header or the `json` \/ `form` body/,
  )
  assert.match(
    multipart ?? '',
    /^kovo\.jar: a multipart \(FormData\) .* send the field as `json` or `form`/,
  )
  assert.ok(
    foreign?.startsWith(
      `kovo.jar: secret_foreign_origin: the placeholder never resolves at ${app.sibling}, so nothing was sent`,
    ),
    foreign,
  )
  assert.ok(foreign?.includes(`signs in on (${app.target})`), foreign)
  for (const line of out.consoleLines) assert.match(line, /Usage: kovo\.jar\(\)\.fetch\(url, /)
  assert.deepEqual(app.hits, [])
  assertNoLeak(out, [VAULT_VALUE])
})

const ORIGIN = 'http://127.0.0.1:9'

/** The refusal of a jar hop whose body holds the placeholder of `entry`, whose vault holds no value. */
function jarRefusal(entry: SecretPlaceholderEntry): ProveSandboxApiMisuseError {
  const custody: SecretPlaceholderCustody = {
    placeholders: new Map([['kovo-secret-held', entry]]),
    port: {
      allowedOrigins: new Set([ORIGIN]),
      personaLoginOrigins: () => new Set([ORIGIN]),
      vaultSecret: () => null,
      stepUpFactorCode: () => null,
    },
  }
  try {
    substituteHopVaultSecrets(
      { kind: 'substitute_vault', custody: [custody] },
      {
        ...{ resolvedHref: `${ORIGIN}/login`, origin: ORIGIN, resolvedHeaders: {} },
        ...{ resolvedBody: '{"v":"kovo-secret-held"}', wireBodyCarrier: undefined },
      },
      requestFactors('peek', OWNER_SENDER),
    )
  } catch (e) {
    assert.ok(e instanceof ProveSandboxApiMisuseError)
    return e
  }
  return assert.fail('the hop was not refused')
}

test('a retired disposable account is refused with zero hops and asks for a new one', async t => {
  const app = await loginApp(t)
  const first = await app.explore('console.log(kovo.users.disposable().password)')
  const ended = first.consoleLines[0] ?? ''
  assert.match(ended, /^kovo-secret-[0-9a-f]{24}$/)
  const out = await app.explore(`
    await kovo.jar().fetch('/login', { method: 'POST', json: { password: '${ended}' } })
      .then(() => console.log('SENT'), e => console.log(e.message))`)
  const [line] = out.consoleLines
  assert.match(
    line ?? '',
    /^kovo\.jar: secret_retired: this kovo\.users\.disposable\(\) account has ended/,
  )
  assert.match(
    line ?? '',
    /Usage: const account = kovo\.users\.disposable\(\); await kovo\.jar\(\)\.fetch\(/,
  )
  assert.deepEqual(app.hits, [])
})

test('a vault slot or factor the host no longer holds is retired, never called a foreign origin', () => {
  const entries: readonly (readonly [SecretPlaceholderEntry, RegExp])[] = [
    [{ kind: 'vault', persona: 'alice', slot: 'password' }, /value of this user\.secret\(\) slot/],
    [
      { kind: 'factor', persona: 'alice', validity: 'derived', issued: new Set<string>() },
      /second factor of this user/,
    ],
  ]
  for (const [entry, cause] of entries) {
    const refused = jarRefusal(entry)
    assert.equal(refused.reasonCode, REASON)
    assert.match(refused.message, /^kovo\.jar: secret_retired: /)
    assert.match(refused.message, cause)
  }
})
