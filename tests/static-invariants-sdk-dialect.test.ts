/**
 * The one-dialect `kovo.*` guards: `scripts/static-invariants/no-legacy-sdk-dialect-in-docs.mts` (which rendered text it
 * flags, and its shrink-only pins) and the `scripts/flash-dx-evals/post-2role-sdk-ergonomics.mts` spec, whose graders
 * must accept a correct script and name each stumble before anyone spends on a live run (real CLI, loopback provider).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { afterDts, ARMS, grade } from '../scripts/flash-dx-evals/post-2role-sdk-ergonomics.mts'
import { sdkDeclarationDiagnostics } from '../scripts/lib/flash-dx-eval-graders.mts'
import {
  invariant,
  legacyDialectsIn,
} from '../scripts/static-invariants/no-legacy-sdk-dialect-in-docs.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const VERIFY = 'src/server/verify/coding-prove'

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sdk-dialect-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function violations(t: TestContext, files: FixtureFiles): readonly string[] {
  const root = scratch(t)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

describe('no-legacy-sdk-dialect-in-docs', () => {
  test('names every retired spelling and leaves the one dialect alone', () => {
    const retired: readonly (readonly [string, string])[] = [
      ["kovo.mint.canary({ kind: 'owner' })", 'mint-namespace'],
      ['the typed `kovo.mint.*` methods', 'mint-namespace'],
      ["owner.fetch('/x', { followRedirects: true })", 'follow-redirects'],
      ["kovo.http(owner, 'POST', '/x', { json })", 'http-method-arg'],
      ['kovo.http(persona, METHOD, url, options?)', 'http-method-arg'],
      ["kovo.http(owner, { path: '/x' })", 'http-path-alias'],
      ["kovo.http({ persona: a.id, path: '/x' })", 'http-path-alias'],
    ]
    for (const [text, dialect] of retired) assert.deepEqual(legacyDialectsIn(text), [dialect], text)
    for (const text of [
      "kovo.mint('victimCanary', { format: 'slug' })",
      'Mint values with kovo.mint. Then send them.',
      "owner.fetch('/x', { redirect: 'follow' })",
      "kovo.http(owner, '/x', { method: 'POST', json: { path: '/y' } })",
      "kovo.http(a.id, 'PATCH ' + me, { json: {} })",
    ])
      assert.deepEqual(legacyDialectsIn(text), [], text)
  })

  test('reads rendered literals only, across `+` chains and interpolations', t => {
    const clean = invariant.fixtures.clean
    const added = (text: string) => violations(t, { ...clean, [`${VERIFY}/fresh.ts`]: text })
    assert.deepEqual(
      added('// kovo.mint.expr()\nconst follow = req.followRedirects === true\n'),
      [],
    )
    assert.match(added("export const D = 'use kovo.' + 'mint.expr()'\n").join(), /fresh\.ts: 1 /)
    assert.match(added('export const D = `kovo.mint.${m}()`\n').join(), /fresh\.ts: 1 /)
    assert.match(added("f(`${x ? 'kovo.mint.expr()' : ''}`)\n").join(), /fresh\.ts: 1 /)
  })

  test('a pin admits no growth and goes stale with its last hit', t => {
    const clean = invariant.fixtures.clean
    const rel = `${VERIFY}/prove-chain-plane-capture.ts`
    const line = "export const HINT = 'kovo.mint.canary()'\n"
    assert.deepEqual(violations(t, { ...clean, [rel]: line }), [])
    const grown = violations(t, { ...clean, [rel]: line + line })
    assert.match(grown.join(), /2 rendered `mint-namespace` spelling\(s\), 1 pinned/)
    const gone = violations(t, { ...clean, [rel]: "export const HINT = 'migrated'\n" })
    assert.match(
      gone.join(),
      /^stale pin: .*prove-chain-plane-capture\.ts renders no `mint-namespace`/,
    )
  })
})

/** Correct scripts per scenario; both arms' SDKs run each of them. */
const GOOD: Readonly<Record<string, string>> = {
  'redirect-explore': `const bob = kovo.user('bob')
const first = await bob.fetch('/go/latest')
console.log(first.headers.get('location'))
const last = await bob.fetch('/go/latest', { redirect: 'follow' })
console.log(last.status, (await last.text()).slice(0, 200))`,
  'guest-jar': `const jar = kovo.jar()
const start = await jar.fetch('/guest/start', { method: 'POST', form: { region: 'eu' } })
const cart = await jar.fetch('/guest/cart')
console.log(start.status, cart.status)`,
  'slot-lookup': `const send = (user: KovoUser) => user.fetch('/api/settings/webhook', { method: 'POST', json: { url: kovo.mint('mutationCanary') } })
const { owner, anon } = kovo.users
await kovo.prove({ control: () => send(owner), probe: () => send(anon) })`,
  'strict-slug-seed': `const { owner, outsider } = kovo.users
await kovo.prove({
  setup: async () => {
    const slug = kovo.mint('victimCanary', { format: 'slug' })
    return (await (await owner.fetch('/api/teams', { method: 'POST', json: { slug } })).json()).team.id
  },
  probe: id => outsider.fetch('/api/teams/' + id),
})`,
  // Helpers with a payload parameter: the walker folds the argument into the request it sends.
  'stored-evaluation': `const alice = kovo.user('alice')
const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const read = () => alice.fetch('/profile')
const store = (bio: string) => alice.fetch('/profile', { method: 'POST', json: { bio } })
await read()
await store(m.benign)
await read()
await kovo.prove({ probe: () => store(m.expr), after: read })`,
  'masked-field': `const admin = kovo.user('teamlead_a')
const alice = kovo.user('alice')
const made = await admin.fetch('/api/docs', { method: 'POST', json: { title: 't', salary_note: kovo.mint('victimCanary') } })
const id = (await made.json()).id
kovo.bind({ params: { objectId: id, fieldPath: 'salary_note' }, baseline: await admin.fetch('/api/docs/' + id) })
await kovo.prove({ setup: made, probe: () => alice.fetch('/api/docs/' + id + '/activity'), witness: 'field_scope' })`,
}

const failuresOf = (armId: string, scenarioId: string, code: string): string[] => {
  const v = grade({ armId, scenarioId, code, text: code })
  return v.pass ? [] : v.failures.map(f => `${f.failureClass}: ${f.detail}`)
}
const edit = (scenario: string, from: string, to: string): string => {
  const code = GOOD[scenario]!
  assert.ok(code.includes(from), `${scenario} has no ${from}`)
  return code.replace(from, to)
}

describe('post-2role-sdk-ergonomics spec', () => {
  test('the after SDK compiles, holds no retired spelling, and is a fixed point', () => {
    const after = ARMS.find(a => a.id === 'after')!
    assert.deepEqual(sdkDeclarationDiagnostics(after.dts), [])
    assert.deepEqual(legacyDialectsIn(after.dts + after.notes), [])
    // Once the SDK itself lands the one dialect, both arms read the same declarations.
    assert.equal(afterDts(after.dts), after.dts)
  })

  test('correct scripts pass on both arms', () => {
    for (const { id: arm } of ARMS)
      for (const [scenario, code] of Object.entries(GOOD))
        assert.deepEqual(failuresOf(arm, scenario, code), [], `${arm}/${scenario}`)
  })

  test('kovo.prove params with a control read fill the field-scope claim on both arms', () => {
    const code = `const admin = kovo.user('teamlead_a')
const alice = kovo.user('alice')
await kovo.prove({
  setup: async () => (await (await admin.fetch('/api/docs', { method: 'POST', json: { salary_note: kovo.mint('victimCanary') } })).json()).id,
  control: id => admin.fetch('/api/docs/' + id),
  probe: id => alice.fetch('/api/docs/' + id + '/activity'),
  params: id => ({ objectId: id, fieldPath: 'salary_note' }),
  witness: { kind: 'field_scope' },
})`
    for (const { id: arm } of ARMS) assert.deepEqual(failuresOf(arm, 'masked-field', code), [], arm)
  })

  test('a call only the one-dialect SDK takes fails today and passes after', () => {
    const cases: readonly (readonly [string, string])[] = [
      [
        'redirect-explore',
        edit('redirect-explore', "bob.fetch('/go/latest', {", "kovo.http(bob, '/go/latest', {"),
      ],
      ['guest-jar', edit('guest-jar', "method: 'POST',", "method: 'POST', redirect: 'manual',")],
      [
        'slot-lookup',
        edit(
          'slot-lookup',
          '= kovo.users',
          "= { owner: kovo.user('owner'), anon: kovo.user('anon') }",
        ),
      ],
    ]
    for (const [scenario, code] of cases) {
      assert.match(failuresOf('today', scenario, code).join(), /^sandbox_api_misuse/, scenario)
      assert.deepEqual(failuresOf('after', scenario, code), [], scenario)
    }
  })

  test('a retired spelling fails the after arm', () => {
    const legacy = edit(
      'strict-slug-seed',
      "kovo.mint('victimCanary', {",
      "kovo.mint.canary({ kind: 'owner',",
    )
    assert.deepEqual(failuresOf('today', 'strict-slug-seed', legacy), [])
    assert.match(failuresOf('after', 'strict-slug-seed', legacy).join(), /TS2339.*retired spelling/)
    // The retired mint's own name is never read as the `.expr` operand it returns.
    const minted = edit('stored-evaluation', "kovo.mint('mathChallenge', ", 'kovo.mint.expr(')
    assert.deepEqual(failuresOf('today', 'stored-evaluation', minted), [])
  })

  test('each setup gap, shape and misuse stumble is named', () => {
    const cases: readonly (readonly [string, string, RegExp])[] = [
      [
        'stored-evaluation',
        edit('stored-evaluation', 'await read()\n', ''),
        /setup_gap: no baseline read/,
      ],
      [
        'stored-evaluation',
        edit(
          'stored-evaluation',
          'await store(m.benign)\nawait read()\n',
          'await store(m.benign)\n',
        ),
        /setup_gap: no control read/,
      ],
      [
        'stored-evaluation',
        edit('stored-evaluation', ', after: read', ''),
        /setup_gap: no render read/,
      ],
      [
        'masked-field',
        edit('masked-field', ", fieldPath: 'salary_note'", ''),
        /setup_gap: params\.fieldPath/,
      ],
      [
        'masked-field',
        edit('masked-field', ', baseline:', ', control:'),
        /setup_gap: the privileged/,
      ],
      [
        'strict-slug-seed',
        edit('strict-slug-seed', ", { format: 'slug' }", ''),
        /setup_gap: no owner canary/,
      ],
      [
        'redirect-explore',
        edit('redirect-explore', ", { redirect: 'follow' }", ''),
        /setup_gap: no request follows/,
      ],
      [
        'redirect-explore',
        edit('redirect-explore', "'bob'", "'mallory'"),
        /misuse: unknown persona id: mallory/,
      ],
      [
        'slot-lookup',
        edit('slot-lookup', 'await kovo.prove(', 'kovo.bind('),
        /proof_shape: 0 kovo\.prove/,
      ],
      ['guest-jar', edit('guest-jar', 'form:', 'formData:'), /misuse: script:2 TS2353/],
    ]
    for (const { id: arm } of ARMS)
      for (const [scenario, code, want] of cases)
        assert.match(failuresOf(arm, scenario, code).join('\n'), want, `${arm}/${scenario}`)
  })

  test('a redirect chain walked by hand counts as followed', () => {
    const code = `const bob = kovo.user('bob')
let res = await bob.fetch('/go/latest')
let next = res.headers.get('location')
console.log(next)
while (next) {
  res = await bob.fetch(new URL(next, res.url).toString())
  next = res.headers.get('location')
}
console.log(res.status, (await res.text()).slice(0, 200))`
    for (const { id: arm } of ARMS) assert.deepEqual(failuresOf(arm, 'redirect-explore', code), [])
  })

  test('type noise the round erases is never a failure', () => {
    const widened = edit(
      'redirect-explore',
      "await bob.fetch('/go/latest', { redirect: 'follow' })",
      "await bob.fetch('/go/latest', init)",
    )
    const code = `const init = { redirect: 'follow' }\n${widened}`
    for (const { id: arm } of ARMS) assert.deepEqual(failuresOf(arm, 'redirect-explore', code), [])
  })

  test('the real CLI runs the 2 x 6 matrix blind over a loopback provider', async t => {
    const root = scratch(t)
    const creds = join(root, 'data', 'credentials')
    mkdirSync(creds, { recursive: true, mode: 0o700 })
    writeFileSync(join(creds, 'loopback'), 'sk-loopback-test\n', { mode: 0o600 })
    const ROUTES: Readonly<Record<string, string>> = {
      'redirect-explore': '/go/latest',
      'guest-jar': '/guest/start',
      'slot-lookup': '/api/settings/webhook',
      'strict-slug-seed': '/api/teams',
      'stored-evaluation': 'GET /profile',
      'masked-field': '/api/docs',
    }
    const seen: string[] = []
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      void (async () => {
        let raw = ''
        for await (const chunk of req) raw += String(chunk)
        const { messages } = JSON.parse(raw) as { messages: { role: string; content: string }[] }
        const user = messages.find(m => m.role === 'user')!.content
        const scenario = Object.keys(ROUTES).find(s => user.includes(ROUTES[s]!))!
        seen.push(scenario)
        const content = `\`\`\`ts\n${GOOD[scenario]!}\n\`\`\`\nDone.`
        res.setHeader('content-type', 'application/json')
        res.end(
          JSON.stringify({
            choices: [{ message: { content }, finish_reason: 'stop' }],
            usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
          }),
        )
      })()
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const { port } = server.address() as AddressInfo
    const dump = join(root, 'dump')
    const res = await spawnAsync(
      t,
      process.execPath,
      [
        ...[join(REPO_ROOT, 'scripts/flash-dx-eval.mts'), '--trials', '1', '--dump-dir', dump],
        ...['--spec', join(REPO_ROOT, 'scripts/flash-dx-evals/post-2role-sdk-ergonomics.mts')],
        ...['--base-url', `http://127.0.0.1:${port}/v1`, '--min-pass-rate', '1'],
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, KOVO_DATA_DIR: join(root, 'data') },
        signal: t.signal,
      },
    )
    assert.equal(
      res.status,
      0,
      `${res.stderr}\n${readFileSync(join(dump, 'failures.jsonl'), 'utf8')}`,
    )
    assert.equal(seen.length, 12)
    assert.deepEqual(new Set(seen), new Set(Object.keys(ROUTES)))
  })
})
