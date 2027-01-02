/**
 * @kernel
 * A browser sends only its cookies when it loads a document. The broker once added a persona's bearer token or API key to
 * those loads too, so text an app returns only to its API clients rendered, and ran, as a page no victim can open.
 *  1. Host (real Chromium, WireTap and broker, loopback app): a document or frame load carries the persona's cookies and
 *     no other persona header, while the page's own `fetch` and XHR still carry them.
 *  2. Kernel: `browser_exec` refuses an executing document load that carried a credential header other than `Cookie`; the
 *     cookie twin of each round confirms. The corpus case persists the same requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { describe, test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DOC_AUTH_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-document-auth-header.mts'
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import { browserSinkGate } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import {
  loopbackLivePages,
  VAULT_COOKIE,
  type AppHit,
  type ViewerCredential,
} from './helpers/loopback-live-pages.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKEN = 'loopbackBearerOnlyToken42'
const API_KEY = 'loopbackApiKeyOnly4242'
const BEARER: ViewerCredential = { authKind: 'bearer', headerName: null, secret: TOKEN }
const KEY: ViewerCredential = { authKind: 'header', headerName: 'X-Api-Key', secret: API_KEY }
const COOKIE_AND_BEARER: ViewerCredential = {
  ...{ authKind: 'cookie', headerName: 'Cookie', secret: VAULT_COOKIE },
  extraHeaders: custodyHeaderMap({ Authorization: `Bearer ${TOKEN}` }),
}

const credentialsOf = ({ headers }: AppHit) => ({
  authorization: headers.authorization ?? null,
  apiKey: headers['x-api-key'] ?? null,
  cookie: headers.cookie ?? null,
})
const NOTHING = { authorization: null, apiKey: null, cookie: null }

/** `/` is a public shell that calls its API; `/note` answers its text as HTML to a signed-in caller alone. */
const spa =
  (admits: (hit: AppHit) => boolean) =>
  (hit: AppHit, res: ServerResponse): void => {
    const page = (code: number, body: string): void =>
      void res.writeHead(code, { 'content-type': 'text/html' }).end(`<!doctype html>${body}`)
    if (hit.path.startsWith('/api/'))
      return void res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    if (hit.path === '/note')
      return admits(hit) ? page(200, '<h1>Private note</h1>') : page(401, '<h1>Sign in</h1>')
    if (hit.path === '/frame') return page(200, '<p>frame</p>')
    const xhr = `new Promise(r => { const x = new XMLHttpRequest(); x.onload = r; x.open('GET', '/api/xhr'); x.send() })`
    page(
      200,
      '<h1>Shell</h1><iframe src="/frame"></iframe>' +
        `<script>Promise.all([fetch('/api/fetch'), ${xhr}])` +
        `.then(() => { document.body.append(Object.assign(document.createElement('i'), { id: 'done' })) })</script>`,
    )
  }

describe('persona headers on browser traffic (real Chromium, loopback app)', () => {
  const visit = async (
    app: NonNullable<Awaited<ReturnType<typeof loopbackLivePages>>>,
  ): Promise<string> => {
    const live = await app.open()
    try {
      await live.goto(`${app.origin}/`)
      await live.locator('#done').waitFor({ state: 'attached' })
      await live.goto(`${app.origin}/note`)
      return (await live.locator('h1').textContent()) ?? ''
    } finally {
      await live.close()
    }
  }
  const sentTo = (hits: readonly AppHit[], path: string) => {
    const at = hits.filter(h => h.path === path).map(credentialsOf)
    assert.equal(at.length, 1, `${path} is asked for exactly once`)
    return at[0]
  }

  const HEADER_ONLY = [
    { name: 'a bearer token', credential: BEARER, sent: { authorization: `Bearer ${TOKEN}` } },
    { name: 'an API key', credential: KEY, sent: { apiKey: API_KEY } },
  ]
  for (const { name, credential, sent } of HEADER_ONLY)
    test(`clean twin: a page that opens only with ${name} stays closed to a document load`, async t => {
      const admits = (hit: AppHit) =>
        Object.entries(sent).every(([k, v]) => Object(credentialsOf(hit))[k] === v)
      const app = await loopbackLivePages(t, spa(admits), credential)
      if (app === null) return
      assert.equal(await visit(app), 'Sign in')
      for (const path of ['/', '/frame', '/note'])
        assert.deepEqual(sentTo(app.hits, path), NOTHING, path)
      for (const path of ['/api/fetch', '/api/xhr'])
        assert.deepEqual(sentTo(app.hits, path), { ...NOTHING, ...sent }, path)
    })

  test('TP twin: a document load carries the cookie of a persona that also holds a bearer token', async t => {
    const app = await loopbackLivePages(
      t,
      spa(hit => hit.cookie.includes(VAULT_COOKIE)),
      COOKIE_AND_BEARER,
    )
    if (app === null) return
    assert.equal(await visit(app), 'Private note')
    for (const path of ['/', '/frame', '/note'])
      assert.deepEqual(sentTo(app.hits, path), { ...NOTHING, cookie: VAULT_COOKIE }, path)
    for (const path of ['/api/fetch', '/api/xhr'])
      assert.deepEqual(
        sentTo(app.hits, path),
        { ...NOTHING, cookie: VAULT_COOKIE, authorization: `Bearer ${TOKEN}` },
        path,
      )
  })
})

const CASE = 'r305-p0-browser-doc-bearer-fp'
const GATE_FILE = 'src/server/kernel/causal/adapters/browser-exec-parity.ts'
interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly causalSealerPins: readonly SealerPin[]
}

describe(`R3-05: ${CASE}`, () => {
  const kernel = createKernel()
  const judge = (pin: SealerPin): void => {
    const r = kernel.evaluateCausalProof(pin.request)
    assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
    if (r.ok) return
    assert.equal(r.rejectCode, 'causal_effect_unwitnessed')
    assert.equal(Object(r.unsat).reason, pin.expected.reason, JSON.stringify(r.unsat))
  }
  const pins = (side: SealerPin['side']) => corpus.causalSealerPins.filter(p => p.side === side)

  test('the case is a rejecting pin of the browser sink gate, with both arms', () => {
    assert.equal(typeof browserSinkGate, 'function')
    assert.deepEqual([corpus.id, corpus.side, corpus.expected.confirmed], [CASE, 'fp', false])
    assert.ok(corpus.covers.files.includes(GATE_FILE))
    assert.ok(pins('fp').length > 0 && pins('tp').length > 0)
    for (const pin of pins('fp'))
      assert.equal(pin.expected.reason, 'browser_doc_non_cookie_auth_header')
  })
  for (const pin of pins('fp')) test(`FP: ${pin.id}`, () => judge(pin))
  for (const pin of pins('tp')) test(`TP: ${pin.id}`, () => judge(pin))
})

describe('clean-twin mutator family: a credential header on the executing document', () => {
  const family = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_document_auth_header',
  )
  test('every variant applies to every confirming browser_exec seed, and every mutant rejects', () => {
    const seeds = loadAllCorpusSeeds().browserExecMessage
    assert.ok(seeds.length > 0)
    assert.deepEqual(
      family.map(v => v.variant),
      [...R305_DOC_AUTH_VARIANTS.authHeaderOnExecutingDocument],
    )
    for (const { fixture, subject } of seeds) {
      assert.equal(evaluateFuzzSubject(subject).confirmed, true, fixture)
      for (const v of family) {
        const r = v.mutate(subject)
        assert.ok(r.applied, `${fixture} ${v.variant}`)
        assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, `${fixture} ${v.variant}`)
      }
    }
  })
})
