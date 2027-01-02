/**
 * A proof hop to a `#gql:<opId>` url whose GraphQL document travels in the url query, a form body or a multipart
 * `operations` part: carriers the host's own GraphQL codec decodes, so the operation key must not make them unsendable.
 * Real `createSeamScanRuntime` -> prove host -> broker -> loopback wire -> kernel (`jwt_oauth_bypass`): the vulnerable twin
 * accepts a token with a forged signature, the clean twin verifies it. The app answers only when the document arrived.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'loopback-carrier-jwt-key-51f0c7'
const SID = 'member-session-2d7c90e4b1a8f365'
const VIEWER = { id: 'user-7', email: 'u7@corp.example.test' }
const DOCUMENT = '{ viewer { id email } }'
const OPERATION_KEY = '#gql:query:viewer'

const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const sign = (head: string, key: string): string =>
  createHmac('sha256', key).update(head).digest('base64url')
const HEAD = `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: VIEWER.id, iat: 1 })}`
const FORGED = `${HEAD}.${sign(HEAD, 'a-key-the-server-never-held')}`

type Twin = 'vuln' | 'clean'

/** The token check: the vulnerable twin accepts a well-formed JWS without verifying its signature. */
function tokenAccepted(twin: Twin, token: string | string[] | undefined): boolean {
  const [h, p, s] = String(token ?? '').split('.')
  if (!h || !p || !s) return false
  return twin === 'vuln' || sign(`${h}.${p}`, KEY) === s
}

/** The GraphQL document of a request, read from the carrier its content type names, else from the url query. */
async function documentOf(req: IncomingMessage, url: URL): Promise<unknown> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  const type = String(req.headers['content-type'] ?? '')
  if (!type.includes('form')) return url.searchParams.get('query')
  const init = { method: 'POST', headers: { 'content-type': type }, body: Buffer.concat(chunks) }
  const form = await new Request(url, init).formData()
  const operations = form.get('operations')
  if (typeof operations !== 'string') return form.get('query')
  return (JSON.parse(operations) as { query: string }).query
}

async function harness(t: TestContext) {
  const posts: string[] = []
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const twin = url.pathname.split('/')[1] as Twin
    const hasDocument = (await documentOf(req, url)) === DOCUMENT
    posts.push(`${req.method} ${url.pathname} document=${hasDocument}`)
    const member = (req.headers.cookie ?? '').includes(`sid=${SID}`)
    const status = !hasDocument
      ? 400
      : member || tokenAccepted(twin, req.headers['x-auth-token'])
        ? 200
        : 401
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(status === 200 ? { data: { viewer: VIEWER } } : { error: 'refused' }))
  }
  const app = await listenDisposable(t, (req, res) => void handle(req, res))
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
  t.after(() => rt.dispose())
  const prove = (twin: Twin, carrier: Carrier, key: string): Promise<ProofScriptOutcome> =>
    rt.kernel.runProofScript({
      oracle: 'jwt_oauth_bypass',
      script: scriptOf(carrier.init),
      args: {
        tamperKind: 'unverified_signature',
        url: `/${twin}/graphql${carrier.query}${key}`,
        document: DOCUMENT,
        forged: FORGED,
      },
    })
  return { prove, posts }
}

/** `query` is written on the url before the key; `init` is the script source of the fetch options that carry a body. */
interface Carrier {
  readonly query: string
  readonly init: string
}
const scriptOf = (init: string): string => `
const send = (who, headers = {}) =>
  kovo.user(who).fetch(kovo.args.url, { method: 'POST', headers, ...(${init}) })
await kovo.control('baseline', () => send('member'))
await kovo.control(() => send('anonymous', { 'x-auth-token': 'junk' }))
await kovo.control('unauthControl', () => send('anonymous'))
await kovo.probe(() => send('anonymous', { 'x-auth-token': kovo.args.forged }))`

const URL_QUERY: Carrier = { query: `?query=${encodeURIComponent(DOCUMENT)}`, init: '{}' }
const BODY_CARRIERS: Readonly<Record<string, Carrier>> = {
  'form-urlencoded body': { query: '', init: '{ form: { query: kovo.args.document } }' },
  'multipart operations part': {
    query: '',
    init: `(() => {
      const fd = new FormData()
      fd.append('operations', JSON.stringify({ query: kovo.args.document }))
      fd.append('map', '{}')
      return { body: fd }
    })()`,
  },
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, hint: out.hint, trace: out.trace })

describe('a forged-token read whose GraphQL document is in the url query', () => {
  it('vulnerable twin: confirms on the plain url', async t => {
    const { prove } = await harness(t)
    const out = await prove('vuln', URL_QUERY, '')
    assert.equal(out.confirmed, true, brief(out))
  })

  it('vulnerable twin: the same proof confirms on the operation-key url', async t => {
    const { prove, posts } = await harness(t)
    const out = await prove('vuln', URL_QUERY, OPERATION_KEY)
    assert.equal(out.confirmed, true, `requests sent: ${posts.length} ${brief(out)}`)
  })

  it('clean twin: the signature-verifying app rejects on both urls', async t => {
    const { prove } = await harness(t)
    const plain = await prove('clean', URL_QUERY, '')
    assert.equal(plain.confirmed, false, brief(plain))
    assert.match(JSON.stringify(plain), /probe_not_served/)
    const keyed = await prove('clean', URL_QUERY, OPERATION_KEY)
    assert.equal(keyed.confirmed, false, brief(keyed))
  })
})

// These two carriers do not confirm under this oracle even on the plain url, so only the sending is asserted.
for (const [name, carrier] of Object.entries(BODY_CARRIERS)) {
  it(`an operation-key url with its document in the ${name} reaches the app like the plain url`, async t => {
    const { prove, posts } = await harness(t)
    await prove('vuln', carrier, '')
    const plain = posts.splice(0)
    assert.equal(plain.length, 4)
    const out = await prove('vuln', carrier, OPERATION_KEY)
    assert.deepEqual(posts, plain, brief(out))
  })
}

it('an operation-key POST with no document in any carrier is refused before the wire', async t => {
  const { prove, posts } = await harness(t)
  const out = await prove('vuln', { query: '', init: '{}' }, OPERATION_KEY)
  assert.equal(out.confirmed, false, brief(out))
  assert.equal(out.reasonCode, 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY')
  assert.deepEqual(posts, [])
})
