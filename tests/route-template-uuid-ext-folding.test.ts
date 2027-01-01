/**
 * V7-L4:
 *   - `normalizeRouteTemplate` folds a UUID-named file (`<uuid>.json`) to `:id.json`, as the finding fingerprint does, so
 *     one route served from per-request files is one Tier 2 lead; static file names and other extensions stay apart;
 *   - the `missing_authentication --mode read` example passes the SDK preflight and runs VERBATIM through the real scan
 *     runtime and kernel: it confirms on a loopback app that forgot its anonymous read check, and its public clean twin
 *     never confirms.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { extractRouteFamily } from '../src/server/core/coverage/obligation-priority.ts'
import { normalizeEndpointTemplate } from '../src/server/core/dedup/finding-fingerprint.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../src/server/core/url/lead-operation-key.ts'
import { normalizePathTemplate } from '../src/server/core/url/path-shape.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { preflightProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-preflight.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const UUID_A = '7b91c853-1234-4abc-8def-0123456789ab'
const UUID_B = '5ecf4acc-9876-4fed-8cba-fedcba987654'

describe('UUID-named files fold in the route template', () => {
  it('two files of one route share one template, the one the finding fingerprint spells', () => {
    for (const [dir, ext] of [
      ['attachments', 'json'],
      ['files', 'html'],
      ['files', 'tar.gz'],
    ] as const)
      for (const uuid of [UUID_A, UUID_B, UUID_A.toUpperCase()]) {
        const path = `/${dir}/${uuid}.${ext}`
        assert.equal(normalizeRouteTemplate(path), `/${dir}/:id.${ext}`)
        assert.equal(normalizeRouteTemplate(path), normalizeEndpointTemplate(path))
      }
  })

  it('static file names, other extensions and other names stay apart', () => {
    for (const path of [
      '/attachments/readme.json',
      '/attachments/config.json',
      `/attachments/report-${UUID_A}.json`,
      `/attachments/${UUID_A}.`,
    ])
      assert.equal(normalizeRouteTemplate(path), path)
    assert.notEqual(
      normalizeRouteTemplate(`/files/${UUID_A}.html`),
      normalizeRouteTemplate(`/files/${UUID_A}.json`),
    )
  })

  it('keeps the case option, a declared literal, and its own output', () => {
    const path = `/Files/${UUID_A}.PDF`
    assert.equal(normalizeRouteTemplate(path), '/Files/:id.PDF')
    assert.equal(normalizeRouteTemplate(path, { preserveCase: false }), '/files/:id.pdf')
    assert.equal(normalizeRouteTemplate(path, { collapseConcreteIds: false }), path)
    assert.equal(normalizeRouteTemplate('/Files/:id.PDF'), '/Files/:id.PDF')
    // The same-page twin checks still tell the two files apart.
    assert.equal(normalizePathTemplate(path), path)
  })

  it('one lead key per route, which never covers a static file beside it', () => {
    const keyOf = (name: string) => canonicalLeadOperationKey('GET', `/attachments/${name}`)
    const key = keyOf(`${UUID_A}.json`)
    assert.equal(key, 'GET /attachments/:id.json')
    assert.equal(key, keyOf(`${UUID_B}.json`))
    assert.equal(leadOperationKeyCovers(key, keyOf('readme.json')), false)
    assert.equal(leadOperationKeyCovers(key, keyOf(`${UUID_A}.html`)), false)
  })

  it('a file path and its folded template are one route family', () => {
    const family = extractRouteFamily('/attachments/{id}', undefined)
    assert.equal(extractRouteFamily(`/attachments/${UUID_A}.json`, undefined), family)
    assert.equal(extractRouteFamily('/attachments/:id.json', undefined), family)
    assert.notEqual(extractRouteFamily('/attachments/readme.json', undefined), family)
  })
})

const missingAuthentication = ROUTE_ORACLE_SPECS.find(
  r => r.canonicalName === 'missing_authentication',
)
assert.ok(missingAuthentication)
const { modes } = missingAuthentication
const readMode = modes.find(m => m.mode === 'read')
assert.ok(readMode)
const readExample = readMode.exampleScript

/** Which callers the app serves an item to, besides its owner. */
type Twin = 'anonymous_unchecked' | 'public'

/** `/fixture-a/items`: a guarded create, and a read that is checked for signed-in callers only, or public by design. */
async function startItemApp(t: TestContext, twin: Twin, log: string[]): Promise<string> {
  const items = new Map<string, { id: string; name: string; owner: string }>()
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const caller = req.headers.authorization ?? null
      const send = (status: number, value: unknown): void => {
        log.push(`${req.method} ${caller ?? 'anonymous'} ${status}`)
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      if (req.method === 'POST' && req.url === '/fixture-a/items') {
        if (caller === null) return send(401, { error: 'unauthorized' })
        const { name } = JSON.parse(raw) as { name: string }
        const item = { id: String(items.size + 101), name, owner: caller }
        items.set(item.id, item)
        return send(201, item)
      }
      const item = items.get(/^\/fixture-a\/items\/(\d+)$/.exec(req.url ?? '')?.[1] ?? '')
      if (item === undefined) return send(404, { error: 'not_found' })
      const isRefused = twin !== 'public' && caller !== null && caller !== item.owner
      return isRefused ? send(403, { error: 'forbidden' }) : send(200, item)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

async function proveExample(t: TestContext, twin: Twin) {
  const log: string[] = []
  const wire = (id: string) => ({
    ...{ tenant: `tenant-${id}`, role: 'member' },
    headers: { authorization: `Bearer ${id}-session-58d2f6b1c7` },
  })
  const rt = await createSeamScanRuntime({
    target: await startItemApp(t, twin, log),
    personas: { first: wire('first'), second: wire('second') },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    ...{ oracle: 'missing_authentication', mode: 'read', script: readExample },
  })
  return { out, log }
}

describe('missing_authentication examples', () => {
  it('every example passes the SDK preflight; a misspelled member does not', async () => {
    const check = (source: string) =>
      preflightProofTypeScript(source, 'body', UNBOUND_PERSONAS, undefined)
    for (const m of modes) {
      const checked = await check(m.exampleScript)
      assert.equal(checked.ok, true, `${m.mode}: ${JSON.stringify(checked)}`)
      assert.match(m.exampleScript, /kovo\.users/)
    }
    assert.equal((await check(readExample.replace('kovo.users', 'kovo.userz'))).ok, false)
  })

  it('TP twin: the read example sends every reader one GET, the owner first, and confirms', async t => {
    assert.match(readExample, /await read\(b\)[^\n]*\nawait kovo\.control\(\(\) => read\(a\)\)/)
    assert.match(readExample, /kovo\.probe\(\(\) => read\(anon\)\)/)
    const { out, log } = await proveExample(t, 'anonymous_unchecked')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, h: out.hint }))
    assert.ok(log.includes('GET anonymous 200'), log.join('\n'))
  })

  it('clean twin: an item that is public by design never confirms', async t => {
    const { out } = await proveExample(t, 'public')
    assert.equal(out.confirmed, false)
  })
})
