/**
 * Non-authz slot hints and topic docs of the phase blocks: every multi-step refusal names the block each request belongs
 * in, and the recipes those texts teach run end to end (real prove host and kernel over 127.0.0.1 targets).
 *   - `file_boundary`: a round missing an arm is told the named control slots; the round the hint describes confirms on
 *     the vulnerable target and never on the hardened one.
 *   - Second-order `query_differential`: the documented script runs verbatim against a target whose save answers are
 *     volatile; it confirms there and rejects on the clean twin.
 *   - `oob_custody`, `browser_sso` and stored `compute_expr`: the hint and doc texts are pinned.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  externalOnlyHint,
  INTERNAL_CONTROL_OVERLAP_HINT,
} from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import { causalSlotRefusalMessage } from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { deniedPageMethodMessage } from '../src/server/verify/coding-prove/prove-page-policy.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PROVE_DIR = 'src/server/verify/coding-prove'
const RETIRED = /\bkovo\.(?:prove|diff|bind|http|browser)\b|\bbrowser\.visit\b/

const docOf = (file: string): string => {
  const doc = renderProveSdkDocs().find(d => d.file === file)
  assert.ok(doc, file)
  return doc.markdown
}
/** The body of one `##` / `###` section of a topic doc. */
const sectionOf = (file: string, heading: string): string => {
  const md = docOf(file)
  const at = md.indexOf(`\n${heading}`)
  assert.ok(at >= 0, heading)
  const rest = md.slice(at + 1 + heading.length)
  const end = rest.search(/\n#{2,3} /)
  return end < 0 ? rest : rest.slice(0, end)
}
const scriptIn = (section: string): string => {
  const code = /```ts\n([\s\S]*?)\n```/.exec(section)?.[1]
  assert.ok(code, 'a ts example')
  return code
}

describe('one state-changing request per block', () => {
  it('several writes and a trailing read each name the block the request moves to', () => {
    const writes = causalSlotRefusalMessage('probe', {
      kind: 'ambiguous_writes',
      sent: 3,
      writes: 2,
    })
    assert.match(
      writes,
      /^probe sent 3 requests \(2 state-changing\); send one state-changing request per kovo\.control \/ kovo\.probe: /,
    )
    assert.match(
      writes,
      /preparation into setup \(kovo\.setup\(fn\)\) and post-write reads into \{ observe: /,
    )
    const trailing = causalSlotRefusalMessage('probe', {
      kind: 'trailing_after_write',
      trailing: 1,
    })
    assert.match(trailing, /must be the arm's last request: move the re-read into \{ observe: /)
  })

  it('a returned response beside another write reads as one sentence', async t => {
    const { origin } = await listenDisposable(t, (_req, res) => void res.end('{"ok":true}'))
    const rt = await createSeamScanRuntime({ target: origin })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const post = path => kovo.users.anon.fetch(path, { method: 'POST', json: {} })
        await kovo.probe(async () => { const first = await post('/a'); await post('/b'); return first })`,
    })
    assert.equal(out.confirmed, false)
    const text = JSON.stringify(out)
    assert.match(
      text,
      /probe returned a response but sent 2 state-changing request\(s\), at least one of them not the request it returned; send one /,
    )
    assert.doesNotMatch(text, /another request among/)
  })
})

describe('file_boundary: named control slots', () => {
  const WEB_ROOT = '/app/public'

  async function settle(t: TestContext, hardened: boolean, arms: string) {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    t.after(() => removeLabFsSentinel(mount))
    const { origin } = await listenDisposable(t, (req, res) => {
      const name = new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('name') ?? ''
      const path = posix.resolve(WEB_ROOT, name)
      if (path.startsWith(`${WEB_ROOT}/`)) return void res.end('public notes')
      if (hardened || !path.startsWith(`${mount.writeDir}/`))
        return void res.writeHead(400).end('bad name')
      const rel = posix.relative(mount.writeDir, path).split('/')
      res.end(readFileSync(join(mount.hostDir, 'write', ...rel), 'utf8'))
    })
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `na-slots-${hardened ? 'clean' : 'vuln'}`,
      targetOrigin: origin,
      personas: [],
      fsSentinels: labFsSentinelPortOf(mount, 'unused'),
      send: async (_persona: string, req: RuntimeHttpRequest) => {
        const res = await fetch(req.url, { method: req.method, headers: req.headers })
        return {
          status: res.status,
          headers: Object.fromEntries(res.headers),
          body: await res.text(),
        }
      },
    })
    return host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
        const read = name => kovo.user('anonymous').fetch('/files', { query: { name } })
        ${arms}`,
    })
  }
  const CONTROLS = `await kovo.control('baseline', () => read('readme.txt'))
        await kovo.control('benignControl', () => read('notes.txt'))`

  it('a two-arm round is told every slot by name', async t => {
    const out = await settle(
      t,
      false,
      "await kovo.control(() => read('notes.txt'))\nawait kovo.probe(() => read(s.path))",
    )
    assert.equal(out.reasonCode, 'missing_file_boundary_arms', JSON.stringify(out))
    const text = String(out.hint)
    assert.match(text, /needs 3 distinct exchanges: baseline, benignControl, variant/)
    assert.match(text, /The unnamed kovo\.control runs once per script/)
    for (const call of [
      "kovo.control('baseline', fn)",
      "kovo.control('benignControl', fn)",
      "kovo.control('variant', fn)",
      'kovo.probe(fn)',
    ])
      assert.ok(text.includes(call), call)
  })

  for (const variant of ['kovo.probe(', "kovo.control('variant', "])
    it(`the hinted round with ${variant}fn) confirms, and its hardened twin never does`, async t => {
      const arms = `${CONTROLS}\nawait ${variant}() => read(s.path))`
      const vulnerable = await settle(t, false, arms)
      assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
      const hardened = await settle(t, true, arms)
      assert.equal(hardened.confirmed, false, JSON.stringify(hardened))
      assert.notEqual(hardened.reasonCode, 'missing_file_boundary_arms')
    })
})

describe('second-order query_differential doc', () => {
  const section = sectionOf('03-mint-and-handles.md', '### Stored filter, later results')

  /** `POST` answers a fresh id and timestamp; the results read applies the saved predicate only when `interprets`. */
  async function runDoc(t: TestContext, interprets: boolean) {
    let filter = ''
    let saves = 0
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      res.setHeader('content-type', 'application/json')
      if (req.method === 'POST') {
        filter = (JSON.parse(raw) as { filter: string }).filter
        return void res.end(
          JSON.stringify({ id: ++saves, savedAt: process.hrtime.bigint().toString() }),
        )
      }
      const eq = /(\d+)\s*=\s*(\d+)/.exec(filter)
      const shown = !interprets || eq === null || eq[1] === eq[2]
      res.end(JSON.stringify({ rows: shown ? [{ id: 1, label: 'alpha-record' }] : [] }))
    })
    const personas = {
      alice: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
    }
    const rt = await createSeamScanRuntime({ target: origin, personas })
    t.after(() => rt.dispose())
    return rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `const { owner } = kovo.users\n${scriptIn(section)}`,
    })
  }

  it('teaches the stable results read over volatile save answers', () => {
    assert.match(section, /compare the stable results read, never the save answers/)
    assert.match(section, /ambiguous_baseline_volatile/)
    for (const call of ['kovo.setup(', 'kovo.control(results)', 'kovo.probe(results)'])
      assert.ok(section.includes(call), call)
  })
  it('the documented script confirms on the vulnerable target', async t => {
    const out = await runDoc(t, true)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  it('the documented script never confirms on the clean twin', async t => {
    const out = await runDoc(t, false)
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

describe('oob_custody, browser_sso and stored compute_expr steering', () => {
  it('keeps the inert control and the metadata probe in separate blocks, never a blind internal probe', () => {
    const bound = externalOnlyHint({
      ...{ kind: 'bound', address: '127.0.0.1', addressClass: 'loopback', tls: false },
      source: 'dedicated_private',
    })
    for (const text of [INTERNAL_CONTROL_OVERLAP_HINT, bound]) {
      assert.match(text, /use the metadata carrier, one state-changing request per block/)
      assert.match(
        text,
        /kovo\.control\(\(\) => send\(kovo\.mint\('oobCanary', \{ carrier: 'inert' \}\)\)\)/,
      )
      assert.match(
        text,
        /kovo\.probe\(\(\) => send\(kovo\.mint\('oobCanary', \{ carrier: 'imds' \}\)\)\)/,
      )
      assert.doesNotMatch(text, /carrier: 'internal'/)
      assert.match(text, /prove file_boundary/)
    }
    // A run that cannot mint the metadata carrier is never told to use it.
    const unbound = externalOnlyHint({ kind: 'unavailable', reason: 'not_bound' })
    assert.equal(unbound, 'internalSentinelAvailable=false.')
    const doc = sectionOf('03-mint-and-handles.md', '## Out-of-band arms')
    assert.match(doc, /oob_internal_control_overlap/)
    assert.match(doc, /oob_external_blind_webhook_only/)
    assert.match(scriptIn(doc), /kovo\.control\(.*'inert'[\s\S]*kovo\.probe\(.*'imds'/)
    assert.doesNotMatch(doc, /carrier: 'internal'/)
  })

  it('sends the SSO callback to the app, never through route.fulfill', () => {
    const denied = deniedPageMethodMessage('route.fulfill') ?? ''
    assert.match(denied, /an SSO callback must reach the app: `await page\.goto\(callbackUrl\)`/)
    const doc = sectionOf('07-browser-playwright.md', '### SSO callbacks')
    assert.match(doc, /open the real callback URL in the page/)
    assert.match(doc, /`route\.fulfill` \(`route_fulfill_forbidden`\)/)
    assert.match(doc, /sso_no_session_swap/)
  })

  it('an unmapped stored id names the observe readback', async t => {
    const notes = new Map<string, string>()
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      const id =
        req.method === 'POST' ? String(notes.size + 13) : (req.url ?? '').split('/').at(-1)!
      if (req.method !== 'POST') return void res.end(`note:${notes.get(id) ?? 'welcome'}`)
      notes.set(id, (JSON.parse(raw) as { body: string }).body)
      res.writeHead(201).end(`created ${id}`)
    })
    const rt = await createSeamScanRuntime({ target: origin })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'stored',
      script: `
        const u = kovo.users.anon
        const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
        const store = body => u.fetch('/notes', { method: 'POST', json: { body } })
        const render = async saved => u.fetch('/notes/' + (await saved.text()).split(' ')[1])
        await kovo.setup(() => u.fetch('/notes/0'))
        const c = await kovo.control(() => store(m.benign))
        await kovo.control('afterRead', () => render(c))
        let saved
        await kovo.probe(async () => (saved = await store(m.expr)), { after: () => render(saved) })`,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    const text = String(out.hint)
    assert.match(text, /stored_challenge_b_created_id_unmapped: /)
    assert.match(
      text,
      /only the store in kovo\.probe\(fn\), and read the render route in \{ observe: /,
    )
    assert.match(text, /never as a trailing read inside the same block/)
  })
})

it('no updated hint or doc names a retired SDK member', () => {
  for (const file of ['03-mint-and-handles.md', '07-browser-playwright.md'])
    assert.doesNotMatch(docOf(file), RETIRED, file)
  const rendered = [
    'prove-diff.ts',
    'prove-causal-slot-resolver.ts',
    'projector/builders/file-boundary.ts',
    'preparations/compute-expr.ts',
    'oob/custody-session.ts',
    'oob/host-arms.ts',
    'oob/round-attestation.ts',
    'oob/round-drain.ts',
    'oob/trigger-lineage.ts',
    'prove-page-policy.ts',
    'sdk-docs-pages.ts',
    'sdk-docs-page-kit.ts',
    'sdk-docs-request-topics.ts',
    'sdk-docs-browser-topics.ts',
  ]
  for (const file of rendered) {
    // Comments may still tell the history; only code and string literals reach a script author.
    const code = readFileSync(join(PROVE_DIR, file), 'utf8')
      .split('\n')
      .filter(line => !/^\s*(?:\/\/|\/?\*)/.test(line))
      .join('\n')
    assert.doesNotMatch(code, RETIRED, file)
  }
})
