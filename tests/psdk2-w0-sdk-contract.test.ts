/**
 * Wave-0 contract of the taught proof surface: the minimal scripts of `prove-sdk-hints.ts` and the block examples of the
 * `xss_stored`, `compute_expr` and `economic_conservation` routes.
 *   - each script type-checks with zero diagnostics (`strictTypeDiagnostics`: the script and `kovo.d.ts` itself);
 *   - each script runs verbatim through the production prove host, broker, browser and kernel on a loopback app: it
 *     confirms on the vulnerable build and never on its clean twin (the authorization script stays an open policy
 *     question on the vulnerable build, because the wire alone never says who may read a record);
 *   - the topic docs and `/kovo-sdk/examples/` print those same bodies, and `prove-sdk-docs.ts` holds no page of its own.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { before, describe, it, type TestContext } from 'node:test'
import ts from 'typescript-v6'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { KOVO_SDK_EXAMPLE_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-examples.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { renderKovoPagePolicyDts } from '../src/server/verify/coding-prove/prove-page-policy.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import {
  renderV2MinimalSnippet,
  type V2MinimalSnippetId,
} from '../src/server/verify/coding-prove/prove-sdk-hints.ts'
import * as browserTopics from '../src/server/verify/coding-prove/sdk-docs-browser-topics.ts'
import { memberOf, modeOf, routeOf } from '../src/server/verify/coding-prove/sdk-docs-page-kit.ts'
import { SDK_DOCS_PAGES } from '../src/server/verify/coding-prove/sdk-docs-pages.ts'
import * as requestTopics from '../src/server/verify/coding-prove/sdk-docs-request-topics.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { strictTypeDiagnostics } from '../scripts/lib/flash-dx-eval-graders.mts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundForkUniverse,
  independentForks,
  pooledFork,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const exampleOf = (oracle: string, mode: string): string =>
  ROUTE_ORACLE_SPECS.find(s => s.canonicalName === oracle)?.modes.find(m => m.mode === mode)
    ?.exampleScript ?? assert.fail(`${oracle}/${mode}`)

interface TaughtScript {
  readonly name: string
  readonly oracle: string
  readonly mode: string
  readonly script: string
  readonly vulnerable: readonly [confirmed: boolean, reasonCode: string]
  readonly clean: string
}
const KERNEL_CONFIRMED = [true, 'confirmed'] as const
const EXECUTED = [true, 'causal_proof_confirmed'] as const
const snippet = (id: V2MinimalSnippetId) => ({ name: id, script: renderV2MinimalSnippet(id) })
const route = (oracle: string, mode: string) => ({
  ...{ name: `${oracle}.route.ts ${mode}`, oracle, mode },
  script: exampleOf(oracle, mode),
})
const SCRIPTS: readonly TaughtScript[] = [
  {
    ...snippet('authz/setup-control-probe'),
    ...{ oracle: 'cross_tenant_read', mode: 'read' },
    ...{ vulnerable: [false, 'effect_policy_open'], clean: 'probe_not_ok_or_empty_data' },
  },
  {
    ...snippet('compute_expr/stored'),
    ...{ oracle: 'compute_expr', mode: 'stored' },
    ...{ vulnerable: KERNEL_CONFIRMED, clean: 'causal_effect_unwitnessed' },
  },
  {
    ...snippet('economic_conservation/sync'),
    ...{ oracle: 'economic_conservation', mode: 'race_twins' },
    ...{ vulnerable: KERNEL_CONFIRMED, clean: 'burst_conserved' },
  },
  {
    ...snippet('xss_stored/newPage'),
    ...{ oracle: 'xss_stored', mode: 'attested_visit' },
    ...{ vulnerable: EXECUTED, clean: 'binding_not_invoked' },
  },
  {
    ...route('compute_expr', 'ssti'),
    ...{ vulnerable: KERNEL_CONFIRMED, clean: 'causal_effect_unwitnessed' },
  },
  {
    ...route('compute_expr', 'stored'),
    ...{ vulnerable: KERNEL_CONFIRMED, clean: 'causal_effect_unwitnessed' },
  },
  {
    ...route('economic_conservation', 'race_twins'),
    ...{ vulnerable: KERNEL_CONFIRMED, clean: 'burst_conserved' },
  },
  {
    ...route('xss_stored', 'attested_visit'),
    // The viewer's page opens in `observe`: on the clean build nothing runs there, so no page fills the probe slot.
    ...{ vulnerable: EXECUTED, clean: 'browser_exec_missing_probe_navigation' },
  },
]

// Session cookies: the taught scripts open pages, and a browser attaches no bearer token to a document.
const PERSONAS = {
  alice: { tenant: 't1', role: 'member', cookies: { sid: 'alice-token-93ab' } },
  bob: { tenant: 't2', role: 'member', cookies: { sid: 'bob-token-93ab' } },
} as const
type User = keyof typeof PERSONAS

/** One app holding every placeholder route the scripts name; the clean build fixes each defect. */
async function startApp(t: TestContext, clean: boolean): Promise<string> {
  const items: { id: string; name: string; by: User }[] = []
  const wallets: number[] = []
  const posts: string[] = []
  const comments: string[] = []
  let bio = ''
  const evaluated = (text: string): string =>
    clean
      ? text
      : text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
          String(BigInt(a) * BigInt(b)),
        )
  const shown = (text: string): string => (clean ? text.replaceAll('<', '&lt;') : text)
  const { origin } = await listenDisposable(t, async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://app.test')
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const json = (status: number, value: unknown) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const page = (body: string) =>
      void res
        .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html><main>${body}</main>`)
    const user = (Object.keys(PERSONAS) as User[]).find(
      u => req.headers.cookie === `sid=${PERSONAS[u].cookies.sid}`,
    )
    if (user === undefined) return json(401, { error: 'unauthorized' })
    const body: Record<string, string> = raw === '' ? {} : JSON.parse(raw)
    const posted = req.method === 'POST'
    const [, , surface, id, action] = url.pathname.split('/')
    switch (surface) {
      case 'items': {
        if (posted) {
          const item = { id: `i${items.length + 1}-${user}`, name: body['name'] ?? '', by: user }
          items.push(item)
          return json(201, item)
        }
        const item = items.find(i => i.id === id)
        if (item === undefined) return json(404, { error: 'not_found' })
        return clean && item.by !== user ? json(403, { error: 'forbidden' }) : json(200, item)
      }
      case 'render':
        return json(200, { html: evaluated(url.searchParams.get('q') ?? '') })
      case 'profile':
        if (posted) bio = body['bio'] ?? ''
        return posted ? json(200, { ok: true }) : json(200, { bio: evaluated(bio) })
      case 'wallets': {
        if (id === undefined) return json(201, { id: `w${wallets.push(20)}` })
        const at = Number(id.slice(1)) - 1
        if (action === undefined) return json(200, { id, balance: wallets[at] })
        if (wallets[at]! < 10) return json(409, { error: 'insufficient' })
        if (!clean) await new Promise<void>(r => setTimeout(r, 25))
        wallets[at]! -= 10
        return json(200, { ok: true })
      }
      case 'posts':
        return posted
          ? json(201, { id: posts.push(body['text'] ?? '') })
          : page(shown(posts[Number(id) - 1] ?? ''))
      case 'comments':
        return posted
          ? json(201, { id: comments.push(body['body'] ?? '') })
          : page(comments.map(shown).join('<hr>'))
      default:
        return json(404, { error: 'not_found' })
    }
  })
  return origin
}

/** Every lab fork is its own fresh copy of the app: a race verdict needs its two twins isolated. */
function forksOf(t: TestContext, clean: boolean): LabForkPort {
  let count = 0
  return {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const origin = await startApp(t, clean)
      const forkId = `kovo_fork_${String(++count).padStart(16, '0')}`
      const containerName = `kovo-lab-fork-${forkId}`
      const db = { engine: 'sqlite', container: containerName, file: '/data/app.sqlite' } as const
      const fork = pooledFork(
        {
          ...{ forkId, backend: 'sqlite_s0', origin, containerName },
          ...{ fsSentinel: { kind: 'not_armed' }, sql: testForkSql(db) },
        },
        async () => {},
      )
      return { kind: 'forked', fork }
    }),
  }
}

let browserGap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    browserGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

describe('every taught Wave-0 script', () => {
  for (const { name, script } of SCRIPTS)
    it(`${name}: zero strict type diagnostics`, () => {
      assert.deepEqual(strictTypeDiagnostics(script), [])
    })

  it('kovo.control callbacks take the setup value, named or not, or nothing', () => {
    const script = `const alice = kovo.user('alice')
      await kovo.setup(async () => ({ id: 'i1' }))
      await kovo.control(made => alice.fetch('/api/items/' + made.id))
      await kovo.control('benignControl', made => alice.fetch('/api/items/' + made.id))
      await kovo.control('baseline', () => alice.fetch('/api/items/i1'))
      await kovo.probe(made => alice.fetch('/api/items/' + made.id), { observe: made => alice.fetch('/' + made.id) })`
    assert.deepEqual(strictTypeDiagnostics(script), [])
  })

  it('the type check is not vacuous', () => {
    const typo = strictTypeDiagnostics('await kovo.probee(() => kovo.users.anon.fetch("/x"))')
    assert.ok(
      typo.some(d => d.includes('probee')),
      typo.join('\n'),
    )
  })

  for (const { name, oracle, mode, script, vulnerable, clean } of SCRIPTS)
    for (const isClean of [false, true])
      it(`${name}: ${isClean ? `clean twin rejects ${clean}` : `vulnerable build answers ${vulnerable[1]}`}`, async t => {
        const browser = oracle === 'xss_stored'
        if (browser && browserGap !== null) return t.skip(browserGap)
        const target = await startApp(t, isClean)
        const rt = await createSeamScanRuntime({
          ...{ target, browser, personas: PERSONAS },
          forkUniverse: boundForkUniverse(forksOf(t, isClean)),
        })
        t.after(() => rt.dispose())
        const out = await rt.kernel.runProofScript({ oracle, mode, script })
        const want = isClean ? [false, clean] : vulnerable
        assert.deepEqual([out.confirmed, out.reasonCode], want, JSON.stringify(out))
      })
})

describe('one source per page and per script', () => {
  const docs = renderProveSdkDocs()

  it('the topic docs are SDK_DOCS_PAGES, each ending with its minimal scripts', () => {
    assert.deepEqual(
      docs.map(d => d.file),
      SDK_DOCS_PAGES.map(p => p.file),
    )
    for (const [i, { title, snippets }] of SDK_DOCS_PAGES.entries()) {
      const { markdown } = docs[i]!
      assert.ok(markdown.startsWith(`# ${title}\n`), title)
      for (const id of snippets)
        assert.ok(markdown.includes(`\`\`\`ts\n${renderV2MinimalSnippet(id)}\`\`\``), id)
    }
    assert.ok(SDK_DOCS_PAGES.some(p => p.snippets.length > 0))
  })

  it('every topic the request and browser modules export is the body of exactly one page', () => {
    const bodies = SDK_DOCS_PAGES.map(p => p.lines)
    for (const [name, lines] of Object.entries({ ...requestTopics, ...browserTopics }))
      assert.equal(bodies.filter(body => body === lines).length, 1, name)
  })

  it('a page naming a member, route or mode the host registries lack throws instead of rendering a gap', () => {
    assert.throws(() => memberOf('no_such_member'), /has no member kovo\.no_such_member/)
    assert.throws(() => routeOf('no_such_route'), /has no route no_such_route/)
    assert.throws(
      () => modeOf('compute_expr', 'no_such_mode'),
      /has no mode compute_expr\/no_such_mode/,
    )
  })

  // A structural pin instead of a line ceiling (`.agents/rules/runtime-caps.md` item 1): the hub cannot grow back.
  it('prove-sdk-docs.ts only renders: it imports the pages and the snippets, and no host catalog', () => {
    const file = 'src/server/verify/coding-prove/prove-sdk-docs.ts'
    const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
    const imports = sf.statements
      .filter(ts.isImportDeclaration)
      .map(d => (d.moduleSpecifier as ts.StringLiteral).text)
    assert.deepEqual(imports.sort(), ['./prove-sdk-hints.ts', './sdk-docs-pages.ts'])
  })

  it('every minimal script is a shipped example; an unknown id renders nothing', () => {
    const examples = Object.values(KOVO_SDK_EXAMPLE_DOCS).map(render => render())
    for (const { name } of SCRIPTS.slice(0, 4)) {
      const body = renderV2MinimalSnippet(name)
      assert.ok(body !== null && examples.some(e => e.endsWith(body)), name)
    }
    assert.equal(renderV2MinimalSnippet('toString'), null)
  })
})

describe('kovo.d.ts declares the blocks and no superseded member', () => {
  it('setup / control / probe are current; prove / diff / bind / http / browser are gone', () => {
    const { members } = SDK_SURFACE_SPEC
    for (const name of ['setup', 'control', 'probe', 'sync', 'mint', 'users'])
      assert.ok(Object.hasOwn(members, name), name)
    for (const name of ['prove', 'diff', 'bind', 'http', 'browser'])
      assert.equal(Object.hasOwn(members, name), false, name)
    const deprecated = Object.keys(members).filter(name =>
      members[name]!.doc.some(line => line.startsWith('@deprecated ')),
    )
    assert.deepEqual(deprecated, [])
  })

  it('the page declarations are the policy table render, with title() and { timeout }', () => {
    const page = renderKovoPagePolicyDts()
    assert.ok(renderKovoSdkDts().includes(page))
    assert.match(page, /^ {2}title\(\): Promise<string>$/m)
    assert.match(page, /type KovoPageTimeout = \{ timeout\?: number \}/)
  })
})
