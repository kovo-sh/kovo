import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { runBlackboxSurfaceHarvest } from '../src/server/discovery/explorer/index.ts'
import type {
  SafetyJudgeContext,
  SeederBrowserPort,
  SeederControl,
  SeederExchange,
  SeederObservation,
} from '../src/server/discovery/blackbox/index.ts'
import {
  playwrightSeederBrowser,
  startStreamingCrudSeeder,
} from '../src/server/discovery/blackbox/streaming-crud-seeder.ts'
import type { PlaywrightBrowserLike } from '../src/server/discovery/blackbox/streaming-crud-seeder.ts'

const ORIGIN = 'http://app.test'

interface FakePage {
  readonly controls: readonly SeederControl[]
  readonly exchanges?: (persona: string) => readonly SeederExchange[]
}

interface FakeSite {
  page(path: string): FakePage | undefined
  activation?: (
    persona: string,
    control: SeederControl,
  ) => { url?: string; exchanges: readonly SeederExchange[] }
}

function xhr(method: string, path: string, status = 200): SeederExchange {
  return { method, url: `${ORIGIN}${path}`, status, resourceType: 'fetch' }
}

function fakeBrowser(
  site: FakeSite,
  log: { visits: string[]; activations: string[]; closed: number },
): SeederBrowserPort {
  return {
    async openPersona(persona) {
      let current = '/'
      const observe = (path: string, extra: readonly SeederExchange[] = []): SeederObservation => {
        const page = site.page(path)
        return {
          url: `${ORIGIN}${path}`,
          status: page ? 200 : 404,
          controls: page?.controls ?? [],
          exchanges: [...(page?.exchanges?.(persona.handle) ?? []), ...extra],
        }
      }
      return {
        async goto(url) {
          current = new URL(url).pathname
          log.visits.push(`${persona.handle} ${current}`)
          return observe(current)
        },
        async activate(control) {
          log.activations.push(`${persona.handle} ${control.kind} ${control.label ?? ''}`)
          const res = site.activation?.(persona.handle, control) ?? { exchanges: [] }
          if (res.url) current = res.url
          return { ...observe(current), exchanges: res.exchanges }
        },
        async close() {
          log.closed += 1
        },
      }
    },
  }
}

const CRUD_SITE: FakeSite = {
  page(path) {
    if (path === '/') {
      return {
        controls: [
          { ref: '1', kind: 'link', href: '/projects', label: 'Projects' },
          { ref: '2', kind: 'link', href: '/logout', label: 'Leave' },
          { ref: '3', kind: 'link', href: 'https://elsewhere.test/', label: 'Docs' },
        ],
        exchanges: () => [xhr('GET', '/api/me')],
      }
    }
    if (path === '/projects') {
      return {
        controls: [
          { ref: '4', kind: 'form', method: 'POST', action: '/projects', label: 'Create' },
          { ref: '5', kind: 'button', label: 'Remove all' },
          { ref: '6', kind: 'form', method: 'GET', action: '/projects', label: 'Filter' },
        ],
        exchanges: () => [xhr('GET', '/api/projects')],
      }
    }
    return undefined
  },
  activation(_persona, control) {
    if (control.ref === '4') return { exchanges: [xhr('POST', '/api/projects', 201)] }
    if (control.ref === '5') return { exchanges: [xhr('DELETE', '/api/projects/7', 204)] }
    return { exchanges: [xhr('GET', '/api/projects?filter=1')] }
  },
}

describe('black-box streaming CRUD seeder', () => {
  it('autonomous mode executes every same-origin control and only skips logout / cross-origin targets', async () => {
    const log = { visits: [] as string[], activations: [] as string[], closed: 0 }
    const counters = new Map<string, number>()
    const handle = startStreamingCrudSeeder({
      origin: ORIGIN,
      personas: [{ handle: 'owner', headers: { authorization: 'Bearer fixture' } }],
      browser: fakeBrowser(CRUD_SITE, log),
      mode: 'autonomous',
      onCounter: (name, delta) => counters.set(name, (counters.get(name) ?? 0) + delta),
    })
    const res = await handle.done
    assert.deepEqual(log.activations.sort(), [
      'owner button Remove all',
      'owner form Create',
      'owner form Filter',
    ])
    assert.ok(!log.visits.some(v => v.endsWith('/logout')))
    const keys = res.templates.map(t => `${t.method} ${t.pathTemplate}`)
    for (const k of [
      'GET /api/me',
      'GET /api/projects',
      'POST /api/projects',
      'DELETE /api/projects/:id',
    ])
      assert.ok(keys.includes(k), k)
    assert.ok((counters.get('blackbox.seeder.skipped_session_destructive') ?? 0) >= 1)
    assert.ok((counters.get('blackbox.seeder.skipped_cross_origin') ?? 0) >= 1)
    assert.equal(log.closed, 1)
  })

  it('supervised mode consults the safety judge only for state-changing controls and honours its verdict', async () => {
    const log = { visits: [] as string[], activations: [] as string[], closed: 0 }
    const judged: SafetyJudgeContext[] = []
    const res = await startStreamingCrudSeeder({
      origin: ORIGIN,
      personas: [{ handle: 'owner' }],
      browser: fakeBrowser(CRUD_SITE, log),
      mode: 'supervised',
      safetyJudge: async ctx => {
        judged.push(ctx)
        return { allow: ctx.control.kind === 'form', reason: 'fixture verdict' }
      },
    }).done
    assert.deepEqual(judged.map(j => `${j.control.kind} ${j.control.method ?? ''}`).sort(), [
      'button ',
      'form POST',
    ])
    assert.ok(judged.every(j => !('ref' in j.control)))
    assert.deepEqual(log.activations.sort(), ['owner form Create', 'owner form Filter'])
    assert.ok(!res.templates.some(t => t.method === 'DELETE'))
  })

  it('supervised mode fails closed: a throwing judge denies, and a missing judge is a configuration error', async () => {
    const log = { visits: [] as string[], activations: [] as string[], closed: 0 }
    await startStreamingCrudSeeder({
      origin: ORIGIN,
      personas: [{ handle: 'owner' }],
      browser: fakeBrowser(CRUD_SITE, log),
      mode: 'supervised',
      safetyJudge: async () => {
        throw new Error('judge offline')
      },
    }).done
    assert.deepEqual(log.activations, ['owner form Filter'])
    assert.throws(
      () =>
        startStreamingCrudSeeder({
          origin: ORIGIN,
          personas: [],
          browser: fakeBrowser(CRUD_SITE, log),
          mode: 'supervised',
        }),
      /requires an injected safetyJudge/,
    )
  })

  it('novelty plateau stops a tarpit of fresh concrete ids without any click cap', async () => {
    const log = { visits: [] as string[], activations: [] as string[], closed: 0 }
    const tarpit: FakeSite = {
      page(path) {
        const id = Number(path.split('/')[2] ?? 0)
        return {
          controls: [
            { ref: 'n', kind: 'link', href: `/items/${id + 1}` },
            { ref: 'b', kind: 'button', label: 'Refresh' },
          ],
          exchanges: () => [xhr('GET', `/api/items/${id + 1}`)],
        }
      },
      activation: () => ({ exchanges: [xhr('GET', '/api/items/1')] }),
    }
    const res = await startStreamingCrudSeeder({
      origin: ORIGIN,
      personas: [{ handle: 'owner' }],
      browser: fakeBrowser(tarpit, log),
      mode: 'autonomous',
    }).done
    assert.ok(['novelty_plateau', 'frontier_exhausted'].includes(res.stoppedReason))
    assert.ok(res.rounds <= 3, `rounds=${res.rounds}`)
    assert.ok(log.visits.length < 10, `visits=${log.visits.length}`)
    assert.deepEqual(
      res.templates.map(t => `${t.method} ${t.pathTemplate}`),
      ['GET /api/items/:id'],
    )
  })

  it('a round that adds no routes and no page templates ends with novelty_plateau', async () => {
    const log = { visits: [] as string[], activations: [] as string[], closed: 0 }
    const stale: FakeSite = {
      page: () => ({
        controls: [{ ref: 'b', kind: 'button', label: 'Noop' }],
        exchanges: () => [xhr('GET', '/api/ping')],
      }),
      activation: () => ({ exchanges: [xhr('GET', '/api/ping')] }),
    }
    const res = await startStreamingCrudSeeder({
      origin: ORIGIN,
      personas: [{ handle: 'owner' }],
      browser: fakeBrowser(stale, log),
      mode: 'autonomous',
    }).done
    assert.equal(res.stoppedReason, 'novelty_plateau')
    assert.equal(res.rounds, 1)
  })

  it('streams bootstrap templates before Phase B and records cross-persona role denial pairs', async () => {
    const log = { visits: [] as string[], activations: [] as string[], closed: 0 }
    const site: FakeSite = {
      page: path =>
        path === '/'
          ? {
              controls: [{ ref: 'a', kind: 'link', href: '/admin' }],
              exchanges: persona => [
                xhr('GET', '/api/me'),
                xhr('GET', '/api/admin/users', persona === 'owner' ? 200 : 403),
              ],
            }
          : { controls: [], exchanges: () => [xhr('GET', '/api/admin/audit')] },
    }
    const streamed: string[] = []
    const pairs: string[] = []
    const handle = startStreamingCrudSeeder({
      origin: ORIGIN,
      personas: [
        { handle: 'owner' },
        { handle: 'member', cookies: [{ name: 'sid', value: 'fixture' }] },
      ],
      browser: fakeBrowser(site, log),
      mode: 'autonomous',
      onTemplate: tpl => streamed.push(`${tpl.phase} ${tpl.method} ${tpl.pathTemplate}`),
      onRoleDenialPair: pair =>
        pairs.push(`${pair.key} ${pair.allowedPersona}>${pair.deniedPersona} ${pair.deniedStatus}`),
    })
    const boot = await handle.bootstrap
    assert.deepEqual(
      boot.map(t => `${t.method} ${t.pathTemplate}`),
      ['GET /api/me', 'GET /api/admin/users'],
    )
    assert.deepEqual(streamed.slice(0, 2), [
      'bootstrap GET /api/me',
      'bootstrap GET /api/admin/users',
    ])
    assert.deepEqual(pairs, ['GET /api/admin/users owner>member 403'])
    const res = await handle.done
    assert.ok(streamed.includes('background GET /api/admin/audit'))
    assert.equal(res.roleDenialPairs.length, 1)
  })
})

/** Minimal in-process DOM: just enough for the real in-page `pageControls` census to run under node. */
class FakeElement {
  readonly attrs = new Map<string, string>()
  innerText = ''
  onClick: () => void = () => {}
  constructor(label: string) {
    this.innerText = label
  }
  getAttribute(name: string): string | null {
    return this.attrs.get(name) ?? null
  }
  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value)
  }
}
class FakeButton extends FakeElement {
  readonly type = 'button'
  readonly value = ''
  readonly form = null
}

/** One SPA page (URL never changes) driven through the real `playwrightSeederBrowser` port. */
function fakeSpaBrowser(dom: FakeElement[], clicked: string[]): PlaywrightBrowserLike {
  const page = {
    on() {},
    async goto() {
      return { status: () => 200 }
    },
    async click(selector: string) {
      const m = /^\[([\w-]+)="([^"]*)"\]$/.exec(selector)
      const el = m && dom.find(e => e.getAttribute(m[1]!) === m[2])
      if (!el) throw new Error(`no element for ${selector}`)
      clicked.push(el.innerText)
      el.onClick()
    },
    async waitForLoadState() {},
    async evaluate<R, A>(fn: (arg: A) => R, arg: A): Promise<R> {
      return fn(arg)
    },
    url: () => `${ORIGIN}/app`,
  }
  const context = {
    async addCookies() {},
    async route() {},
    async newPage() {
      return page
    },
    async close() {},
  }
  return { newContext: async () => context } as unknown as PlaywrightBrowserLike
}

async function withFakeDom<T>(dom: FakeElement[], fn: () => Promise<T>): Promise<T> {
  const g = globalThis as Record<string, unknown>
  const names = [
    'window',
    'document',
    'HTMLButtonElement',
    'HTMLInputElement',
    'HTMLAnchorElement',
    'HTMLFormElement',
  ]
  const saved = names.map(n => [n, g[n]] as const)
  class Never {}
  Object.assign(g, {
    window: {},
    document: { querySelectorAll: () => [...dom] },
    HTMLButtonElement: FakeButton,
    HTMLInputElement: Never,
    HTMLAnchorElement: Never,
    HTMLFormElement: Never,
  })
  try {
    return await fn()
  } finally {
    for (const [n, v] of saved) g[n] = v
  }
}

describe('black-box streaming CRUD seeder — stable control handles', () => {
  it('supervised: an SPA inserting a button before observed controls never redirects a click to an unjudged one', async () => {
    const open = new FakeButton('Open panel')
    const save = new FakeButton('Save draft')
    const inserted = new FakeButton('Inserted control')
    const dom: FakeElement[] = [open, save]
    // Activating the first control inserts a new element BEFORE the still-pending observed control (no URL change).
    open.onClick = () => {
      if (!dom.includes(inserted)) dom.splice(1, 0, inserted)
    }
    const clicked: string[] = []
    const judged: string[] = []
    await withFakeDom(dom, async () => {
      const handle = startStreamingCrudSeeder({
        origin: ORIGIN,
        personas: [{ handle: 'alice' }],
        browser: playwrightSeederBrowser(fakeSpaBrowser(dom, clicked)),
        mode: 'supervised',
        safetyJudge: async ({ control }) => {
          judged.push(control.label ?? '')
          return { allow: control.label !== 'Inserted control' }
        },
        seedPaths: ['/app'],
      })
      await handle.done
    })
    // The judge denies the inserted control once it is observed; a positional-index port would have clicked it
    // in place of the approved 'Save draft' within the same page pass.
    assert.ok(!clicked.includes('Inserted control'), `clicked: ${clicked.join(', ')}`)
    assert.deepEqual([...new Set(clicked)].sort(), ['Open panel', 'Save draft'])
  })

  it('a stale handle whose element changed semantics fails closed instead of clicking the replacement', async () => {
    const first = new FakeButton('Save draft')
    const dom: FakeElement[] = [first]
    const clicked: string[] = []
    await withFakeDom(dom, async () => {
      const port = playwrightSeederBrowser(fakeSpaBrowser(dom, clicked))
      const page = await port.openPersona({ handle: 'alice' }, ORIGIN)
      const obs = await page.goto(`${ORIGIN}/app`)
      const control = obs.controls[0]!
      // Same ref attribute, different semantics (e.g. a reload restarted the in-page sequence): never clicked.
      const swapped = new FakeButton('Different action')
      swapped.setAttribute('data-kovo-seed-ref', control.ref)
      dom.splice(0, 1, swapped)
      await assert.rejects(page.activate(control), { name: 'StaleSeederControl' })
      assert.deepEqual(clicked, [])
    })
  })
})

describe('black-box JS bundle / OpenAPI / GraphQL surface harvester', () => {
  it('writes secret-free advisory surface artifacts from a loopback SPA', async () => {
    // Synthetic, non-provider-shaped canary (never matches third-party push-protection key patterns).
    const secret = ['kovo', 'fixture', 'canary', 'TOKEN0123456789'].join('-')
    const requested: string[] = []
    const bundle = [
      'const routes=[{path:"/dashboard"},{path:"/projects/:id"}];',
      'fetch("/api/v1/projects").then(r=>r.json());',
      `const gql=\`query ListProjects { projects { id } }\`;`,
      'import("/static/chunk-2.js");',
      '//# sourceMappingURL=app.js.map',
    ].join('\n')
    const server = createServer((req, res) => {
      requested.push(`${req.method} ${req.url}`)
      const send = (status: number, type: string, body: string): void => {
        res.writeHead(status, { 'content-type': type })
        res.end(body)
      }
      if (req.url === '/')
        return send(
          200,
          'text/html',
          '<html><script src="/static/app.js"></script><script src="https://cdn.other.test/x.js"></script></html>',
        )
      if (req.url === '/static/app.js') return send(200, 'application/javascript', bundle)
      if (req.url === '/static/chunk-2.js')
        return send(
          200,
          'application/javascript',
          `router.push("/settings");${' '.repeat(3 * 1024 * 1024)}`,
        )
      if (req.url === '/static/app.js.map')
        return send(
          200,
          'application/json',
          JSON.stringify({ version: 3, sources: ['src/app.tsx', 'src/api.ts'] }),
        )
      if (req.url === '/openapi.json') {
        const doc = {
          openapi: '3.0.0',
          paths: {
            '/api/v1/projects': {
              get: {
                operationId: 'listProjects',
                parameters: [{ name: 'page', in: 'query', example: secret }],
              },
              post: { operationId: 'createProject' },
            },
          },
        }
        return send(200, 'application/json', JSON.stringify(doc))
      }
      if (req.url === '/graphql' && req.method === 'POST') {
        let body = ''
        req.on('data', c => (body += c))
        req.on('end', () => {
          assert.match(JSON.parse(body).query, /__schema/)
          send(
            200,
            'application/json',
            JSON.stringify({
              data: {
                __schema: {
                  queryType: { name: 'Query' },
                  mutationType: { name: 'Mutation' },
                  types: [
                    {
                      name: 'Query',
                      kind: 'OBJECT',
                      fields: [
                        {
                          name: 'projects',
                          args: [],
                          type: {
                            kind: 'LIST',
                            name: null,
                            ofType: { kind: 'OBJECT', name: 'Project' },
                          },
                        },
                      ],
                    },
                    {
                      name: 'Mutation',
                      kind: 'OBJECT',
                      fields: [
                        {
                          name: 'createProject',
                          args: [{ name: 'name', type: { kind: 'SCALAR', name: 'String' } }],
                          type: { kind: 'OBJECT', name: 'Project' },
                        },
                      ],
                    },
                  ],
                },
              },
            }),
          )
        })
        return
      }
      return send(404, 'text/plain', 'nope')
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const dir = mkdtempSync(join(tmpdir(), 'kovo-bb-surface-'))
    try {
      const res = await runBlackboxSurfaceHarvest({ origin, surfaceDir: dir })
      const s = res.surface
      assert.deepEqual(
        s.openapiOperations.map(o => `${o.method} ${o.path} ${o.operationId}`),
        ['GET /api/v1/projects listProjects', 'POST /api/v1/projects createProject'],
      )
      assert.equal(s.graphql?.endpoint, '/graphql')
      assert.deepEqual(s.graphql?.operations, ['Query.projects', 'Mutation.createProject'])
      for (const r of ['/dashboard', '/settings']) assert.ok(s.jsRoutes.includes(r), r)
      assert.ok(s.apiPrefixes.includes('/api'))
      assert.deepEqual(s.graphqlOperations, ['query ListProjects'])
      const app = s.bundles.find(b => b.url.endsWith('/static/app.js'))
      assert.deepEqual(app?.sourceMapSources, ['src/app.tsx', 'src/api.ts'])
      const chunk = s.bundles.find(b => b.url.endsWith('/static/chunk-2.js'))
      assert.equal(chunk?.truncated, true)
      assert.equal(chunk?.bytes, 2 * 1024 * 1024)
      assert.ok(!requested.some(r => r.includes('other.test')))
      assert.ok(
        requested.every(
          r => r.startsWith('GET ') || r === 'POST /graphql' || r === 'POST /api/graphql',
        ),
      )
      assert.deepEqual(res.seeder, null)
      const files = [
        ...readdirSync(dir).filter(f => f.endsWith('.json')),
        ...readdirSync(join(dir, 'js-bundles')).map(f => join('js-bundles', f)),
      ]
      assert.deepEqual(files.filter(f => !f.startsWith('js-bundles')).sort(), [
        'graphql-schema.json',
        'js-routes.json',
        'openapi.json',
      ])
      assert.equal(files.filter(f => f.startsWith('js-bundles')).length, 2)
      for (const f of files) assert.ok(!readFileSync(join(dir, f), 'utf8').includes(secret), f)
    } finally {
      server.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
