import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { createRuntimeSurfaceBinding } from '../src/server/app/kovo-scan-runtime-surface.ts'
import {
  buildAdvisorySurfaceMap,
  renderAdvisorySurfaceMap,
} from '../src/server/engine/coding-swarm/advisory-surface-map.ts'

const PAGE = '/environments/env1/surveys'
const IDS = ['0123456789abcdef0123456789abcdef01234567', '89abcdef0123456789abcdef0123456789abcdef']
const NAMES = ['updateSurveyAction', 'deleteResponseAction']
const dirs: string[] = []
after(() => dirs.forEach(dir => rmSync(dir, { recursive: true, force: true })))

type Reply = { status: number; headers: Record<string, string>; body: string }

/** 127.0.0.1 loopback (or an in-process fetch shim when the sandbox forbids listening) answering `reply`. */
async function loopback(reply: (path: string, cookie: string) => Reply) {
  const server = createServer((req, res) => {
    const response = reply(
      new URL(req.url ?? '/', 'http://localhost').pathname,
      req.headers.cookie ?? '',
    )
    res.writeHead(response.status, response.headers).end(response.body)
  })
  const listening = await new Promise<boolean>((resolve, reject) => {
    server.once('error', err =>
      err && 'code' in err && err.code === 'EPERM' ? resolve(false) : reject(err),
    )
    server.listen(0, '127.0.0.1', () => resolve(true))
  })
  const origin = `http://127.0.0.1:${listening ? (server.address() as AddressInfo).port : 1}`
  const fetchImpl: typeof fetch = listening
    ? fetch
    : async (input, init) => {
        const url = new URL(String(input))
        const response = reply(url.pathname, new Headers(init?.headers).get('cookie') ?? '')
        return new Response(response.body, { status: response.status, headers: response.headers })
      }
  const close = async () => {
    if (listening)
      await new Promise<void>((resolve, reject) =>
        server.close(err => (err ? reject(err) : resolve())),
      )
  }
  return { origin, fetchImpl, close }
}

describe('authenticated App Router page harvest across the shared surface', () => {
  it('stops the authenticated chunk lane after a non-Next.js landing document', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-hop2-non-next-'))
    dirs.push(dir)
    const sent: string[] = []
    const binding = createRuntimeSurfaceBinding({
      origin: 'http://127.0.0.1:1',
      targetUrl: 'http://127.0.0.1:1/',
      repoDir: null,
      personas: [{ name: 'owner', tenant: null, role: null, cookies: { session: 'test' } }],
      sendNoRedirect: async (persona, req) => {
        sent.push(`${persona} ${new URL(req.url).pathname}`)
        return {
          status: 200,
          headers: { 'content-type': 'text/html' },
          body: '<html>Plain page</html>',
        }
      },
      listTemplates: () => [],
      rolePairs: () => [],
      bump: () => undefined,
    })
    await binding.project({ outDir: join(dir, 'surface'), mode: 'minimal', replay: false })
    // No Next.js wire signal on the anonymous harvest => the authenticated lane sends nothing.
    assert.deepEqual(
      sent.filter(s => s.startsWith('owner ')),
      [],
    )
    assert.equal(
      binding.read()?.templates.some(t => t.opId?.includes('#next-action:')),
      false,
    )
  })

  it('follows the owner landing page and keeps both compiled action identities in the surface and advisory map', async () => {
    const seen: { path: string; cookie: string }[] = []
    const reply = (
      path: string,
      cookie: string,
    ): {
      status: number
      headers: Record<string, string>
      body: string
    } => {
      seen.push({ path, cookie })
      const owner = cookie.includes('next-auth.session-token=valid-owner')
      if (path === '/') {
        return { status: 307, headers: { location: owner ? PAGE : '/auth/login' }, body: '' }
      } else if (path === '/auth/login') {
        return {
          status: 200,
          headers: { 'content-type': 'text/html' },
          body: '<html>Sign in</html>',
        }
      } else if (path === PAGE && owner) {
        return {
          status: 200,
          headers: { 'content-type': 'text/html' },
          body: '<html><script src="/_next/static/chunks/app/surveys-page.js"></script></html>',
        }
      } else if (path === '/_next/static/chunks/app/surveys-page.js') {
        return {
          status: 200,
          headers: { 'content-type': 'application/javascript' },
          body: IDS.map(
            (id, i) => `createServerReference("${id}",callServer,void 0,void 0,"${NAMES[i]}");`,
          ).join('\n'),
        }
      }
      return { status: 404, headers: {}, body: '' }
    }
    const { origin, fetchImpl, close } = await loopback(reply)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-hop2-'))
    dirs.push(dir)
    const rt = createKovoScanRuntime({
      target: `${origin}/`,
      personas: {
        owner: {
          tenant: 'tenant-a',
          role: 'owner',
          cookies: { 'next-auth.session-token': 'valid-owner' },
        },
      },
      fetchImpl,
    })
    try {
      await rt.projectSurface({ outDir: join(dir, 'surface'), mode: 'minimal', replay: false })
      const templates = rt.surface.read()?.templates ?? []
      const actions = templates.filter(t => t.opId?.includes('#next-action:'))
      assert.deepEqual(
        actions.map(t => t.opId).sort(),
        IDS.map(id => `POST ${PAGE}#next-action:${id}`).sort(),
      )
      assert.ok(actions.every(t => t.method === 'POST' && t.pathTemplate === PAGE))
      assert.ok(actions.every(t => 'protocol' in t && t.protocol === 'next-action'))
      assert.deepEqual(
        actions.map(t => ('exportName' in t ? t.exportName : undefined)).sort(),
        [...NAMES].sort(),
      )
      const map = buildAdvisorySurfaceMap({ surfaceTemplates: templates })
      const rendered = renderAdvisorySurfaceMap(map).fullText
      for (const id of IDS) assert.ok(rendered.includes(`POST ${PAGE}#next-action:${id}`))
      for (const name of NAMES) assert.ok(rendered.includes(name))
      assert.ok(
        seen.some(s => s.path === '/' && !s.cookie),
        'anonymous harvest reaches the login wall',
      )
      assert.ok(seen.some(s => s.path === PAGE && s.cookie.includes('valid-owner')))
      const chunkFetches = seen.filter(s => s.path.endsWith('/surveys-page.js'))
      assert.ok(chunkFetches.length > 0, 'the page-referenced chunk is harvested')
      assert.deepEqual(
        chunkFetches.filter(s => s.cookie),
        [],
        'static build chunks are never a persona-bearing exchange',
      )
    } finally {
      rt.dispose()
      await close()
    }
  })

  it('binds a client-redirect landing id into a [param] page and keeps both 42-hex actions ahead of static symbols', async () => {
    const ENV_PAGE = '/environments/env_live_123/surveys'
    const TEMPLATE = '/environments/:environmentId/surveys'
    const CHUNK = '/_next/static/chunks/app/env-surveys.js'
    const IDS42 = [
      '0123456789abcdef0123456789abcdef0123456789',
      'fedcba9876543210fedcba9876543210fedcba9876',
    ]
    const NAMES42 = ['updateSurveyAction', 'copySurveyAction']
    const MAIN = '<script src="/_next/static/chunks/main-app.js"></script>'
    // Authenticated landing: HTTP 200, the session's id only inside the escaped RSC flight + a client-side redirect.
    const flight = String.raw`self.__next_f.push([1,"0:["$","$L1",null,{"environmentId":"env_live_123","redirect":"client"}]
"])`
    const seen: { path: string; cookie: string }[] = []
    const reply = (path: string, cookie: string): Reply => {
      seen.push({ path, cookie })
      const owner = cookie.includes('next-auth.session-token=valid-owner')
      const html = (body: string): Reply => ({
        status: 200,
        headers: { 'content-type': 'text/html' },
        body: `<html>${body}</html>`,
      })
      if (path === '/') return owner ? html(`${MAIN}<script>${flight}</script>`) : html(MAIN)
      if (path === ENV_PAGE && owner) return html(`<script src="${CHUNK}"></script>`)
      if (path === CHUNK)
        return {
          status: 200,
          headers: { 'content-type': 'application/javascript' },
          body: IDS42.map(
            (id, i) => `createServerReference("${id}",callServer,void 0,void 0,"${NAMES42[i]}");`,
          ).join('\n'),
        }
      if (path === '/_next/static/chunks/main-app.js')
        return { status: 200, headers: { 'content-type': 'application/javascript' }, body: '' }
      return { status: 404, headers: {}, body: '' }
    }
    const { origin, fetchImpl, close } = await loopback(reply)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-hop2-param-'))
    dirs.push(dir)
    const repo = join(dir, 'repo')
    mkdirSync(join(repo, 'app', 'environments', '[environmentId]', 'surveys'), { recursive: true })
    writeFileSync(
      join(repo, 'app', 'environments', '[environmentId]', 'surveys', 'page.tsx'),
      'export default function Page() { return null }\n',
    )
    const rt = createKovoScanRuntime({
      target: `${origin}/`,
      repoDir: repo,
      personas: {
        owner: {
          tenant: 'tenant-a',
          role: 'owner',
          cookies: { 'next-auth.session-token': 'valid-owner' },
        },
      },
      fetchImpl,
    })
    try {
      await rt.projectSurface({ outDir: join(dir, 'surface'), mode: 'minimal', replay: false })
      const templates = rt.surface.read()?.templates ?? []
      const actions = templates.filter(t => t.opId?.includes('#next-action:'))
      // Both Next.js 15+ 42-hex ids survive (never dropped by a 40-hex-only filter).
      assert.deepEqual(
        actions.map(t => t.opId).sort(),
        IDS42.map(id => `POST ${ENV_PAGE}#next-action:${id}`).sort(),
      )
      assert.ok(actions.every(t => t.pathTemplate === ENV_PAGE))
      assert.ok(actions.every(t => 'protocol' in t && t.protocol === 'next-action'))
      assert.deepEqual(
        actions.map(t => ('exportName' in t ? t.exportName : undefined)).sort(),
        [...NAMES42].sort(),
      )
      assert.ok(seen.some(s => s.path === ENV_PAGE && s.cookie.includes('valid-owner')))
      assert.deepEqual(
        seen.filter(s => s.path === CHUNK && s.cookie),
        [],
        'static build chunks are never a persona-bearing exchange',
      )
      // An uncompiled static `#action:` source symbol on the same template family.
      const staticOp = `POST ${TEMPLATE}#action:archiveSurveyAction`
      const map = buildAdvisorySurfaceMap({
        surfaceTemplates: [
          ...templates,
          { method: 'POST', pathTemplate: TEMPLATE, opId: staticOp, sources: [], personas2xx: [] },
        ],
      })
      assert.deepEqual(
        map.compiledActions.map(a => [a.pagePath, a.actionId, a.exportName]),
        IDS42.map((id, i) => [ENV_PAGE, id, NAMES42[i]]).sort((a, b) =>
          String(a[1]).localeCompare(String(b[1])),
        ),
      )
      const rendered = renderAdvisorySurfaceMap(map)
      const firstFamily = rendered.text.indexOf('### (a)')
      for (const [i, id] of IDS42.entries()) {
        const at = rendered.text.indexOf(
          `- POST ${ENV_PAGE} | Next-Action: ${id} | export=${NAMES42[i]}`,
        )
        assert.ok(at > 0 && at < firstFamily, 'compiled actions render before every family')
      }
      // Inline brief collapses the uncompiled symbol to a count; the spilled full map keeps it after the compiled ops.
      assert.equal(rendered.text.includes(staticOp), false)
      assert.match(rendered.text, /staticActions=1 \(uncompiled/)
      assert.ok(rendered.fullText.indexOf(staticOp) > rendered.fullText.indexOf(IDS42[0]!))
    } finally {
      rt.dispose()
      await close()
    }
  })
})
