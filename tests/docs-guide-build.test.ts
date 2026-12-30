/** The published docs site (`docs/guide/`), its generator (`scripts/build-docs.mts`) and the local review server. */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync, globSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { test } from 'node:test'
import { execFileAsync, startForTest } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const GUIDE = join(ROOT, 'docs', 'guide')
const SETUP = ['setup', 'usage']
/** Pages that are gone, whose addresses lead to where their text is now. */
const MOVED = ['setup-your-computer', 'setup-your-app', 'setup-everyday', 'setup-help']
const NAMES = ['index', ...SETUP, 'roadmap', 'vulnerabilities', 'sdk', 'goals', 'glossary']
const PAGES = NAMES.map(p => `${p}.html`)
const GENERATED = [...PAGES, ...MOVED.map(p => `${p}.html`), 'data/generated.json']
const read = (dir: string, file: string): string => readFileSync(join(dir, file), 'utf8')

test('docs/guide ships exactly its pages and their data, with no review page or home paths', () => {
  const shipped = [...globSync('*.html', { cwd: GUIDE }), 'data/generated.json']
  assert.deepEqual(shipped.sort(), [...GENERATED].sort())
  assert.ok(JSON.parse(read(GUIDE, 'data/generated.json')).sdk.members.length > 0)
  const files = globSync('**/*.{html,json,js,css,md,svg}', { cwd: GUIDE })
  assert.ok(files.length > GENERATED.length)
  const sources = ['scripts/build-docs.mts', 'scripts/docs-dev.mts'].map(f => join(ROOT, f))
  for (const file of [...files.map(f => join(GUIDE, f)), ...sources])
    assert.doesNotMatch(readFileSync(file, 'utf8'), /\/(?:home|Users)\/[a-z]/, file)
})

test('every page link and asset is relative and resolves inside docs/guide', () => {
  for (const file of globSync('{*.html,components/*.js,content/*.md}', { cwd: GUIDE })) {
    const text = read(GUIDE, file)
    // Root-absolute URLs would escape /guide/ on the published site.
    assert.doesNotMatch(text, /(?:href|src|Href)\s*[=:]\s*["']?\//, file)
    assert.doesNotMatch(text, /(?<![.\w])fetch\(\s*["'`]\//, file)
  }
  for (const page of PAGES) {
    const links = [...read(GUIDE, page).matchAll(/\b(?:href|src)=["']([^"'#]+)/g)].map(m => m[1]!)
    const local = links.filter(l => !/^https?:/.test(l))
    assert.ok(local.includes('./rfd.css') && local.includes('./components/index.js'), page)
    for (const link of local) {
      assert.match(link, /^\.\//, `${page}: ${link}`)
      assert.ok(existsSync(join(GUIDE, link === './' ? 'index.html' : link)), `${page}: ${link}`)
    }
  }
})

test('the top bar has Setup and Usage after Overview, and both list their headings beside the text', () => {
  const labels = [...read(GUIDE, 'components/kovo-topbar.js').matchAll(/label: '([^']+)'/g)]
  assert.deepEqual(
    labels.slice(0, 3).map(m => m[1]),
    ['Overview', 'Setup', 'Usage'],
  )
  for (const page of SETUP) {
    const html = read(GUIDE, `${page}.html`)
    assert.ok(html.includes(`<kovo-topbar active="${page}">`), page)
    assert.ok(html.includes('<kovo-toc>'), page)
  }
})

test('the address of a page that is gone leads to a heading that exists', () => {
  for (const page of MOVED) {
    const html = read(GUIDE, `${page}.html`)
    const [, to = '', id = ''] = /content="0; url=\.\/([a-z]+\.html)#([a-z-]+)"/.exec(html) ?? []
    assert.ok(read(GUIDE, to).includes(`id="${id}"`), `${page}: ${to}#${id}`)
    assert.ok(html.includes(`<a href="./${to}#${id}">`), page)
  }
})

test('a command that differs by system has one tab for each, and shows both without scripts', () => {
  const html = SETUP.map(page => read(GUIDE, `${page}.html`)).join('')
  const groups = html.split('<div class="os-tabs">').slice(1)
  assert.equal(groups.length, 3)
  for (const group of groups) {
    const systems = (role: string): string[] =>
      [...group.matchAll(new RegExp(`role="${role}" data-system="([a-z]+)"`, 'g'))].map(m => m[1]!)
    assert.deepEqual(systems('tab'), ['unix', 'windows'])
    assert.deepEqual(systems('tabpanel'), ['unix', 'windows'])
  }
  assert.doesNotMatch(html, /role="tabpanel"[^>]* hidden/)
})

test('the committed Setup pages are what build-docs makes of their sources', async t => {
  const out = mkdtempSync(join(tmpdir(), 'kovo-docs-setup-build-'))
  t.after(() => rmSync(out, { recursive: true, force: true }))
  await execFileAsync(t, process.execPath, [join(ROOT, 'scripts/build-docs.mts'), '--out', out], {
    cwd: ROOT,
    signal: t.signal,
  })
  for (const page of [...SETUP, ...MOVED])
    assert.equal(read(GUIDE, `${page}.html`), read(out, `${page}.html`), `npm run docs:build`)
})

test('build-docs writes the full site deterministically', async t => {
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-docs-build-'))
  try {
    const [a, b] = [join(tmp, 'a'), join(tmp, 'b')]
    const build = (out: string): Promise<string> =>
      execFileAsync(t, process.execPath, [join(ROOT, 'scripts/build-docs.mts'), '--out', out], {
        cwd: ROOT,
        signal: t.signal,
      })
    await Promise.all([build(a), build(b)])
    assert.deepEqual(globSync('**/*.{html,json}', { cwd: a }).sort(), [...GENERATED].sort())
    for (const file of GENERATED) {
      assert.equal(read(a, file), read(b, file), file)
      assert.doesNotMatch(
        read(a, file),
        /\{\{[A-Z_]+(?::\w+)?\}\}/,
        `${file}: unfilled placeholder`,
      )
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('docs-dev serves the pages and keeps the review queue outside the repo', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-docs-dev-'))
  const { child } = startForTest(t, process.execPath, [join(ROOT, 'scripts/docs-dev.mts')], {
    cwd: ROOT,
    env: { ...process.env, HOME: home, PORT: '0' },
  })
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const [line] = (await once(createInterface({ input: child.stdout! }), 'line')) as [string]
  const base = /http:\/\/127\.0\.0\.1:\d+/.exec(line)![0]
  const status = async (path: string): Promise<number> => {
    const res = await fetch(base + path, { redirect: 'manual' })
    await res.arrayBuffer()
    return res.status
  }
  const routes = ['/', '/overview', ...[...NAMES.slice(1), ...MOVED].map(p => `/${p}`)]
  const assets = ['/rfd.css', '/favicon.svg', '/components/index.js', '/data/generated.json']
  for (const path of [...routes, ...PAGES.map(p => `/${p}`), ...assets, '/review'])
    assert.equal(await status(path), 200, path)
  assert.equal(await status('/roadmap/'), 308)
  assert.equal(await status('/components/..%2f..%2findex.html'), 404)

  const post = (origin: string, page = './sdk.html'): Promise<Response> =>
    fetch(`${base}/api/annotations`, {
      method: 'POST',
      headers: { origin, 'content-type': 'application/json' },
      body: JSON.stringify({ page, pageLabel: 'SDK', comment: 'Clarify this' }),
    })
  assert.equal((await post('http://other.example')).status, 403)
  assert.equal((await post(base, 'https://other.example/')).status, 400)
  const queue = join(home, '.cache', 'kovo-docs-review')
  assert.equal(existsSync(join(queue, 'annotations.json')), false)

  const created = (await (await post(base)).json()) as { items: { id: string }[] }
  assert.equal(created.items.length, 1)
  assert.match(read(queue, 'review-queue.md'), /Clarify this/)
  const removed = await fetch(`${base}/api/annotations/${created.items[0]!.id}`, {
    method: 'DELETE',
    headers: { origin: base },
  })
  assert.deepEqual(((await removed.json()) as { items: unknown[] }).items, [])
})
