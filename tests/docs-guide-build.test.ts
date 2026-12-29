/** The published docs site (`docs/guide/`), its generator (`scripts/build-docs.mts`) and the local review server. */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, globSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { test } from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const GUIDE = join(ROOT, 'docs', 'guide')
const PAGES = ['index', 'roadmap', 'vulnerabilities', 'sdk', 'goals', 'glossary'].map(
  p => `${p}.html`,
)
const GENERATED = [...PAGES, 'data/generated.json']
const read = (dir: string, file: string): string => readFileSync(join(dir, file), 'utf8')

test('docs/guide ships exactly the six pages and their data, with no review page or home paths', () => {
  assert.deepEqual(globSync('*.html', { cwd: GUIDE }).sort(), [...PAGES].sort())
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

test('build-docs writes the full site deterministically', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-docs-build-'))
  try {
    const [a, b] = ['a', 'b'].map(name => {
      const out = join(tmp, name)
      execFileSync(process.execPath, [join(ROOT, 'scripts/build-docs.mts'), '--out', out])
      return out
    }) as [string, string]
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

test('docs-dev serves the pages and keeps the review queue outside the repo', async () => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-docs-dev-'))
  const child = spawn(process.execPath, [join(ROOT, 'scripts/docs-dev.mts')], {
    env: { ...process.env, HOME: home, PORT: '0' },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  try {
    const [line] = (await once(createInterface({ input: child.stdout }), 'line')) as [string]
    const base = /http:\/\/127\.0\.0\.1:\d+/.exec(line)![0]
    const status = async (path: string): Promise<number> => {
      const res = await fetch(base + path, { redirect: 'manual' })
      await res.arrayBuffer()
      return res.status
    }
    const routes = ['/', '/overview', '/roadmap', '/vulnerabilities', '/sdk', '/goals', '/glossary']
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
  } finally {
    const exited = once(child, 'exit')
    child.kill()
    await exited
    rmSync(home, { recursive: true, force: true })
  }
})
