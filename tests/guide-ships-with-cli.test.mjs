/**
 * The guide comes with Kovo, and an agent reads each sentence of it once: the page on the web ends where `kovo guide` starts,
 * and no sentence is in both. The pages are read from the CLI as npm packs it, in an empty home and with the network off.
 * (`cli-installer.test.ts` does the same with a home made by install.sh, `npx-setup-installs-kovo.test.mjs` with one made by npx.)
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after, before } from 'node:test'
import { addGuide, GUIDE_SOURCE, guideFiles } from './helpers/cli-guide.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'packages', 'cli')
const START = readFileSync(join(ROOT, 'docs', 'llms-install.md'), 'utf8')
const PAGES = guideFiles()
  .map(name => name.slice(0, -'.md'.length))
  .filter(name => name !== 'guide')

/** Any use of the network ends the process, so a command that passes did not try. */
const NO_NETWORK = `
import net from 'node:net'
import dns from 'node:dns'
const refuse = () => { console.error('THE NETWORK WAS USED'); process.exit(99) }
net.Socket.prototype.connect = refuse
dns.lookup = refuse
globalThis.fetch = refuse
`

let dir
let home
before(() => {
  dir = mkdtempSync(join(tmpdir(), 'kovo-guide-ships-'))
  home = join(dir, 'home')
  mkdirSync(home)
  writeFileSync(join(dir, 'no-network.mjs'), NO_NETWORK)
  cpSync(CLI, join(dir, 'src'), { recursive: true })
  addGuide(join(dir, 'src'))
  const pack = ['pack', '--ignore-scripts', '--no-update-notifier', '--pack-destination', dir]
  const env = { ...process.env, npm_config_cache: join(dir, 'npm-cache') }
  execFileSync('npm', pack, { cwd: join(dir, 'src'), env, stdio: 'pipe' })
  const tarball = readdirSync(dir).find(name => name.endsWith('.tgz'))
  execFileSync('tar', ['-xzf', join(dir, tarball), '-C', dir])
})
after(() => rmSync(dir, { recursive: true, force: true }))

/** `kovo` of the package, with nothing set up. */
function kovo(...args) {
  const run = ['--import', join(dir, 'no-network.mjs'), join(dir, 'package/bin/kovo.mjs'), ...args]
  const done = spawnSync(process.execPath, run, {
    cwd: home,
    env: { HOME: home, USERPROFILE: home, PATH: join(dir, 'no-programs') },
    encoding: 'utf8',
  })
  return { code: done.status, stdout: done.stdout, stderr: done.stderr }
}

const prints = new Map()
/** What `kovo guide [page]` prints. Each page is printed once, by a process of its own, and read by every case. */
function printed(...page) {
  const key = page.join(' ')
  if (!prints.has(key)) {
    const { code, stdout, stderr } = kovo('guide', ...page)
    assert.deepEqual([code, stderr], [0, ''])
    prints.set(key, stdout)
  }
  return prints.get(key)
}

/** The sentences, items, table rows and commands of a page, however its lines are broken. */
function sentences(text) {
  return new Set(
    text
      .replace(/<!--[\s\S]*?-->/g, '')
      .split(/\n{2,}|\n(?=\s*(?:[-|]|\d+\.) )|\n\s*```.*(?:\n|$)/)
      .flatMap(block => block.replace(/\s+/g, ' ').split(/(?<=[.:!?]["”)]?\*{0,2}) (?=\S)/))
      .map(sentence =>
        sentence
          .replace(/^(?:[-#>|\s]|\d+\. )+/, '')
          .replaceAll('*', '')
          .trim()
          .toLowerCase(),
      )
      .filter(sentence => sentence.split(' ').length > 3),
  )
}
/** `kovo guide` puts this line before every page. */
const notTheHint = sentence => !sentence.startsWith('(if your tool cuts this text short')
const inBoth = (a, b) => {
  const others = sentences(b)
  return [...sentences(a)].filter(sentence => others.has(sentence))
}

test('no sentence of the start page is in the guide or one of its pages', () => {
  // The comparison sees through line breaks, list marks and bold.
  const moved = '- **Never do\n  that again.** Then stop.'
  assert.deepEqual(inBoth('Text. Never do that again. More.', moved), ['never do that again.'])
  assert.ok(sentences(START).size > 20)
  assert.deepEqual(inBoth(START, printed()), [], 'kovo guide')
  for (const page of PAGES) assert.deepEqual(inBoth(START, printed(page)), [], page)
})

test('no sentence of the databases page is in the guide or the lab-file page', () => {
  assert.ok(sentences(printed('databases')).size > 20)
  assert.deepEqual(inBoth(printed('databases'), printed()).filter(notTheHint), [], 'kovo guide')
  assert.deepEqual(inBoth(printed('databases'), printed('lab-file')).filter(notTheHint), [])
})

test('the start page ends with the command that opens the guide, and names no page of it', () => {
  assert.match(START, /`~\/\.kovo\/bin\/kovo guide`/)
  assert.match(START, /`& "\$HOME\\\.kovo\\bin\\kovo\.cmd" guide`/)
  assert.doesNotMatch(START, /docs\/llms-install|kovo guide [a-z]/)
})

test('kovo guide prints the guide and every page as they are in docs/, before any setup', () => {
  for (const page of [undefined, ...PAGES]) {
    const text = readFileSync(join(GUIDE_SOURCE, `${page ?? 'guide'}.md`), 'utf8')
    const [first, blank, ...rest] = printed(...(page === undefined ? [] : [page])).split('\n')
    const file = join(dir, 'package', 'guide', `${page ?? 'guide'}.md`)
    assert.equal(first, `(If your tool cuts this text short, read the rest in the file: ${file})`)
    assert.equal(blank, '')
    assert.equal(rest.join('\n'), text)
    assert.equal(readFileSync(file, 'utf8'), text)
  }
  assert.deepEqual(readdirSync(home), [], 'nothing was written')
})

test('the package holds every page, and else only what packages/cli holds', () => {
  const files = root =>
    readdirSync(root, { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => join(entry.parentPath, entry.name).slice(root.length + 1))
  const isPage = file => file.startsWith(join('guide', '/'))
  const packed = files(join(dir, 'package'))
  const pages = guideFiles().map(name => join('guide', name))
  assert.deepEqual(packed.filter(isPage).toSorted(), pages.toSorted())
  const own = new Set(files(CLI))
  assert.deepEqual(
    packed.filter(file => !isPage(file) && !own.has(file)),
    [],
  )
})

test('an unknown page is a usage error with the list of the pages', () => {
  for (const page of [
    'no-such-page',
    'inventory',
    'inventory/guide',
    'guide',
    '../package',
    'lab-file.md',
  ]) {
    const plain = kovo('guide', page)
    assert.deepEqual([plain.code, plain.stdout], [8, ''], page)
    assert.ok(plain.stderr.includes(PAGES.toSorted().join(', ')), plain.stderr)
    const json = kovo('guide', page, '--json')
    const { status, data } = JSON.parse(json.stdout)
    assert.deepEqual([json.code, status], [8, 'usage'])
    assert.ok(data.message.includes(PAGES.toSorted().join(', ')))
  }
  assert.equal(kovo('guide', 'lab-file', 'supabase').code, 1)
})

test('kovo guide --json holds the page and its file in one envelope', () => {
  const { code, stdout } = kovo('guide', 'live-app', '--json')
  const { command, status, data } = JSON.parse(stdout)
  assert.deepEqual([code, command, status], [0, 'guide', 'ok'])
  assert.equal(data.file, join(dir, 'package', 'guide', 'live-app.md'))
  assert.deepEqual(data.pages, PAGES.toSorted())
  assert.match(data.message, /^# Testing a live app, last resort/)
})

test('every link in the guide and its pages leads somewhere, and every page is reached', () => {
  const texts = new Map(['guide', ...PAGES].map(p => [p, p === 'guide' ? printed() : printed(p)]))
  const headings = page => new Set([...texts.get(page).matchAll(/^#+ (.+)$/gm)].map(m => m[1]))
  const reached = new Set()
  for (const [from, text] of texts) {
    // An address of a page would bring back the version an agent has to put in.
    assert.doesNotMatch(text, /docs\/llms-install|kovo\.sh\/llms-install/, from)
    assert.doesNotMatch(text, /\]\((?!https:)/, `${from}: a link to a file`)
    const flat = text.replace(/\s+/g, ' ')
    const named = [...flat.matchAll(/kovo guide ([a-z][a-z0-9-]*)/g)].map(m => m[1])
    for (const page of named) {
      assert.ok(PAGES.includes(page), `${from} names the page ${page}`)
      if (from === 'guide') reached.add(page)
    }
    const sections = [...flat.matchAll(/"([^"]+)" in `kovo guide ([a-z0-9-]+)`/g)]
    if (from === 'guide') assert.ok(sections.length >= 3, 'sections were found')
    for (const [, section, page] of sections)
      assert.ok(
        [...headings(page)].some(heading => heading.startsWith(section)),
        `${from}: "${section}" is a section of ${page}`,
      )
  }
  assert.deepEqual([...reached].toSorted(), PAGES.toSorted())
})

test('every page and section that a message of the CLI names is there', () => {
  const sources = readdirSync(join(CLI, 'src'), { recursive: true })
    .filter(file => file.endsWith('.mjs') && file !== 'guide.mjs' && file !== 'cli.mjs')
    .map(file => readFileSync(join(CLI, 'src', file), 'utf8'))
    .join('\n')
  const named = [...sources.matchAll(/`kovo guide ([a-z][a-z0-9-]*)\\?`/g)].map(m => m[1])
  assert.ok(named.length >= 2)
  for (const page of named) assert.ok(PAGES.includes(page), page)
  for (const [, section, page] of sources.matchAll(/"([^"\n]+)" in \\?`kovo guide ([a-z0-9-]+)/g))
    assert.ok(printed(page).includes(`# ${section}\n`), `"${section}" in ${page}`)
})
