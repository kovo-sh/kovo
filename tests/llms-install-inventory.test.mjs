// What the install guide must say. Its parts: the start page on the web (`docs/llms-install.md`), the guide that ships with the
// CLI and its pages (`docs/llms-install/*.md`, `kovo guide`), and messages of the CLI. Each page has its inventory file.
//
// To add an instruction, write the page and add a line beside those about the same thing in
// `docs/llms-install/inventory/<page>.md` (`start.md` for the start page): `- <instruction> «phrase of the page» «…»`.
// For a message of the CLI the file is `cli.md`, and the line names the source: `- [run-first.mjs] <instruction> «…»`.
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const DOCS = join(ROOT, 'docs')
const REF_DIR = join(DOCS, 'llms-install')
const INVENTORY_DIR = join(REF_DIR, 'inventory')
const PIN = /«([^»]+)»/g

const squash = text => text.replace(/\s+/g, ' ')
const start = readFileSync(join(DOCS, 'llms-install.md'), 'utf8')
const core = readFileSync(join(REF_DIR, 'guide.md'), 'utf8')
const pagesIn = dir =>
  readdirSync(dir)
    .filter(name => name.endsWith('.md'))
    .map(name => name.slice(0, -'.md'.length))
    .sort()
const refPages = pagesIn(REF_DIR).filter(name => name !== 'guide')

/** The file an instruction must stand in, from the root. @param {string} name of the inventory file @param {string} line */
function homeOf(name, line) {
  if (name === 'start') return 'docs/llms-install.md'
  if (name !== 'cli') return `docs/llms-install/${name}.md`
  const source = /^- \[([^\]]+)\] /.exec(line)?.[1]
  return source === undefined ? null : `packages/cli/src/${source}`
}

test('every page has an inventory file, and every inventory file has a page', () => {
  assert.deepEqual(pagesIn(INVENTORY_DIR), ['cli', 'guide', 'start', ...refPages].sort())
})

test('every instruction of the inventory pins a phrase, and its page or CLI message says it', () => {
  const wrong = []
  for (const name of pagesIn(INVENTORY_DIR)) {
    const lines = readFileSync(join(INVENTORY_DIR, `${name}.md`), 'utf8')
      .split('\n')
      .filter(line => line !== '' && !line.startsWith('#'))
    if (lines.length === 0) wrong.push(`inventory/${name}.md: no instruction`)
    for (const line of lines) {
      const where = `inventory/${name}.md: ${line.split(' «')[0]}`
      const pins = [...line.matchAll(PIN)].map(m => m[1])
      if (!line.startsWith('- ') || pins.length === 0) {
        wrong.push(`${where}: not a line "- <instruction> «phrase»"`)
        continue
      }
      const home = homeOf(name, line)
      if (home === null || !existsSync(join(ROOT, home))) {
        wrong.push(`${where}: names no file of packages/cli/src`)
        continue
      }
      const text = squash(readFileSync(join(ROOT, home), 'utf8'))
      for (const pin of pins)
        if (!text.includes(squash(pin))) wrong.push(`${where}: ${home} does not say «${pin}»`)
    }
  }
  assert.deepEqual(wrong, [])
})

test('every reference page links back to the core', () => {
  for (const page of refPages) {
    const text = readFileSync(join(REF_DIR, `${page}.md`), 'utf8')
    assert.ok(text.includes('`kovo guide`'), `${page}.md names the core guide by its command`)
  }
})

test('the start page is only the install: its commands, what to do when it fails, a notice for the user, and the way to the guide', () => {
  assert.deepEqual(start.match(/^## .*/gm), [
    '## Run the installer',
    '## If the installer fails',
    '## Tell the user',
    '## Then run `kovo guide` and go on there',
  ])
  assert.deepEqual(start.match(/^```\w+/gm), ['```sh', '```powershell'])
})

test('the core is only the steps and names every reference page by its command', () => {
  // Structure, not size: the core's sections are the ground rules and the steps, and its only code is the commands
  // to run. Lab-file, seed and vendor examples (yaml, json) live on the reference pages.
  assert.deepEqual(core.match(/^## .*/gm), [
    '## Ground rules',
    '## How to call `kovo`',
    '## Step 2: run `kovo setup --json` until it says `ok`',
    '## Step 3: after a restart, or in a new session',
    '## Step 4: choose the app and boot the lab',
    '## Step 5: done, with the first scan in the chat',
    '## Uninstall',
  ])
  assert.deepEqual([...new Set(core.match(/^```\w+/gm))], ['```sh'])
  for (const page of refPages)
    assert.ok(core.includes(`\`kovo guide ${page}\``), `core names ${page}`)
  // No address of a page: an agent would open the one of another version, or the same one twice.
  assert.doesNotMatch(core, /llms-install/)
})

test('the core keeps every required step and command', () => {
  for (const heading of [
    '## Step 2: run `kovo setup --json` until it says `ok`',
    '## Step 3: after a restart, or in a new session',
    '## Step 4: choose the app and boot the lab',
    '## Step 5: done, with the first scan in the chat',
    '## Uninstall',
  ])
    assert.ok(core.includes(heading), heading)
  for (const command of [
    'kovo setup --json',
    'kovo status --json',
    'kovo lab boot --json',
    'kovo persona test <handle> --json',
    'kovo scan --persona',
    'kovo login --json',
    'kovo uninstall --json',
  ])
    assert.ok(core.includes(command), command)
})

test('docs/llms.txt still indexes the install guide and the agent skill', () => {
  const index = readFileSync(join(DOCS, 'llms.txt'), 'utf8')
  assert.match(index, /\(https:\/\/kovo\.sh\/llms-install\.md\)/)
  assert.match(index, /\(https:\/\/kovo\.sh\/agent\/SKILL\.md\)/)
})
