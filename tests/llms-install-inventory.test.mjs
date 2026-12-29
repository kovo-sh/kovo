// The install guide is a start page on the web (`docs/llms-install.md`, until Kovo is installed), the core that ships with the
// CLI (`docs/llms-install/guide.md`, `kovo guide`) and its reference pages (`docs/llms-install/*.md`), and
// CLI messages carry the situational steps. `docs/llms-install/INVENTORY.md` lists every instruction of the former
// single-page guide with exactly one home; this test checks each pinned phrase is in that home.
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const DOCS = join(ROOT, 'docs')
const REF_DIR = join(DOCS, 'llms-install')
const CLI_SRC = join(ROOT, 'packages', 'cli', 'src')
const START_FILE = join(DOCS, 'llms-install.md')
const CORE_FILE = join(REF_DIR, 'guide.md')
const ITEM = /^- ([A-Z0-9]+-\d+) \[([^\]]+)\] (.+)$/
const PIN = /«([^»]+)»/g

const squash = text => text.replace(/\s+/g, ' ')
const start = readFileSync(START_FILE, 'utf8')
const core = readFileSync(CORE_FILE, 'utf8')
const refPages = readdirSync(REF_DIR)
  .filter(name => name.endsWith('.md') && name !== 'INVENTORY.md' && name !== 'guide.md')
  .map(name => name.slice(0, -'.md'.length))
  .sort()

/**
 * @typedef {{ kind: 'start' } | { kind: 'core' } | { kind: 'ref', page: string } | { kind: 'cli', file: string }
 *   | { kind: 'dropped', reason: string }} Home
 * @typedef {{ id: string, home: Home, text: string, pins: string[] }} Item
 */

/** @param {string} raw @returns {Home} */
function parseHome(raw) {
  if (raw === 'start' || raw === 'core') return { kind: raw }
  const colon = raw.indexOf(':')
  const kind = raw.slice(0, colon)
  const rest = raw.slice(colon + 1)
  switch (kind) {
    case 'ref':
      return { kind: 'ref', page: rest }
    case 'cli':
      return { kind: 'cli', file: rest }
    case 'dropped':
      return { kind: 'dropped', reason: rest }
    default:
      throw new Error(`unknown inventory home: ${raw}`)
  }
}

/** @returns {Item[]} */
function inventory() {
  const lines = readFileSync(join(REF_DIR, 'INVENTORY.md'), 'utf8').split('\n')
  return lines.flatMap(line => {
    const m = ITEM.exec(line)
    if (!m) return []
    return [
      { id: m[1], home: parseHome(m[2]), text: m[3], pins: [...m[3].matchAll(PIN)].map(p => p[1]) },
    ]
  })
}

/** @param {Home} home @returns {{ label: string, text: string }} */
function homeText(home) {
  switch (home.kind) {
    case 'start':
      return { label: 'docs/llms-install.md', text: start }
    case 'core':
      return { label: 'docs/llms-install/guide.md', text: core }
    case 'ref':
      return {
        label: `docs/llms-install/${home.page}.md`,
        text: readFileSync(join(REF_DIR, `${home.page}.md`), 'utf8'),
      }
    case 'cli':
      return {
        label: `packages/cli/src/${home.file}`,
        text: readFileSync(join(CLI_SRC, home.file), 'utf8'),
      }
    case 'dropped':
      throw new Error('a dropped item has no home text')
    default:
      throw new Error(`unexpected home: ${JSON.stringify(home)}`)
  }
}

test('the inventory parses: unique ids, known homes, and only dropped items without pins', () => {
  const items = inventory()
  assert.ok(items.length > 100, `parsed ${items.length} items`)
  const ids = items.map(i => i.id)
  assert.deepEqual(
    ids.filter((id, n) => ids.indexOf(id) !== n),
    [],
    'duplicate ids',
  )
  for (const item of items) {
    switch (item.home.kind) {
      case 'dropped':
        assert.ok(item.home.reason.trim().length > 0, `${item.id} names why it was dropped`)
        assert.deepEqual(item.pins, [], `${item.id} is dropped, so nothing pins it`)
        break
      case 'ref':
        assert.ok(
          refPages.includes(item.home.page),
          `${item.id}: no page docs/llms-install/${item.home.page}.md`,
        )
        assert.ok(item.pins.length > 0, `${item.id} pins at least one phrase`)
        break
      case 'cli':
        assert.ok(
          existsSync(join(CLI_SRC, item.home.file)),
          `${item.id}: no CLI file ${item.home.file}`,
        )
        assert.ok(item.pins.length > 0, `${item.id} pins at least one phrase`)
        break
      case 'start':
      case 'core':
        assert.ok(item.pins.length > 0, `${item.id} pins at least one phrase`)
        break
      default:
        throw new Error(`unexpected home: ${JSON.stringify(item.home)}`)
    }
  }
})

test('every start, core, reference and CLI item is present in its home', () => {
  const missing = []
  for (const item of inventory()) {
    if (item.home.kind === 'dropped') continue
    const { label, text } = homeText(item.home)
    for (const pin of item.pins)
      if (!squash(text).includes(squash(pin))) missing.push(`${item.id} (${label}): ${pin}`)
  }
  assert.deepEqual(missing, [])
})

test('every reference page is a home for some item, and each links back to the core', () => {
  const homes = new Set(inventory().flatMap(i => (i.home.kind === 'ref' ? [i.home.page] : [])))
  for (const page of refPages) {
    assert.ok(homes.has(page), `docs/llms-install/${page}.md holds no inventory item`)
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
