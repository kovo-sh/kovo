/**
 * `scripts/static-invariants/caught-error-classes.mts`: which classes count as thrown in one file and recognised in
 * another, and what the rule says about a name that was added to its list.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/caught-error-classes.mts'

const SELF = 'scripts/static-invariants/caught-error-classes.mts'
const { clean } = invariant.fixtures
const scratch = mkdtempSync(join(tmpdir(), 'kovo-caught-error-classes-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

/** What the rule says about the clean tree with `files` put over it. */
function found(files: FixtureFiles, base: FixtureFiles = {}): readonly string[] {
  const root = mkdtempSync(join(scratch, 'tree-'))
  for (const [rel, text] of Object.entries({ ...clean, ...files })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root, { kind: 'files', files: base }))
}
const IMPORT = "import { Gone } from './gone.ts'\n"
const GONE = 'export class Gone extends Error {}\n'
const THROW = `${IMPORT}export const load = () => { throw new Gone() }\n`

test('the message names the class, both files and the named failure to return', () => {
  const planted = found({
    'src/gone.ts': GONE,
    'src/load.ts': THROW,
    'src/page.ts': `${IMPORT}export const page = (e: unknown) => e instanceof Gone\n`,
  })
  assert.equal(planted.length, 1, planted.join('\n'))
  assert.match(
    planted[0]!,
    /^src\/gone\.ts:1 new error class Gone is thrown in src\/load\.ts and recognised by its class in src\/page\.ts:2\./,
  )
  assert.match(planted[0]!, /return err\(\{ kind: 'not_found' \}\)/)
})

/** Ways to recognise a class in another file than the one that throws it. */
const RECOGNISED: Readonly<Record<string, FixtureFiles>> = {
  'under another name': {
    'src/gone.ts': GONE,
    'src/load.ts': THROW,
    'src/page.ts':
      "import { Gone as Lost } from './gone.ts'\nexport const page = (e: unknown) => e instanceof Lost\n",
  },
  'by a helper beside the class, used in another file': {
    'src/gone.ts':
      `${GONE}export const load = () => { throw new Gone() }\n` +
      'export function isGoneError(e: unknown): e is Gone { return e instanceof Gone }\n',
    'src/page.ts':
      "import { isGoneError } from './gone.ts'\nexport const page = (e: unknown) => isGoneError(e)\n",
  },
  'by a helper that is handed the class': {
    'src/gone.ts': GONE,
    'src/load.ts': THROW,
    'src/page.ts':
      `${IMPORT}const isOf = (e: unknown, c: typeof Gone) => e instanceof c\n` +
      'export const page = (e: unknown) => isOf(e, Gone)\n',
  },
  'as the class it extends': {
    'src/gone.ts': GONE,
    'src/load.ts': `${IMPORT}class Later extends Gone {}\nexport const load = () => { throw new Later() }\n`,
    'src/page.ts': `${IMPORT}export const page = (e: unknown) => e instanceof Gone\n`,
  },
}
for (const [how, files] of Object.entries(RECOGNISED))
  test(`a class recognised ${how} is refused`, () => {
    const planted = found(files)
    assert.equal(planted.length, 1, planted.join('\n'))
    assert.match(planted[0]!, /^src\/gone\.ts:1 new error class Gone /)
  })

test('a helper used only where the class is thrown, and a class that is no error, are left alone', () => {
  const text =
    `${GONE}export const load = () => { throw new Gone() }\n` +
    'export const isGoneError = (e: unknown) => e instanceof Gone\n'
  const box = {
    'src/box.ts': 'class Base {}\nexport class Box extends Base {}\nexport const b = new Box()\n',
    'src/page.ts':
      "import { Box } from './box.ts'\nexport const page = (e: unknown) => e instanceof Box\n",
  }
  assert.deepEqual(found({ 'src/gone.ts': text, ...box }), [])
})

test('a listed class may move to another file, and may go without an edit of the list', () => {
  const moved = {
    'src/moved.ts': 'export class BrokerDenied extends Error {}\n',
    'src/load.ts':
      "import { BrokerDenied } from './moved.ts'\nexport const load = () => { throw new BrokerDenied() }\n",
    'src/page.ts':
      "import { BrokerDenied } from './moved.ts'\nexport const page = (e: unknown) => e instanceof BrokerDenied\n",
  }
  assert.deepEqual(found(moved), [])
  assert.deepEqual(found({}), [])
})

test('a name the list of the base does not hold may not be added', () => {
  const grown = found({}, { [SELF]: "const LISTED = ['BrokerDenied']\n" })
  assert.ok(grown.length > 0)
  assert.ok(grown.every(v => v.includes('was added to LISTED, which only shrinks')))
  assert.ok(!grown.some(v => v.includes("'BrokerDenied ")), 'a name that was there may stay')
})
