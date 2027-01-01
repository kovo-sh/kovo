/** The codemod that takes the forced cast off a browser stand-in: the real script over a small repository. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '../scripts/codemods/uncast-browser-stand-ins.mts')

const PAGE = `export interface PlaywrightPage {
  url(): string
  title(): Promise<string>
  goto(url: string): Promise<void>
}
`
const READERS = `import type { PlaywrightPage } from './page.ts'

const nameOf = (page: PlaywrightPage) => page.title()
export async function describePage(page: PlaywrightPage) {
  const { url } = page
  return url() + (await nameOf(page))
}
export const open = (page: PlaywrightPage) => page.goto('/')
export const keep = (page: PlaywrightPage) => [page]
export const hold = (box: { readonly page: PlaywrightPage }) => box.page.url()
export interface Box {
  readonly page: PlaywrightPage
  readonly size: number
}
export const sizeOf = (box: Box) => box.size
`
const IMPORTS = `import type { PlaywrightPage } from '../src/page.ts'
import { type Box, describePage, hold, keep, open, sizeOf } from '../src/readers.ts'

void [describePage, hold, keep, open, sizeOf]
`

const TESTS = {
  'tests/fits.test.ts': `const page = {
  url: () => '/',
  title: async () => 'x',
} as unknown as PlaywrightPage
if ((await describePage(page)) !== '/x') throw new Error('wrong')
`,
  'tests/lacks.test.ts': `void open({ url: () => '/' } as unknown as PlaywrightPage)
`,
  'tests/mistyped.test.ts': `void describePage({ url: () => 7, title: async () => 'x' } as unknown as PlaywrightPage)
`,
  'tests/unchecked.test.ts': `const page = { url: () => 7 } as unknown as PlaywrightPage
void String(page)
`,
  'tests/stated.test.ts': `const page = { url: () => '/' } as unknown as PlaywrightPage
void String(page)
`,
  'tests/kept.test.ts': `void keep({ url: () => '/' } as unknown as PlaywrightPage)
`,
  'tests/held.test.ts': `const page = { url: () => '/' } as unknown as PlaywrightPage
void sizeOf({ page } as unknown as Box)
`,
  'tests/fails.test.ts': `void hold({ page: { url: () => '/' } as unknown as PlaywrightPage })
throw new Error('this test fails')
`,
}

function repository(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-uncast-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const compilerOptions = {
    ...{ target: 'ES2024', module: 'ESNext', moduleResolution: 'bundler', strict: true },
    ...{ allowImportingTsExtensions: true, verbatimModuleSyntax: true, noEmit: true, types: [] },
  }
  const files = {
    'package.json': '{"type":"module"}',
    'tsconfig.json': JSON.stringify({ compilerOptions, include: ['src', 'tests'] }),
    'src/page.ts': PAGE,
    'src/readers.ts': READERS,
    ...Object.fromEntries(Object.entries(TESTS).map(([f, body]) => [f, IMPORTS + body])),
  }
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, file)), { recursive: true })
    writeFileSync(join(root, file), text)
  }
  return root
}

const run = (root: string, ...args: readonly string[]) =>
  spawnSync(process.execPath, [SCRIPT, '--root', root, ...args], { encoding: 'utf8' })

test('it converts what the compiler can check, and names why the rest stays', t => {
  const root = repository(t)
  const at = (file: string) => readFileSync(join(root, file), 'utf8')
  const { status, stdout, stderr } = run(root, '--write', ...Object.keys(TESTS))
  assert.equal(status, 1, stderr)

  assert.match(stdout, /fits\.test\.ts:8 as PlaywrightPage: converted/)
  assert.doesNotMatch(at('tests/fits.test.ts'), /as unknown/)
  // `describePage` reads `url` by destructuring and hands the page on to `nameOf`, which shrinks with it.
  const readers = at('src/readers.ts')
  assert.match(readers, /nameOf = \(page: Pick<PlaywrightPage, 'title'>\)/)
  assert.match(readers, /describePage\(page: Pick<PlaywrightPage, 'url' \| 'title'>\)/)

  // Nothing that receives this one checks it, so the object states its type.
  assert.match(at('tests/stated.test.ts'), /const page: Pick<PlaywrightPage, 'url'> = \{/)

  const skipped = {
    'tests/unchecked.test.ts': /skipped \(wrong member type\): .*'number' is not assignable/,
    'tests/lacks.test.ts': /skipped \(missing member\): .* reads 'goto' of PlaywrightPage/,
    'tests/mistyped.test.ts':
      /skipped \(wrong member type\): .*'number' is not assignable to type 'string'/,
    'tests/kept.test.ts': /skipped \(whole type needed\)/,
    'tests/held.test.ts': /skipped \(held by another cast\)/,
    'tests/fails.test.ts': /skipped \(undone\): tests\/fails\.test\.ts fails/,
  }
  for (const [file, reason] of Object.entries(skipped)) {
    const line = stdout.split('\n').find(l => l.startsWith(`${file}:`)) ?? ''
    assert.match(line, reason)
    assert.equal(at(file), IMPORTS + TESTS[file as keyof typeof TESTS], `${file} keeps its text`)
  }
  // Nobody that stays converted needs these narrower.
  assert.match(readers, /open = \(page: PlaywrightPage\)/)
  assert.match(readers, /box: \{ readonly page: PlaywrightPage \}\)/)
})

test('a dry run writes nothing, and --narrow keeps it out of the other files', t => {
  const root = repository(t)
  const dry = run(root, 'tests/fits.test.ts')
  assert.equal(dry.status, 0, dry.stderr)
  assert.match(dry.stdout, /1 cast\(s\), 1 converted, 0 left/)
  assert.equal(readFileSync(join(root, 'src/readers.ts'), 'utf8'), READERS)
  const fenced = run(root, '--narrow', 'src/other/', 'tests/fits.test.ts')
  assert.match(fenced.stdout, /skipped \(outside --narrow\): src\/readers\.ts:4 would be Pick</)
})

test('it refuses to run without a file, with an empty name and outside tests/', t => {
  const root = repository(t)
  for (const args of [[], [''], ['src/page.ts'], ['tests/none.test.ts']])
    assert.equal(run(root, '--write', ...args).status, 2, JSON.stringify(args))
})
