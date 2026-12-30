/** The Setup pages of the docs site against the CLI they describe: commands, quoted messages, limits and install lines. */
import assert from 'node:assert/strict'
import { globSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { parseHTML } from 'linkedom'
import { runCli } from '../packages/cli/src/cli.mjs'
import { MIN_CREDIT_USD, SIGN_IN_TIMEOUT_MS } from '../packages/cli/src/openrouter-auth.mjs'

const ROOT = resolve(import.meta.dirname, '..')
const read = (file: string): string => readFileSync(join(ROOT, file), 'utf8')
const PAGES = globSync('setup*.html', { cwd: join(ROOT, 'docs/guide') }).sort()
const docs = new Map(PAGES.map(page => [page, parseHTML(read(`docs/guide/${page}`)).document]))
const words = (text: string): string => text.replace(/\s+/g, ' ').trim()
const textOf = (page: string): string => words(docs.get(page)!.querySelector('article')!.textContent)

/** Ways the pages write the program: by name, by its full path, and through npx. */
const PROGRAM =
  /^(?:& "\$HOME\\\.kovo\\bin\\kovo\.cmd"|~\/\.kovo\/bin\/kovo|npx @kovo-sh\/cli(?:@latest)?|kovo) /

/** Every `kovo …` call in a code block or in inline code, as its arguments. */
function kovoCalls(page: string): string[][] {
  const code = [...docs.get(page)!.querySelectorAll('article code')].map(el => el.textContent)
  return code
    .flatMap(text => text.split('\n'))
    .filter(line => PROGRAM.test(line))
    .map(line => line.replace(PROGRAM, '').trim().split(/\s+/))
}

/** What the CLI makes of a call when it only parses it: with `--help` it checks the command and its options and runs nothing. */
async function parsed(args: string[]): Promise<{ code: number; said: string }> {
  const home = mkdtempSync(join(tmpdir(), 'kovo-docs-setup-'))
  let said = ''
  const hear = (text: string): void => void (said += text)
  try {
    const all = args[0] === '--version' ? args : [...args, '--help']
    const code = await runCli(all, { homedir: home, env: {}, stdout: hear, stderr: hear })
    return { code, said }
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
}

test('every kovo command on the Setup pages exists with its flags', async () => {
  assert.equal(PAGES.length, 5)
  for (const page of PAGES) {
    const calls = kovoCalls(page)
    assert.ok(calls.length > 0, page)
    for (const args of calls) {
      const { code, said } = await parsed(args)
      assert.equal(code, 0, `${page}: kovo ${args.join(' ')}\n${said}`)
    }
  }
  for (const args of [
    ['setup', '--no-such-flag'],
    ['lab', 'no-such-subcommand'],
    ['no-such-command'],
  ])
    assert.notEqual((await parsed(args)).code, 0, args.join(' '))
})

test('every guide page the Setup pages name ships with the CLI', () => {
  const names = PAGES.flatMap(kovoCalls).flatMap(([command, page]) =>
    command === 'guide' && page ? [page] : [],
  )
  assert.ok(names.length > 0)
  for (const name of names) assert.ok(read(`docs/llms-install/${name}.md`).length > 0, name)
})

test('messages in curly quotes are words of the CLI', () => {
  // Joins 'one ' + 'two' and drops the quotes of a string that is split over lines.
  const source = words(
    globSync('packages/cli/{src,assets}/**/*.{mjs,ps1}', { cwd: ROOT })
      .map(read)
      .join('\n')
      .replace(/['"`]\s*\+\s*['"`]/g, ''),
  )
  const quotes = PAGES.flatMap(page =>
    [...textOf(page).matchAll(/“([^”]+)”/g)].map(match => ({ page, quote: match[1]! })),
  )
  assert.ok(quotes.length > 5)
  for (const { page, quote } of quotes) assert.ok(source.includes(quote), `${page}: “${quote}”`)
})

test('the limits on the Setup pages are those of the CLI and its guide', () => {
  const guide = words(
    ['guide', 'troubleshooting', 'lab-file'].map(p => read(`docs/llms-install/${p}.md`)).join('\n'),
  )
  const facts: [page: string, onPage: string, inGuide: string | null][] = [
    ['setup.html', `The link works for ${SIGN_IN_TIMEOUT_MS / 60_000} minutes`, null],
    ['setup-help.html', `the link works for ${SIGN_IN_TIMEOUT_MS / 60_000} minutes`, null],
    ['setup-help.html', `at least $${MIN_CREDIT_USD.toFixed(2)}`, null],
    ['setup.html', 'within about 2 minutes', 'within about 2 minutes'],
    ['setup-your-app.html', 'up to 25 minutes', 'up to 25 minutes'],
    ['setup-help.html', '20 minutes or more', '20 minutes or more'],
    ['setup-help.html', 'over 30 minutes', 'over 30 minutes'],
    ['setup-help.html', 'Docker Engine 26.0', 'Docker Engine 26.0'],
  ]
  for (const [page, onPage, inGuide] of facts) {
    assert.ok(textOf(page).includes(onPage), `${page}: ${onPage}`)
    if (inGuide !== null) assert.ok(guide.includes(inGuide), `guide: ${inGuide}`)
  }
})

test('the install lines use the addresses the installers give for themselves', () => {
  for (const page of ['setup.html', 'setup-everyday.html']) {
    const text = textOf(page)
    for (const [file, line] of [
      ['install/install.sh', 'curl -fsSL https://kovo.sh/install.sh | sh -s -- --no-setup'],
      ['install/install.ps1', 'irm https://kovo.sh/install.ps1 | iex'],
    ] as const) {
      assert.ok(read(file).includes(line), `${file}: ${line}`)
      assert.ok(text.includes(line), `${page}: ${line}`)
    }
    assert.ok(text.includes("$env:KOVO_INSTALL_NO_SETUP='1'"), page)
  }
  assert.ok(read('install/install.ps1').includes("KOVO_INSTALL_NO_SETUP -eq '1'"))
  const prompt = 'Install Kovo by following https://kovo.sh/llms-install.md'
  assert.ok(textOf('setup.html').includes(prompt))
  assert.ok(read('install/README.md').includes(prompt))
})
