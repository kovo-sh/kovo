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
const read = file => readFileSync(join(ROOT, file), 'utf8')
const PAGES = globSync('setup*.html', { cwd: join(ROOT, 'docs/guide') }).sort()
const docs = new Map(PAGES.map(page => [page, parseHTML(read(`docs/guide/${page}`)).document]))
const words = text => text.replace(/\s+/g, ' ').trim()
const textOf = page => words(docs.get(page).querySelector('article').textContent)

/** Ways the pages write the program: by name, by its full path, and through npx. */
const PROGRAM =
  /^(?:& "\$HOME\\\.kovo\\bin\\kovo\.cmd"|~\/\.kovo\/bin\/kovo|npx @kovo-sh\/cli(?:@latest)?|kovo) /

/** Every `kovo …` call in a code block or in inline code, as its arguments. */
function kovoCalls(page) {
  const code = [...docs.get(page).querySelectorAll('article code')].map(el => el.textContent)
  return code
    .flatMap(text => text.split('\n'))
    .filter(line => PROGRAM.test(line))
    .map(line => line.replace(PROGRAM, '').trim().split(/\s+/))
}

/** What the CLI makes of a call when it only parses it: with `--help` it checks the command and its options and runs nothing. */
async function parsed(args) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-docs-setup-'))
  let said = ''
  const hear = text => void (said += text)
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
    [...textOf(page).matchAll(/“([^”]+)”/g)].map(match => ({ page, quote: match[1] })),
  )
  assert.ok(quotes.length > 5)
  for (const { page, quote } of quotes) assert.ok(source.includes(quote), `${page}: “${quote}”`)
})

test('the limits on the Setup pages are those of the CLI and its guide', () => {
  const guide = words(
    ['guide', 'troubleshooting', 'lab-file'].map(p => read(`docs/llms-install/${p}.md`)).join('\n'),
  )
  const facts = [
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

test('the install lines are those of the page for coding agents, with options the installers know', () => {
  const start = read('docs/llms-install.md')
  const address = name => {
    const found = [...start.matchAll(/https:\/\/\S+\/install\.(?:sh|ps1)/g)].map(match => match[0])
    const [one, ...more] = found.filter(url => url.endsWith(`/${name}`))
    assert.ok(one && more.length === 0, `docs/llms-install.md: one address of ${name}`)
    return one
  }
  const ref = /\| KOVO_INSTALL_REF=(\S+) sh /.exec(start)?.[1]
  const sh = `curl -fsSL ${address('install.sh')} | ${ref ? `KOVO_INSTALL_REF=${ref} ` : ''}sh -s -- --no-setup`
  const ps1 = `$env:KOVO_INSTALL_NO_SETUP='1'; ${ref ? `$env:KOVO_INSTALL_REF='${ref}'; ` : ''}irm ${address('install.ps1')} | iex`
  for (const page of ['setup.html', 'setup-everyday.html'])
    for (const line of [sh, ps1]) assert.ok(textOf(page).includes(line), `${page}: ${line}`)
  assert.ok(read('install/install.sh').includes('| sh -s -- --no-setup'))
  assert.ok(read('install/install.sh').includes('KOVO_INSTALL_REF'))
  assert.ok(read('install/install.ps1').includes("KOVO_INSTALL_NO_SETUP -eq '1'"))
  assert.ok(read('install/install.ps1').includes('$env:KOVO_INSTALL_REF'))
  // While the installers take Kovo from a branch, npm's release has no `setup` yet, and the pages say so before each npx line.
  const notOut = 'This way works from Kovo 0.0.7 on, which is not out yet.'
  for (const page of PAGES) {
    if (!ref) assert.ok(!textOf(page).includes('not out yet'), `${page}: still says "not out yet"`)
    for (const block of docs.get(page).querySelectorAll('article pre')) {
      if (!ref || !/^npx /m.test(block.textContent)) continue
      const before = words(block.previousElementSibling.textContent)
      assert.ok(before.endsWith(notOut), `${page}: ${block.textContent} after "${before}"`)
    }
  }
  const prompt = 'Install Kovo by following https://kovo.sh/llms-install.md'
  assert.ok(textOf('setup.html').includes(prompt))
  assert.ok(read('install/README.md').includes(prompt))
})
