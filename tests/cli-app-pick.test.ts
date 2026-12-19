/**
 * `@kovo-sh/cli` app picker (hermetic): candidate listing in and out of a git repo, recent picks from setup state,
 * and choice resolution (folder, GitHub shallow clone or source archive, running URL) through an injected runner, a
 * stubbed fetch and a temp home. Repo detection walks up for `.git`, so it needs no git binary.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const pick: any = await import(pathToFileURL(join(PKG_DIR, 'src/app-pick.mjs')).href)

type Call = { command: string; args: string[]; options: any }

/** `inRepo`: the work dir is a git work tree (it holds a `.git` directory). `git: false`: no git binary. */
function fixture(t: test.TestContext, inRepo: boolean, { git = true }: { git?: boolean } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-app-pick-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  const work = join(root, 'work', 'my-app')
  mkdirSync(home, { recursive: true })
  mkdirSync(work, { recursive: true })
  if (inRepo) mkdirSync(join(work, '.git'))
  const calls: Call[] = []
  const runner = async (command: string, args: string[], options: any) => {
    calls.push({ command, args, options })
    if (command === 'tar') {
      const into = args[args.indexOf('-C') + 1]
      writeFileSync(join(into, 'package.json'), readFileSync(args[args.indexOf('-xzf') + 1]))
      return { code: 0, stdout: '', stderr: '' }
    }
    if (!git) return { code: 127, stdout: '', stderr: `spawn ${command} ENOENT` }
    if (args[0] === '--version') return { code: 0, stdout: 'git version 2.47.0\n', stderr: '' }
    if (args[0] === 'clone') {
      mkdirSync(args.at(-1)!, { recursive: true })
      return { code: 0, stdout: '', stderr: '' }
    }
    throw new Error(`unexpected git ${args.join(' ')}`)
  }
  const ctx = { env: {}, homedir: home, cwd: work, runner }
  return { root, home, work, calls, ctx }
}

test('listCandidates offers the cwd git repo first, then the folder / GitHub / running URL choices', async t => {
  const f = fixture(t, true)
  const out = await pick.listCandidates(f.ctx)
  assert.deepEqual(out, [
    { kind: 'cwd_repo', pick: { kind: 'repo', path: f.work, name: 'my-app' } },
    { kind: 'ask_folder' },
    { kind: 'ask_github_url' },
    { kind: 'ask_running_url' },
  ])
})

test('listCandidates outside a repo offers recent picks from setup state, deduped and validated', async t => {
  const f = fixture(t, false)
  const kovoHome = join(f.home, '.kovo')
  mkdirSync(kovoHome, { recursive: true })
  writeFileSync(
    join(kovoHome, 'setup-state.json'),
    JSON.stringify({
      recentApps: [
        { kind: 'repo', path: '/srv/shop', name: 'shop' },
        { kind: 'url', origin: 'http://localhost:3000' },
        { kind: 'repo', path: '/srv/shop', name: 'shop' },
        { kind: 'repo', path: 'relative/not-allowed', name: 'x' },
        { kind: 'mystery' },
      ],
    }),
  )
  const out = await pick.listCandidates(f.ctx)
  assert.deepEqual(out, [
    { kind: 'recent', pick: { kind: 'repo', path: '/srv/shop', name: 'shop' } },
    { kind: 'recent', pick: { kind: 'url', origin: 'http://localhost:3000' } },
    { kind: 'ask_folder' },
    { kind: 'ask_github_url' },
    { kind: 'ask_running_url' },
  ])
})

test('listCandidates fails loudly on a malformed setup state instead of hiding recent picks', async t => {
  const f = fixture(t, false)
  mkdirSync(join(f.home, '.kovo'), { recursive: true })
  writeFileSync(join(f.home, '.kovo', 'setup-state.json'), JSON.stringify({ recentApps: 'nope' }))
  await assert.rejects(pick.listCandidates(f.ctx), /recentApps must be an array/)
})

test('resolveChoice github shallow-clones into ~/.kovo/apps/<name> without prompting', async t => {
  const f = fixture(t, false)
  const res = await pick.resolveChoice(f.ctx, {
    kind: 'github',
    url: 'https://github.com/acme/widget.git',
  })
  const dest = join(f.home, '.kovo', 'apps', 'widget')
  assert.deepEqual(res, { kind: 'resolved', app: { kind: 'repo', path: dest, name: 'widget' } })
  const clone = f.calls.find(c => c.args[0] === 'clone')!
  assert.deepEqual(clone.args, [
    'clone',
    '--depth',
    '1',
    '--',
    'https://github.com/acme/widget.git',
    dest,
  ])
  assert.equal(clone.options.env.GIT_TERMINAL_PROMPT, '0')
  // A second pick of the same repo never clobbers the existing checkout.
  const again = await pick.resolveChoice(f.ctx, {
    kind: 'github',
    url: 'https://github.com/acme/widget',
  })
  assert.equal(again.kind, 'invalid')
})

test('resolveChoice rejects non-GitHub, credentialed or option-shaped clone URLs without running git', async t => {
  const f = fixture(t, false)
  for (const url of [
    'http://github.com/a/b',
    'https://u:p@github.com/a/b',
    'https://gitlab.com/a/b',
    'https://github.com/a',
    'https://github.com/-a/--upload-pack',
  ]) {
    assert.equal((await pick.resolveChoice(f.ctx, { kind: 'github', url })).kind, 'invalid', url)
  }
  assert.deepEqual(
    f.calls.filter(c => c.args[0] === 'clone'),
    [],
  )
})

test('resolveChoice folder verifies the path exists and recognizes a git work tree; running URL is black-box', async t => {
  const f = fixture(t, true)
  assert.deepEqual(await pick.resolveChoice(f.ctx, { kind: 'folder', path: '.' }), {
    kind: 'resolved',
    app: { kind: 'repo', path: f.work, name: 'my-app' },
  })
  assert.equal(
    (await pick.resolveChoice(f.ctx, { kind: 'folder', path: join(f.root, 'missing') })).kind,
    'invalid',
  )
  assert.deepEqual(
    await pick.resolveChoice(f.ctx, { kind: 'running_url', url: 'http://localhost:3000/app?x=1' }),
    { kind: 'resolved', app: { kind: 'url', origin: 'http://localhost:3000' } },
  )
  assert.equal(
    (await pick.resolveChoice(f.ctx, { kind: 'running_url', url: 'file:///etc/passwd' })).kind,
    'invalid',
  )
})

test('cwd repo detection walks up to the nearest .git without running git', async t => {
  const f = fixture(t, true, { git: false })
  const nested = join(f.work, 'src', 'deep')
  mkdirSync(nested, { recursive: true })
  assert.equal(await pick.gitTopLevel({ ...f.ctx, cwd: nested }), f.work)
  // A linked worktree / submodule has a `.git` file instead of a directory.
  const linked = join(f.root, 'linked')
  mkdirSync(join(linked, 'pkg'), { recursive: true })
  writeFileSync(join(linked, '.git'), 'gitdir: /elsewhere\n')
  assert.equal(await pick.gitTopLevel({ ...f.ctx, cwd: join(linked, 'pkg') }), linked)
  assert.deepEqual(f.calls, [])
})

test('resolveChoice github without git downloads the codeload tarball and unpacks it into ~/.kovo/apps/<name>', async t => {
  const f = fixture(t, false, { git: false })
  const fetched: string[] = []
  const realFetch = globalThis.fetch
  t.after(() => {
    globalThis.fetch = realFetch
  })
  globalThis.fetch = (async (url: string) => {
    fetched.push(String(url))
    return new Response('{"name":"widget"}')
  }) as typeof fetch
  const res = await pick.resolveChoice(f.ctx, {
    kind: 'github',
    url: 'https://github.com/acme/widget',
  })
  const apps = join(f.home, '.kovo', 'apps')
  const dest = join(apps, 'widget')
  assert.deepEqual(res, { kind: 'resolved', app: { kind: 'repo', path: dest, name: 'widget' } })
  assert.deepEqual(fetched, ['https://codeload.github.com/acme/widget/tar.gz/HEAD'])
  assert.equal(readFileSync(join(dest, 'package.json'), 'utf8'), '{"name":"widget"}')
  const tar = f.calls.find(c => c.command === 'tar')!
  assert.ok(tar.args.includes('--strip-components=1'))
  assert.ok(!f.calls.some(c => c.args[0] === 'clone'), 'never tries git clone without git')
  assert.deepEqual(readdirSync(apps), ['widget'], 'no staging dir or archive left behind')
})

test('resolveChoice github without git fails closed on a bad download and leaves no app folder', async t => {
  const f = fixture(t, false, { git: false })
  const realFetch = globalThis.fetch
  t.after(() => {
    globalThis.fetch = realFetch
  })
  globalThis.fetch = (async () =>
    new Response('missing', { status: 404 })) as unknown as typeof fetch
  const res = await pick.resolveChoice(f.ctx, {
    kind: 'github',
    url: 'https://github.com/acme/private',
  })
  assert.equal(res.kind, 'invalid')
  assert.match(res.reason, /HTTP 404/)
  const apps = join(f.home, '.kovo', 'apps')
  assert.equal(existsSync(join(apps, 'private')), false)
  assert.deepEqual(readdirSync(apps), [])
})
