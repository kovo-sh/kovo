/**
 * What `npm publish` ships as `@kovo-sh/cli`: the real scripts/cli-package-contents.mts, which release.yml runs right before the
 * publish, judges this commit's package here on every landing. The same script then judges a copy with one stray file of each
 * kind, and the packed CLI runs from an empty folder. No network, no Docker, no installed packages.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { guideFiles } from './helpers/cli-guide.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CHECK = join(ROOT, 'scripts', 'cli-package-contents.mts')
const VERSION = JSON.parse(readFileSync(join(ROOT, 'packages/cli/package.json'), 'utf8')).version

/** This process's environment without a git hook's variables, which name another repository. */
const ENV = {
  ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_'))),
  ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
}
const git = (cwd, ...args) => execFileSync('git', args, { cwd, env: ENV, encoding: 'utf8' })

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-package-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function check(...args) {
  const done = spawnSync(process.execPath, [CHECK, ...args], { env: ENV, encoding: 'utf8' })
  return {
    code: done.status,
    stdout: done.stdout,
    problems: done.stderr.split('\n').filter(Boolean),
  }
}

/** A repository of its own that holds the package as this commit has it, with the guide's pages put in as the release does. */
function copyOfThePackage(t) {
  const root = tempDir(t)
  for (const path of git(ROOT, 'ls-files', '-z', 'packages/cli', 'docs/llms-install')
    .split('\0')
    .filter(Boolean)) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    cpSync(join(ROOT, path), join(root, path))
  }
  const commit = () => {
    git(root, 'add', '--all', '--force')
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@t.local', 'commit', '-qm', 'package')
  }
  git(root, 'init', '-q')
  writeFileSync(join(root, '.gitignore'), readFileSync(join(ROOT, '.gitignore')))
  commit()
  assert.deepEqual(check('--root', root, '--write-guide').problems, [])
  const put = path => {
    const file = join(root, 'packages/cli', path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, 'stray\n')
  }
  return { root, put, commit }
}

const STRAYS = {
  'a test': [
    'src/doctor.test.mjs',
    'src/tests/doctor.mjs',
    'assets/fixtures/answer.json',
    'src/__tests__/doctor.mjs',
  ],
  'a secret': ['assets/signing.pem', 'src/id_rsa', 'src/runtime/server.key'],
  'an env file': ['src/.env', 'assets/windows/.env.local', 'bin/prod.env'],
  'a file of an editor': [
    'src/cli.mjs~',
    'src/.vscode/settings.json',
    'src/.idea/workspace.xml',
    'src/cli copy.mjs',
  ],
  'a file of another kind': ['src/cli.ts', 'src/notes.md', 'bin/setup.sh', 'src/data.json'],
}

test('the package of this commit can be published', t => {
  const { code, stdout, problems } = check('--root', copyOfThePackage(t).root)
  assert.deepEqual(problems, [])
  assert.equal(code, 0)
  assert.match(stdout, /^@kovo-sh\/cli: \d+ files, each one in the commit and in its place\n$/)
  // In this checkout itself nothing else is wrong than that the release has not put the guide there yet.
  assert.deepEqual(
    check().problems.filter(line => !line.includes(' guide/')),
    [],
  )
})

test('a file that does not belong is named by its place and kind, also when it is in the commit', t => {
  const copy = copyOfThePackage(t)
  for (const path of Object.values(STRAYS).flat()) copy.put(path)
  copy.commit()
  const { code, problems } = check('--root', copy.root)
  assert.equal(code, 1)
  for (const [what, paths] of Object.entries(STRAYS))
    for (const path of paths)
      assert.equal(
        problems.filter(line => line.includes(`: ${path} would ship: `)).length,
        1,
        `${what}: ${path}`,
      )
  assert.equal(problems.length, Object.values(STRAYS).flat().length, problems.join('\n'))
})

test('a place outside bin, src and assets does not ship, even when package.json lists it', t => {
  const copy = copyOfThePackage(t)
  const manifest = join(copy.root, 'packages/cli/package.json')
  const pkg = JSON.parse(readFileSync(manifest, 'utf8'))
  writeFileSync(manifest, JSON.stringify({ ...pkg, files: [...pkg.files, 'docs/'] }))
  copy.put('docs/plan.mjs')
  copy.commit()
  const { code, problems } = check('--root', copy.root)
  assert.equal(code, 1)
  assert.equal(problems.length, 1, problems.join('\n'))
  assert.match(
    problems[0],
    /: docs\/plan\.mjs would ship: only bin\/, src\/, assets\/, guide\/ and package\.json/,
  )
})

test('a file git does not know never ships; once it is in the commit, a new file needs nothing else', t => {
  const copy = copyOfThePackage(t)
  const added = [
    'src/new-command.mjs',
    'src/runtime/bsd/new-host.mjs',
    'assets/new-helper/start.sh',
  ]
  for (const path of added) copy.put(path)
  const before = check('--root', copy.root)
  assert.equal(before.code, 1)
  assert.deepEqual(
    before.problems.toSorted(),
    added
      .map(path => `::error::@kovo-sh/cli: ${path} would ship, but the commit does not have it`)
      .toSorted(),
  )
  copy.commit()
  assert.deepEqual(check('--root', copy.root).problems, [])
})

test('a file of the commit that npm would leave out is named', t => {
  const copy = copyOfThePackage(t)
  writeFileSync(join(copy.root, 'packages/cli/src/runtime/.npmignore'), 'qmp.mjs\n')
  rmSync(join(copy.root, 'packages/cli/LICENSE'))
  const { code, problems } = check('--root', copy.root)
  assert.equal(code, 1)
  assert.deepEqual(problems.toSorted(), [
    '::error::@kovo-sh/cli: LICENSE is missing in the package',
    '::error::@kovo-sh/cli: src/runtime/qmp.mjs is missing in the package',
  ])
})

test('a page of the guide that is missing, changed or not in docs/ stops the publish', t => {
  const { root } = copyOfThePackage(t)
  const guide = join(root, 'packages/cli/guide')
  assert.deepEqual(readdirSync(guide).toSorted(), guideFiles().toSorted())
  rmSync(join(guide, 'lab-file.md'))
  writeFileSync(join(guide, 'guide.md'), 'an older text\n')
  mkdirSync(join(guide, 'inventory'))
  writeFileSync(join(guide, 'inventory/guide.md'), 'not for agents\n')
  const wrong = check('--root', root)
  assert.equal(wrong.code, 1)
  assert.deepEqual(wrong.problems.toSorted(), [
    '::error::@kovo-sh/cli: guide/guide.md differs from docs/llms-install/guide.md',
    '::error::@kovo-sh/cli: guide/inventory/guide.md would ship, but docs/llms-install/ has no such page',
    '::error::@kovo-sh/cli: guide/lab-file.md is missing in the package',
  ])
  // A release that never made the copy names every page.
  rmSync(guide, { recursive: true })
  assert.deepEqual(
    check('--root', root).problems.toSorted(),
    guideFiles()
      .map(name => `::error::@kovo-sh/cli: guide/${name} is missing in the package`)
      .toSorted(),
  )
})

test('a package that npm or git cannot read is not called right', t => {
  const { code, stdout, problems } = check('--root', tempDir(t))
  assert.equal(code, 1)
  assert.equal(stdout, '')
  assert.match(problems[0], /^::error::@kovo-sh\/cli: the package could not be checked: /)
})

test('the release runs this check on the stamped package, right before it publishes', () => {
  const release = readFileSync(join(ROOT, '.github/workflows/release.yml'), 'utf8')
  const steps = release.slice(release.indexOf('\n  publish-cli:\n')).split(/\n(?= {6}- )/)
  const at = steps.findIndex(step =>
    /^ {8}run: node scripts\/cli-package-contents\.mts$/m.test(step),
  )
  assert.ok(at > 0)
  // The step before it made the copy of the guide, in this same checkout.
  const verify = readFileSync(join(ROOT, 'scripts/release-cli-verify.sh'), 'utf8')
  assert.match(verify, /^node scripts\/cli-package-contents\.mts --write-guide$/m)
  assert.ok(steps.slice(0, at).some(step => step.includes('bash scripts/release-cli-verify.sh')))
  assert.match(steps[at - 1], /npm version "\$VERSION_NO_V"/)
  assert.match(steps[at + 1], /npm publish --provenance --access public/)
})

test('the packed CLI runs from an empty folder: version, help and doctor', t => {
  const dir = tempDir(t)
  const home = join(dir, 'home')
  const noPrograms = join(dir, 'no-programs')
  for (const made of [home, noPrograms]) mkdirSync(made)
  const pack = ['pack', '--ignore-scripts', '--no-update-notifier', '--pack-destination', dir]
  execFileSync('npm', pack, { cwd: join(ROOT, 'packages/cli'), env: ENV, stdio: 'pipe' })
  const tarball = readdirSync(dir).find(name => name.endsWith('.tgz'))
  execFileSync('tar', ['-xzf', join(dir, tarball), '-C', dir])
  // No program can be found, so the doctor reaches neither Docker nor anything else of this computer.
  const env = { HOME: home, USERPROFILE: home, PATH: noPrograms }
  const kovo = (...args) =>
    spawnSync(process.execPath, [join(dir, 'package/bin/kovo.mjs'), ...args], {
      cwd: home,
      env,
      encoding: 'utf8',
    })

  const version = kovo('--version')
  assert.deepEqual([version.status, version.stdout], [0, `${VERSION}\n`])
  assert.match(version.stderr, /^Node v.*\n$/)
  const help = kovo('--help')
  assert.deepEqual([help.status, help.stderr], [0, ''])
  assert.match(help.stdout, /^Usage: kovo <command> \[options\]$/m)
  const doctor = kovo('doctor', '--json')
  const answer = JSON.parse(doctor.stdout)
  assert.deepEqual(
    [answer.schemaVersion, answer.command, answer.exitCode],
    ['kovo.agent/v1', 'doctor', doctor.status],
  )
  const rows = Object.fromEntries(answer.data.checks.map(row => [row.id, row]))
  assert.equal(rows.node.status, 'PASS')
  assert.equal(rows.docker.detail, 'spawn docker ENOENT')
})
