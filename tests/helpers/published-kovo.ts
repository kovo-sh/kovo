/** The server of the published versions, as their code is in git: to run what an older Kovo does with a file of this one. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after } from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..', '..')
const git = (...args: string[]) => execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' })

/** The first version with session files. Its commit is on main, so it is there in a clone without tags too. */
const FIRST = { name: 'v0.0.7-rc.1', commit: 'bd7e3c158599310e9ad7cfbb2a36e289be43bd3c' }
const CUSTODY = 'src/server/boundary/custody'
/** Two versions with the same of these read the same files. */
const READERS = [
  ...['session-snapshot-codec', 'custody-manifest-schema', 'vault-credential-files'],
  ...['vault-retired-needles', 'persona-extra-headers', 'persona-planted-rows'],
].map(name => `${CUSTODY}/${name}.ts`)

export interface PublishedKovo {
  readonly name: string
  /** A module of that version, by its path in the repository. */
  readonly load: (path: string) => Promise<any>
}

const unpacked = mkdtempSync(join(tmpdir(), 'kovo-published-'))
after(() => rmSync(unpacked, { recursive: true, force: true }))

function unpack({ name, commit }: typeof FIRST): PublishedKovo {
  const root = join(unpacked, commit)
  mkdirSync(root)
  const paths = ['package.json', 'src', 'packages/cli', 'tests/helpers']
  const archive = execFileSync('git', ['-C', ROOT, 'archive', commit, ...paths], {
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  execFileSync('tar', ['-x', '-C', root], { input: archive })
  symlinkSync(realpathSync(join(ROOT, 'node_modules')), join(root, 'node_modules'))
  return { name, load: path => import(pathToFileURL(join(root, path)).href) }
}

/** What of these a version reads its files with; '' for one from before the session files. */
const readersOf = (commit: string): string =>
  git('ls-tree', '--format=%(path) %(objectname)', commit, ...READERS)

/**
 * The first version with session files, and each later one that reads them in another way: the release tags and branches of this clone. So
 * the next release is here without a change of a test.
 */
export function publishedVersions(): PublishedKovo[] {
  const refs = git(
    ...['for-each-ref', '--format=%(refname:lstrip=-1) %(objectname) %(*objectname)'],
    ...['refs/tags/v*', 'refs/remotes/origin/release/v*'],
  )
  const later = refs
    .split('\n')
    .filter(Boolean)
    .map(line => {
      const [name = '', object = '', tagged = ''] = line.split(' ')
      return { name, commit: tagged || object }
    })
  const byReaders = new Map<string, typeof FIRST>()
  for (const version of [FIRST, ...later]) {
    const readers = readersOf(version.commit)
    if (readers.includes('session-snapshot-codec') && !byReaders.has(readers))
      byReaders.set(readers, version)
  }
  assert.equal([...byReaders.values()][0], FIRST)
  return [...byReaders.values()].map(unpack)
}
