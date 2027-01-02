/**
 * A real git repository with a bare origin, and made-up private sources outside it, for the tests of the push guard
 * (scripts/lib/public-push-guard.mts). Values that look like keys are built at run time, so this tree never holds one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { findPrivateContent } from '../../scripts/lib/public-push-guard.mts'
import { loadPrivateSources } from '../../scripts/lib/private-sources.mts'

/** A made-up key: no provider shape, so only the comparison with the credential file can find it. */
export const KEY = ['qa', 'x7Rk29dLm4Tz', 'Wb81cYp6NvHs3Jf5'].join('')
export const SECOND_KEY = ['zz', '81kdPq0Lw2mXn', 'E6rTy4Ub9Ia7'].join('')
export const NAME = ['zork', 'quux'].join('')
/** A made-up app name that is also an English word. */
export const COMMON = ['lan', 'tern'].join('')
export const PARAGRAPH = [
  'The vermilion archivist endpoint hands every quarterly tapestry to whichever visitor guesses its ordinal,',
  'without asking whose loom wove it; the weaver of the neighbouring parish therefore reads each unfinished pattern.',
]
const GIT_ENV = {
  ...process.env,
  ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid' },
  ...{ GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' },
  ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
}

export type Files = Readonly<Record<string, string | null>>

export function pushRig(t: TestContext, baseFiles: Files = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-push-guard-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, origin, secret] = ['repo', 'origin.git', 'secret'].map(d => join(root, d)) as [
    string,
    string,
    string,
  ]
  const write = (dir: string, files: Files) => {
    for (const [name, content] of Object.entries(files)) {
      const path = join(dir, name)
      if (content === null) rmSync(path)
      else {
        mkdirSync(dirname(path), { recursive: true })
        writeFileSync(path, content)
      }
    }
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args[0]}: ${r.stderr}`)
    return r.stdout.trim()
  }
  /** Commits `files` (null: deleted) and returns the commit. */
  const commit = (files: Files, message = 'work') => {
    write(repo, files)
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(repo)
  git('init', '-q', '--bare', '-b', 'main', origin)
  git('init', '-q', '-b', 'main')
  commit({ 'README.md': 'A public readme.\n', ...baseFiles }, 'base')
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  const sourcesFile = join(secret, 'sources.json')
  const sources = {
    schema: 'kovo.private-sources/v1',
    keys: [{ label: 'model key file', files: ['keys/*.key'] }],
    names: 'names.txt',
    reports: { dirs: ['reports'] },
  }
  write(secret, {
    'keys/a.key': `${KEY}\n`,
    'keys/b.key': `SERVICE_TOKEN="${SECOND_KEY}"\n`,
    'names.txt': `# made-up\n${NAME}\ncommon: ${COMMON}\n`,
    'reports/case/one.md': `# Case\n\n${PARAGRAPH.join('\n')}\n`,
    'sources.json': JSON.stringify(sources),
  })
  const env = { KOVO_PRIVATE_SOURCES: sourcesFile }
  const load = () => {
    const loaded = loadPrivateSources(env)
    assert.ok(loaded.kind === 'loaded', loaded.kind === 'unusable' ? loaded.reason : '')
    return loaded.sources
  }
  const find = (base = 'origin/main', head = 'HEAD') =>
    findPrivateContent({ repo, known: [base], publicTree: base, head, sources: load() })
  return {
    ...{ root, repo, origin, git, commit, find, load, env, sources, sourcesFile, gitEnv: GIT_ENV },
    /** Writes into the directory of the private sources. */
    secret: (files: Files) => write(secret, files),
    originHead: () => git('ls-remote', 'origin', 'refs/heads/main').split('\t')[0],
  }
}

/** Nothing private may be printed: not a key, a name, a word run of the report, or a part of the key. */
export function assertNothingPrivate(output: string) {
  const values = [KEY, SECOND_KEY, KEY.slice(0, 12), NAME, COMMON, 'vermilion', 'tapestry']
  for (const v of values)
    assert.ok(!output.toLowerCase().includes(v.toLowerCase()), 'the output holds a matched value')
}
