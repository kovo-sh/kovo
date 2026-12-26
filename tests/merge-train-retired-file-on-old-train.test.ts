/**
 * Transition test: the train that still owns `scripts/bl-heuristic-baseline.json` as a generated row can land the change
 * that stops using the file, because that change leaves the file as it is on main. Real process: the train code of
 * `OLD_TRAIN` (the last main before the change, read from this repo's history) composes a branch in a small git repo
 * whose ratchet script refuses the removed `--write-baseline`. The control deletes the file and is refused by the same
 * train. Delete this test together with the file.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const OLD_TRAIN = '408ff8925d'
const FILE = 'scripts/bl-heuristic-baseline.json'
const RATCHET = 'scripts/check-bl-heuristic-ratchet.mts'

const has =
  spawnSync('git', ['cat-file', '-e', `${OLD_TRAIN}^{commit}`], { cwd: ROOT }).status === 0

test(
  'the old train lands a branch that keeps the file, and still refuses one that deletes it',
  {
    skip: has ? false : `${OLD_TRAIN} is not in this clone's history`,
  },
  t => {
    const sandbox = mkdtempSync(join(tmpdir(), 'old-train-'))
    t.after(() => rmSync(sandbox, { recursive: true, force: true }))
    const env = hermeticHostEnv(join(sandbox, 'host'), { KOVO_POOL_OFF: '1' })
    const ran = join(sandbox, 'generator-ran')
    const train = join(sandbox, 'train')
    const repo = join(sandbox, 'repo')
    mkdirSync(train)
    mkdirSync(repo)
    const run = (cwd: string, cmd: string, ...args: string[]) => {
      const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8' })
      assert.equal(r.status, 0, `${cmd} ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
    const git = (...args: string[]) => run(repo, 'git', ...args)
    const tar = join(sandbox, 'train.tar')
    run(ROOT, 'git', 'archive', '-o', tar, OLD_TRAIN, 'scripts', 'src/server/core', 'package.json')
    run(train, 'tar', '-xf', tar)
    symlinkSync(realpathSync(join(ROOT, 'node_modules')), join(train, 'node_modules'))

    const commit = (files: Record<string, string>) => {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(repo, rel)), { recursive: true })
        writeFileSync(join(repo, rel), text)
      }
      git('add', '-A')
      git('commit', '-qm', 'c')
      return git('rev-parse', 'HEAD')
    }
    const compose = (base: string, name: string, sha: string) => {
      const url = pathToFileURL(join(train, 'scripts/lib/merge-batch-build-tip.mts')).href
      const args = [repo, base, [{ name, sha }]].map(a => JSON.stringify(a)).join(', ')
      const script = `import { buildTip } from '${url}'\nconsole.log(JSON.stringify(buildTip(${args})))`
      const out = run(repo, process.execPath, '--input-type=module', '-e', script)
      return JSON.parse(out) as {
        tip: string
        generatedReset: { kind: string; line?: string }
        included: { name: string }[]
      }
    }
    /** The ratchet without the flag: it records any run and exits 2 on an argument it does not know. */
    const ratchet = [
      "import { writeFileSync } from 'node:fs'",
      `writeFileSync(${JSON.stringify(ran)}, process.argv.slice(2).join(' '))`,
      'process.exit(process.argv.length > 2 ? 2 : 0)',
      '',
    ].join('\n')

    git('init', '-q', '-b', 'main')
    const base = commit({ [FILE]: '{"total":5}\n', [RATCHET]: 'old\n', 'src/server/a.ts': 'a\n' })
    git('checkout', '-qb', 'agents/step-1')
    const step1 = commit({ [RATCHET]: ratchet, 'src/server/a.ts': 'a2\n' })
    git('checkout', '-qb', 'agents/deletes')
    rmSync(join(repo, FILE))
    const deletes = commit({})
    git('checkout', '-q', 'main')
    const moved = commit({ [FILE]: '{"total":4}\n' })

    for (const [onto, text] of [
      [base, '{"total":5}'],
      [moved, '{"total":4}'],
    ] as const) {
      const built = compose(onto, 'agents/step-1', step1)
      assert.equal(built.generatedReset.kind, 'normalized', built.generatedReset.line ?? '')
      assert.deepEqual(
        built.included.map(b => b.name),
        ['agents/step-1'],
      )
      assert.equal(git('show', `${built.tip}:${FILE}`), text, "main's copy stands")
      assert.equal(git('show', `${built.tip}:src/server/a.ts`), 'a2')
    }
    assert.equal(existsSync(ran), false, "the old row's generator never ran")

    const refused = compose(base, 'agents/deletes', deletes)
    assert.equal(refused.generatedReset.kind, 'branch_defect')
    assert.match(refused.generatedReset.line ?? '', /GENERATED_RESET_FAILED .*tracked only at base/)
  },
)
