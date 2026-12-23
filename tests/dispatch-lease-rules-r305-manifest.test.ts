/**
 * R3-05 rule injection derives its paths from the generated kernel manifest (AUDIT-1223-HUMAN g): leasing any
 * manifest-listed file injects `r3-05-kernel-review.md`, with or without hand-listed frontmatter globs.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, posix, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  expandDirectTestImportersForLease,
  KERNEL_MANIFEST_LEASE_PATH,
  selectMatchingRuleFiles,
} from '../scripts/lib/dispatch-lease-rules.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const R305 = '.agents/rules/r3-05-kernel-review.md'
const NO_GLOBS_RULE = '---\ntrigger: glob\n---\n\n# Kernel review\n'
const GLOB_RULE = "---\nglobs:\n  - 'src/hand-listed/**'\n---\n\n# Kernel review\n"
const NON_KERNEL = 'scripts/lib/dispatch-lease-rules.mts'

const manifestText = readFileSync(join(REPO_ROOT, KERNEL_MANIFEST_LEASE_PATH), 'utf8')
const manifestFiles: string[] = JSON.parse(manifestText).files

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function fixture(rule: string, manifest: string | null): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-r305-manifest-'))
  roots.push(root)
  const put = (rel: string, content: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  put(R305, rule)
  put('.agents/rules/other.md', "---\nglobs: ['docs/**']\n---\n\n# Other\n")
  if (manifest !== null) put(KERNEL_MANIFEST_LEASE_PATH, manifest)
  return root
}

const select = (root: string, ...lease: string[]) =>
  selectMatchingRuleFiles(root, { lease, allowKernel: false, kernelReview: false }).map(
    r => r.relPath,
  )

describe('R3-05 rule injection from the kernel manifest', () => {
  it('real repo: a manifest file the rule frontmatter does not match still injects the rule', () => {
    // The same rule text in a tree without a manifest matches on frontmatter alone.
    const frontmatterOnly = fixture(readFileSync(join(REPO_ROOT, R305), 'utf8'), null)
    // If the frontmatter ever covers every manifest file, the no-globs fixture below still proves derivation.
    const uncovered = manifestFiles.filter(f => !select(frontmatterOnly, f).includes(R305))
    for (const file of uncovered) assert.ok(select(REPO_ROOT, file).includes(R305), file)
  })

  it('real repo: a non-kernel lease does not inject the rule', () => {
    assert.ok(!manifestFiles.includes(NON_KERNEL))
    assert.ok(!select(REPO_ROOT, NON_KERNEL).includes(R305))
  })

  it('a rule with no frontmatter globs matches every manifest file and overlapping glob leases', () => {
    const root = fixture(NO_GLOBS_RULE, manifestText)
    assert.ok(manifestFiles.length > 0)
    for (const file of manifestFiles) assert.deepEqual(select(root, file), [R305], file)
    assert.deepEqual(select(root, `${posix.dirname(manifestFiles[0]!)}/*.ts`), [R305])
    assert.deepEqual(select(root, NON_KERNEL), [])
    assert.deepEqual(select(root, 'docs/a.md'), ['.agents/rules/other.md'])
  })

  it('frontmatter globs keep matching beside the manifest and when it is absent', () => {
    for (const manifest of [manifestText, null]) {
      const root = fixture(GLOB_RULE, manifest)
      assert.deepEqual(select(root, 'src/hand-listed/a.ts'), [R305])
      assert.deepEqual(select(root, NON_KERNEL), [])
    }
    const absent = fixture(NO_GLOBS_RULE, null)
    assert.deepEqual(select(absent, manifestFiles[0]!), [])
    const optedIn = selectMatchingRuleFiles(absent, { allowKernel: true })
    assert.deepEqual(
      optedIn.map(r => r.relPath),
      [R305],
    )
  })

  it('a malformed manifest fails closed', () => {
    for (const bad of ['{', 'null', '{}', '{"files":"src/a.ts"}', '{"files":[1]}']) {
      const root = fixture(NO_GLOBS_RULE, bad)
      assert.throws(() => select(root, NON_KERNEL), /scripts\/kernel-manifest\.json/, bad)
    }
  })

  it('test-importer expansion reads the same manifest and admits nothing when it is absent or malformed', () => {
    const expand = (manifest: string | null) => {
      const root = fixture(NO_GLOBS_RULE, manifest)
      mkdirSync(join(root, 'tests'))
      for (const name of ['kernel', 'plain'])
        writeFileSync(join(root, `tests/${name}.test.ts`), `import '../src/${name}.ts'\n`)
      execFileSync('git', ['init', '-q', root])
      execFileSync('git', ['-C', root, 'add', '.'])
      return expandDirectTestImportersForLease(['src/kernel.ts', 'src/plain.ts'], root)
    }
    assert.deepEqual(expand('{"files":["src/kernel.ts"]}'), {
      kind: 'expanded',
      files: ['tests/plain.test.ts'],
    })
    for (const bad of [null, '{', '{}']) assert.equal(expand(bad).kind, 'unreadable', String(bad))
  })
})
