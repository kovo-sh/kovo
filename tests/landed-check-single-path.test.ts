/**
 * QA bug-hunts 77b38ef76 + 4763d4c57: "did this branch land on main?" has ONE decider, scripts/lib/landed-on-main.mts.
 * Outside it, no file under scripts/ may decide a landing privately: an `agents/<stream>` merge-subject parse, a
 * `--merges --ancestry-path` merge-parent scan (both miss fast-forward landings and match reused stream names), or a
 * branch-tip-vs-main ancestry test (`--is-ancestor <tip> <main…>` / `isAncestor(tip, main…)`: a stale tip of a reused
 * stream name is an ancestor of main too). The files that still do are listed in PENDING: shrink-only (a fixed file
 * must leave the list; a new parser fails the test).
 * QA bug-hunt 05f8bdf44: stream names are reused, so every caller binds a freshness anchor. A `git log --grep` merge /
 * landing match counts as a merge-subject parse, and the deleted anchor-free `single-use-branch` freshness variant
 * may not reappear anywhere under scripts/ or tests/.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import test from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const PRIMITIVE = 'scripts/lib/landed-on-main.mts'

type Signature = 'merge-subject' | 'merge-parent-scan' | 'tip-ancestry'

/** Pre-existing merge-commit-only parsers not yet routed through the primitive (shrink-only). */
const PENDING: Readonly<Record<string, readonly Signature[]>> = {
  'scripts/fleet-saturation-check.mts': ['merge-subject'],
  'scripts/lib/coord-backlog-drainer-capacity.mts': ['merge-subject'],
  'scripts/lib/dispatch-branch-changes.mts': ['merge-parent-scan'],
  'scripts/lib/sync-north-star.mts': ['merge-subject'],
}

/** A string / regex naming an `agents/` merge subject, or a read of the shared MERGE_SUBJECT regex. */
const SUBJECT_PARSE = /Merge (?:\(\?:branch '\)\?|branch ')?agents(?:\\\/|\/)|\bMERGE_SUBJECT\b/
/** A `git log --grep` commit-message match for a merge / stream landing (whatever the subject is templated from). */
const GREP_LANDING = /--grep\b.*(?:\bMerge\b|agents\/)/
/** A git ancestry test of a branch tip (first operand) against a main ref / sha (second operand). */
const TIP_ANCESTRY =
  /(?:--is-ancestor['"`]?,?\s*|\bisAncestor\(\s*)['"`]?\$?\{?[\w.]*tip\w*\}?['"`]?,?\s+['"`]?\$?\{?[\w./]*main/i
const COMMENT_LINE = /^\s*(?:\*|\/\/|\/\*|#)/

function landingParseSignatures(text: string): Signature[] {
  const code = text.split('\n').filter(line => !COMMENT_LINE.test(line))
  const out: Signature[] = []
  if (code.some(line => SUBJECT_PARSE.test(line) || GREP_LANDING.test(line)))
    out.push('merge-subject')
  const has = (flag: string) => code.some(line => line.includes(flag))
  if (has('--merges') && has('--ancestry-path')) out.push('merge-parent-scan')
  if (code.some(line => TIP_ANCESTRY.test(line))) out.push('tip-ancestry')
  return out
}

function scriptFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : scriptFiles(path)
    return /\.(?:[cm]?[jt]s|sh)$/.test(entry.name) ? [path] : []
  })
}

test('the landing-parse matcher catches both merge-commit-only signatures (never vacuous)', () => {
  const subject = "const id = /^Merge (?:branch ')?agents\\/([\\w-]+)/.exec(s)?.[1]"
  assert.deepEqual(landingParseSignatures(subject), ['merge-subject'])
  assert.deepEqual(landingParseSignatures("git log --grep='^Merge agents/x'"), ['merge-subject'])
  assert.deepEqual(landingParseSignatures('const id = MERGE_SUBJECT.exec(line)'), ['merge-subject'])
  assert.deepEqual(landingParseSignatures("git(['log', `--grep=^Merge ${branch}`, 'main'])"), [
    'merge-subject',
  ])
  assert.deepEqual(landingParseSignatures("git(['log', '--grep=^merge-gate: PASS ', main])"), [])
  const scan = "git(['rev-list', '--parents',\n '--merges',\n '--ancestry-path', range])"
  assert.deepEqual(landingParseSignatures(scan), ['merge-parent-scan'])
  assert.deepEqual(landingParseSignatures("git(['log', '--first-parent', 'main'])"), [])
  assert.deepEqual(landingParseSignatures(' * a `Merge agents/<id>` subject in a comment'), [])
  assert.deepEqual(landingParseSignatures("git(['merge-base', '--is-ancestor', tip, mainSha])"), [
    'tip-ancestry',
  ])
  assert.deepEqual(landingParseSignatures('git merge-base --is-ancestor "$tip" origin/main'), [
    'tip-ancestry',
  ])
  assert.deepEqual(landingParseSignatures('if (!g.isAncestor(branchTip, main.sha)) continue'), [
    'tip-ancestry',
  ])
  // Ancestry tests that do not judge a branch tip against main stay legal.
  assert.deepEqual(landingParseSignatures("git(['merge-base', '--is-ancestor', baseSha, sha])"), [])
  assert.deepEqual(landingParseSignatures("git(['merge-base', '--is-ancestor', mainSha, tip])"), [])
})

/** Fixture copy of the pre-4763d4c57 wave-ledger `createGitLookup` (its private subject + ancestry landing logic). */
const OLD_WAVE_LEDGER_LOOKUP = String.raw`
export function subjectLandsStream(subject: string, stream: string): boolean {
  for (const head of [${'`'}Merge agents/${'$'}{stream}${'`'}, ${'`'}Merge branch 'agents/${'$'}{stream}'${'`'}])
    if (subject === head || subject.startsWith(${'`'}${'$'}{head} ${'`'})) return true
  return false
}
export function createGitLookup(repo: string, mainRef: string): StreamLookup {
  const viaAncestry = (stream: string): string | null => {
    for (const ref of [${'`'}refs/remotes/origin/agents/${'$'}{stream}${'`'}, ${'`'}refs/heads/agents/${'$'}{stream}${'`'}]) {
      const probe = gateGitProbe(repo, ['rev-parse', '--verify', '--quiet', ${'`'}${'$'}{ref}^{commit}${'`'}])
      if (!probe.ok) continue
      const tip = probe.stdout.trim()
      if (chainIndex.has(tip)) return null
      if (!gateGitProbe(repo, ['merge-base', '--is-ancestor', tip, mainSha]).ok) continue
      for (const sha of gateGitRead(repo, ['rev-list', '--ancestry-path', ${'`'}${'$'}{tip}..${'$'}{mainSha}${'`'}]).split('
')) {}
    }
    return null
  }
  return stream => {
    const merge = chain.find(c => c.merge && subjectLandsStream(c.subject, stream))
    if (merge) return { stream, landed: true, sha: merge.sha, via: 'merge_subject' }
    const sha = viaAncestry(stream)
    return sha ? { stream, landed: true, sha, via: 'ancestry' } : { stream, landed: false }
  }
}
`

test('the widened guard flags the old wave-ledger lookup (subject parse AND tip ancestry)', () => {
  assert.deepEqual(landingParseSignatures(OLD_WAVE_LEDGER_LOOKUP), [
    'merge-subject',
    'tip-ancestry',
  ])
  // Even with the subject parse stripped, the private tip-vs-main ancestry test alone is flagged.
  const ancestryOnly = OLD_WAVE_LEDGER_LOOKUP.split('\n')
    .filter(line => !line.includes('Merge '))
    .join('\n')
  assert.deepEqual(landingParseSignatures(ancestryOnly), ['tip-ancestry'])
})

test('outside the landed-on-main primitive, only the shrink-only PENDING files parse landings from merges', () => {
  const found: Record<string, Signature[]> = {}
  for (const file of scriptFiles(join(ROOT, 'scripts'))) {
    const rel = relative(ROOT, file)
    if (rel === PRIMITIVE) continue
    const sigs = landingParseSignatures(readFileSync(file, 'utf8'))
    if (sigs.length) found[rel] = sigs
  }
  assert.deepEqual(found, PENDING)
})

test('the drainer, orphan lock, wave ledger, queue, waiter and post-land orchestrator judge landings through the primitive', () => {
  for (const rel of [
    'scripts/lib/coord-backlog-drainer.mts',
    'scripts/lib/merge-train-orphan-lock.mts',
    'scripts/wave-ledger.mts',
    'scripts/lib/kovo-dispatch-lease-queue.mts',
    'scripts/lib/kovo-dispatch-wait-merged.mts',
    'scripts/post-land-orchestrator.mts',
  ]) {
    const text = readFileSync(join(ROOT, rel), 'utf8')
    assert.deepEqual(landingParseSignatures(text), [], rel)
    assert.ok(/from '\.\/(?:lib\/)?landed-on-main\.mts'/.test(text), `${rel} imports the primitive`)
    assert.ok(/\blandedOnMain\(/.test(text), `${rel} calls landedOnMain`)
  }
})

/** Built from parts so this guard never matches itself. */
const ANCHOR_FREE = ['single', 'use', 'branch'].join('-')

test('QA 05f8bdf44: the anchor-free freshness variant appears nowhere under scripts/ or tests/', () => {
  const self = relative(ROOT, import.meta.filename)
  const hits = [...scriptFiles(join(ROOT, 'scripts')), ...scriptFiles(join(ROOT, 'tests'))]
    .map(file => relative(ROOT, file))
    .filter(rel => rel !== self && readFileSync(join(ROOT, rel), 'utf8').includes(ANCHOR_FREE))
  assert.deepEqual(hits, [])
  const primitive = readFileSync(join(ROOT, PRIMITIVE), 'utf8')
  assert.match(primitive, /kind: 'exact-tip'/)
  assert.match(primitive, /kind: 'committed-since'/)
})
