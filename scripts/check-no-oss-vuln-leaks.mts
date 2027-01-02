/**
 * No-OSS-vuln-leak guard (public-repo hygiene, permanent, fail closed, <2s). The public repo must never carry the
 * private planning ledger, real-app vulnerability disclosure ids, or the names of audited OSS benchmark targets.
 * Scans every tracked path + working-tree content (minus PSL data and lockfiles) and the
 * message, people and added lines of every commit of `merge-base(--base, HEAD)..HEAD` (of `HEAD` when that is empty) for:
 *
 *   1. `plans` — any tracked or untracked (unignored) path under top-level `plans/`.
 *   2. `upper-bound-spec` — an `upper-bound-*` real-app spec/data file (`.json`/`.yaml`/`.yml`/`.md`/`.txt`).
 *   3. `disclosure-id` — `<x>-vuln-0NN` / `decoy-0NN` case ids and day-zero disclosure markers.
 *   4. `target-token` — a word/slug token whose salted SHA-256 is in `TARGET_TOKENS` (the private benchmark and
 *      audited OSS target names; no plaintext list lives here). camelCase splits first, so `fooBar` never matches the
 *      compact `foobar`. Names that are plain English words are omitted from the public hash set; pass
 *      `--private-targets <file>` (one plaintext name per line, kept outside the repo) to also check them locally
 *      (multi-part names in both their `-`-joined and compact spellings, as in `TARGET_TOKENS`).
 *
 * Every hit fails closed: there is no allowlist or pending-scrub ledger for file content, paths, or commit messages.
 *
 *   node scripts/check-no-oss-vuln-leaks.mts [--base main] [--private-targets <file>]
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  NAME_EXEMPT_PATH,
  type NameMatcher,
  type NameTargets,
  lineFinder,
  nameMatcher,
  readNameList,
  targetsOfTokens,
} from './lib/private-names.mts'
import { COMMIT_MESSAGE, isBinary, publicCommits } from './lib/public-push-commits.mts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

const NAME = 'check-no-oss-vuln-leaks'
/**
 * `[tokenPoly, tokenHash]` of each normalized private target name (`-`-joined parts; multi-part names also as their
 * compact join). Regenerate from the private list with the same two salted hashes; never commit the names.
 */
const TARGET_TOKENS: ReadonlyArray<readonly [number, string]> = [
  [0xfd8ae1e5, '024df613f0909eb4'],
  [0x2bdfc4e1, '029dd2346d93d2c2'],
  [0xa9499957, '0a4cc524e6341ae2'],
  [0xa841e6a6, '0f3dc1ce2909512d'],
  [0x4560708f, '1060068d252691a8'],
  [0xdca4c39d, '116d0a4082c9050c'],
  [0xc6ac108d, '1259b275f371e220'],
  [0x6178d99a, '14a84f9ef65c8381'],
  [0xa0504f1c, '1c853b23bea4823d'],
  [0x5a3c0ef8, '1d1bcf61b8683bc9'],
  [0x42b51eac, '21bb457e9902eedc'],
  [0xd0f44b84, '23722f459b637117'],
  [0xc76566e3, '282c0a837042b84e'],
  [0x327f6155, '2b6f1b1246c6f20c'],
  [0xfe24a923, '2f283b8204b7b374'],
  [0x4064377d, '2f6378d9630a1ed9'],
  [0xdf5def6c, '33dccecb15c7ecab'],
  [0x00af9165, '34680d9b1e1e25f2'],
  [0x8f4b6165, '37010888b551ddbb'],
  [0xad64d45b, '39712b843344a8ef'],
  [0x288c8398, '39f2bb56906f53ce'],
  [0xb530d71b, '3c5538c27b18f1b5'],
  [0x5a3b0c21, '3c55c5ca210dd096'],
  [0x6759d843, '3c589a3b2ff03b55'],
  [0xd3ffc5c0, '4157b5953ec1c9e5'],
  [0x0047d93f, '43d09e5b3d0bc9aa'],
  [0x55c5d75d, '47e8a99d07d2dc54'],
  [0xd1eaa326, '5e414296b699e3ee'],
  [0xf20a7492, '61ccffeec45d6fbf'],
  [0x3fbe2288, '6382e1398503540d'],
  [0x38e28905, '7341ef778f9170f1'],
  [0x23484e1e, '73976d9f26ad3d23'],
  [0x58cd7ce5, '73f378d6820f36f6'],
  [0x3a2b47fb, '77d441ecf4933056'],
  [0xcfe08691, '78083374c19b2111'],
  [0x8ededf2a, '785ff83ffe3be263'],
  [0x29263466, '7ca29e7592da3b83'],
  [0x6e6fcfd9, '845ec711fa72237b'],
  [0xff082c0c, '872f665c390add70'],
  [0xdfce064d, '88a6aadfe9935daa'],
  [0x1cb55edc, '88f6f1fc8bc08f8f'],
  [0xdf2c9daf, '892f32c97ddadc33'],
  [0x4ac91a78, '8b2e2ca44000e5a0'],
  [0x477afb40, '900360b51145977c'],
  [0x8f1a945d, '92f23ef90fa3161d'],
  [0x7a272a94, '964c9f869bdbf4f0'],
  [0x0cf7a98a, '99ed0498b19a254e'],
  [0x52829dd3, '9db5c4790e705df0'],
  [0x6596fdc6, '9e804a11f0467289'],
  [0xf5139413, 'a12c51ea70329348'],
  [0x5fb7eb81, 'a46d9ff22793f6ae'],
  [0xe1a86ce6, 'a95d45442bdee062'],
  [0x3945def1, 'aa52087027a9676d'],
  [0x2a125355, 'aea9d8cff5296ce4'],
  [0xcaa09bcf, 'af4dac6e7d8d2dd3'],
  [0x59165810, 'b5b2f05feebe5c22'],
  [0x43323133, 'bf11cc9c1e9dd784'],
  [0xc5788ce7, 'c2fbfe82bf2f474a'],
  [0xf5f40043, 'c8d30c345cb7be47'],
  [0x21691673, 'c98bee64b4921faf'],
  [0x15a8b5de, 'cc0594aebaeaeac8'],
  [0x895318dc, 'cf986337b6877b26'],
  [0x912a33dd, 'd0ed3e8f08707e46'],
  [0xb32599e0, 'd24c69bc4dc3f00e'],
  [0x09e563ef, 'd6f15f052c04c481'],
  [0x79d280e2, 'da0227f0660d32f2'],
  [0xce2e14df, 'da798123cbbabe32'],
  [0x54db742d, 'dd25fa839eeefd09'],
  [0xf3d5bc05, 'df352483202fbede'],
  [0xd89a6c9f, 'e95f3864790a28b5'],
  [0x50065130, 'eb29c1da2fbc8190'],
  [0x690df4ea, 'f05c01c4587056d1'],
  [0x0ae6d182, 'f14d614e8f20ff0b'],
  [0x00db7861, 'f2cc6cd452b2a595'],
  [0xc27944bd, 'f398076adcffd5d3'],
  [0x3ee50e88, 'f74e7e5fe1e19bf1'],
  [0x3fe00711, 'fb6fd0ead17a601d'],
  [0x9870921b, 'fbb23cf9d6572959'],
]

/** Parts of the longest name of `TARGET_TOKENS`, which the hashes do not tell. */
const TARGET_PARTS = 3

type LeakKind = 'plans' | 'upper-bound-spec' | 'disclosure-id' | 'target-token'
type Hit = {
  readonly kind: LeakKind
  readonly where: string
  readonly line: number
  readonly text: string
}

const UPPER_BOUND_SPEC = /(?:^|\/)upper-bound-[^/]*\.(?:json|ya?ml|md|txt)$/i
const DISCLOSURE_ID = new RegExp(
  ['[a-z0-9]-vuln-0[0-9]+', '\\bdecoy-0[0-9]+', '\\b0-?day\\b', '\\bzero-day\\b'].join('|'),
  'gi',
)

/** What a tracked path alone says: planning ledgers and real-app spec files are never public. */
function pathHits(path: string): Hit[] {
  const hits: Hit[] = []
  if (path === 'plans' || path.startsWith('plans/'))
    hits.push({ kind: 'plans', where: path, line: 0, text: path })
  if (UPPER_BOUND_SPEC.test(path))
    hits.push({ kind: 'upper-bound-spec', where: path, line: 0, text: path })
  return hits
}

function scanBytes(bytes: Uint8Array, where: string, matcher: NameMatcher): Hit[] {
  const hits: Hit[] = []
  const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length).toString('latin1')
  const lineAt = lineFinder(bytes)
  for (const m of text.matchAll(DISCLOSURE_ID))
    hits.push({ kind: 'disclosure-id', where, line: lineAt(m.index), text: m[0] })
  for (const { token, index } of matcher(bytes))
    hits.push({ kind: 'target-token', where, line: lineAt(index), text: token })
  return hits
}

function git(cwd: string, args: readonly string[]): string {
  const r = spawnSync('git', ['-C', cwd, '-c', 'core.quotePath=false', ...args], {
    encoding: 'utf8',
    maxBuffer: 256 << 20,
  })
  if (r.error || r.status !== 0)
    throw new Error(
      `git ${args.join(' ')} exited ${r.status}: ${r.error?.message ?? r.stderr.trim()}`,
    )
  return r.stdout
}

/** Every target token (normalized, `-`-joined) a text carries. */
export type TargetScanner = (text: string) => readonly string[]

function targetsOf(privateTargets: string | undefined): NameTargets {
  const listed =
    privateTargets === undefined ? [] : readNameList(readFileSync(privateTargets, 'utf8'))
  const own = targetsOfTokens(listed.flatMap(n => n.tokens))
  return {
    poly: new Set([...TARGET_TOKENS.map(t => t[0]), ...own.poly]),
    sha: new Set([...TARGET_TOKENS.map(t => t[1]), ...own.sha]),
    parts: Math.max(TARGET_PARTS, own.parts),
  }
}

/** The target-name scanner of this guard for one text (`privateTargets`: the `--private-targets` file). */
export function targetScanner(privateTargets?: string): TargetScanner {
  const matcher = nameMatcher(targetsOf(privateTargets))
  return text => [...new Set(matcher(Buffer.from(text)).map(m => m.token))]
}

type Scan = {
  readonly fileHits: Hit[]
  /** One printable line per hit in a commit of the branch. */
  readonly commitHits: string[]
  readonly files: number
}

function scanRepo(root: string, base: string, matcher: NameMatcher): Scan {
  const fileHits: Hit[] = []
  let files = 0
  for (const entry of git(root, ['ls-files', '-s', '-z']).split('\0')) {
    if (!entry) continue
    const tab = entry.indexOf('\t')
    const mode = entry.slice(0, 6)
    const path = entry.slice(tab + 1)
    fileHits.push(...pathHits(path))
    if (NAME_EXEMPT_PATH.some(re => re.test(path))) continue
    fileHits.push(...scanBytes(Buffer.from(path), path, matcher).map(h => ({ ...h, line: 0 })))
    if (mode === '120000' || mode === '160000') continue
    let buf: Buffer
    try {
      buf = readFileSync(resolve(root, path))
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue // deleted in the working tree: nothing to leak
      throw err
    }
    files++
    if (isBinary(buf)) continue
    fileHits.push(...scanBytes(buf, path, matcher))
  }
  // Planning ledgers are never public: an untracked (unignored) `plans/` file fails as hard as a tracked one.
  for (const path of git(root, [
    'ls-files',
    '--others',
    '--exclude-standard',
    '-z',
    '--',
    'plans/',
  ]).split('\0'))
    if (path) fileHits.push({ kind: 'plans', where: path, line: 0, text: path })
  const fork = git(root, ['merge-base', base, 'HEAD']).trim()
  const atTip = new Set(fileHits.map(h => `${h.kind}\t${h.where}\t${h.text}`))
  const range = [...publicCommits(root, [fork], 'HEAD')]
  const commitHits: string[] = []
  // HEAD itself when the range is empty.
  for (const c of range.length ? range : publicCommits(root, [], 'HEAD^!')) {
    const at = `commit ${c.sha.slice(0, 12)}`
    for (const { place, text } of c.texts)
      for (const h of scanBytes(Buffer.from(text), at, matcher)) {
        const where = place === COMMIT_MESSAGE ? 'message' : 'author and committer'
        commitHits.push(`${at} ${where} line ${h.line}: ${h.kind} ${h.text}`)
      }
    // A later commit that deletes it does not unpublish it; what is still there is reported as a file hit.
    for (const f of c.files) {
      const hits = f.created ? pathHits(f.path) : []
      if (!NAME_EXEMPT_PATH.some(re => re.test(f.path))) {
        if (f.created)
          hits.push(
            ...scanBytes(Buffer.from(f.path), f.path, matcher).map(h => ({ ...h, line: 0 })),
          )
        if (!isBinary(f.content))
          for (const h of scanBytes(f.added, f.path, matcher))
            hits.push({ ...h, line: f.lines[h.line - 1]! })
      }
      for (const h of hits)
        if (!atTip.has(`${h.kind}\t${h.where}\t${h.text}`))
          commitHits.push(`${at} added ${h.where}:${h.line}: ${h.kind} ${h.text}`)
    }
  }
  return { fileHits, commitHits, files }
}

/** Content verdict per (path, kind): any disclosure-id or target-token hit in a tracked path fails. */
function contentFailures(fileHits: readonly Hit[]): string[] {
  const counts = new Map<string, number>()
  for (const h of fileHits)
    if (h.kind === 'disclosure-id' || h.kind === 'target-token') {
      const key = `${h.where}\t${h.kind}`
      counts.set(key, (counts.get(key) ?? 0) + 1)
    }
  return [...counts]
    .map(([key, n]) => {
      const [path, kind] = key.split('\t')
      return `${path}: ${n} ${kind} hit(s)`
    })
    .sort()
}

export function main(args: string[] = process.argv.slice(2), ctx?: StaticCheckContext): number {
  let values: { base: string; 'private-targets'?: string }
  try {
    const options = {
      base: { type: 'string', default: 'main' },
      'private-targets': { type: 'string' },
    } as const
    values = parseArgs({ args, options }).values
  } catch (err) {
    console.error(`${NAME}: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  const started = performance.now()
  let scan: Scan
  try {
    const targets = targetsOf(values['private-targets'])
    const root = git(ctx ? resolve(ctx.tree.root) : process.cwd(), [
      'rev-parse',
      '--show-toplevel',
    ]).trim()
    scan = scanRepo(root, values.base, nameMatcher(targets))
  } catch (err) {
    console.error(
      `${NAME}: ERROR (fail closed): ${err instanceof Error ? err.message : String(err)}`,
    )
    return 1
  }
  const structural = scan.fileHits.filter(h => h.kind === 'plans' || h.kind === 'upper-bound-spec')
  const content = contentFailures(scan.fileHits)
  const ms = Math.round(performance.now() - started)
  if (structural.length + content.length + scan.commitHits.length === 0) {
    console.log(`${NAME}: OK (${scan.files} files, ${values.base}...HEAD commits, ${ms}ms)`)
    return 0
  }
  console.error(
    `${NAME}: FAIL — public repo hygiene: no plans/, upper-bound-* specs, vuln/decoy case ids, or audited OSS ` +
      `target names (that material lives only in the private repo; use synthetic names such as app-a, app-b)`,
  )
  for (const h of structural) console.error(`  FAIL ${h.kind} ${h.where}`)
  for (const f of content) {
    console.error(`  FAIL ${f}`)
    const [path] = f.split(':')
    for (const h of scan.fileHits)
      if (h.where === path && (h.kind === 'disclosure-id' || h.kind === 'target-token'))
        console.error(`    ${h.where}:${h.line} ${h.kind} ${h.text}`)
  }
  for (const hit of scan.commitHits) console.error(`  FAIL ${hit}`)
  return 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
