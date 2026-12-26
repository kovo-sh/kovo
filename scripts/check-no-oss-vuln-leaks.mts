/**
 * No-OSS-vuln-leak guard (public-repo hygiene, permanent, fail closed, <2s). The public repo must never carry the
 * private planning ledger, real-app vulnerability disclosure ids, or the names of audited OSS benchmark targets.
 * Scans every tracked path + working-tree content (minus PSL data and lockfiles) and the
 * commit messages of `merge-base(--base, HEAD)..HEAD` plus `HEAD` itself for:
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
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

const NAME = 'check-no-oss-vuln-leaks'
/** Public, fixed salt: the hashes only hide the target list from casual reading, not from a dictionary probe. */
const SALT = 'kovo-oss-leak-guard-v1:'
/** Rolling-hash slots in the scanner (g1/g2/g3): a target token spans at most this many `-`-joined parts. */
const CHAIN_SLOTS = 3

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

type LeakKind = 'plans' | 'upper-bound-spec' | 'disclosure-id' | 'target-token'
type Hit = {
  readonly kind: LeakKind
  readonly where: string
  readonly line: number
  readonly text: string
}

const EXEMPT_PATH = [
  /(?:^|\/)public-suffix-list\.ts$/,
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|uv\.lock|poetry\.lock)$/,
  /(?:^|\/)(?:Gemfile\.lock|composer\.lock|Cargo\.lock|go\.sum|mix\.lock|Pipfile\.lock)$/,
]
const UPPER_BOUND_SPEC = /(?:^|\/)upper-bound-[^/]*\.(?:json|ya?ml|md|txt)$/i
const DISCLOSURE_ID = new RegExp(
  ['[a-z0-9]-vuln-0[0-9]+', '\\bdecoy-0[0-9]+', '\\b0-?day\\b', '\\bzero-day\\b'].join('|'),
  'gi',
)
const BINARY_PROBE_BYTES = 8000

/** Salted SHA-256 (first 16 hex chars): the authoritative target-token test. */
function tokenHash(token: string): string {
  return createHash('sha256')
    .update(SALT + token)
    .digest('hex')
    .slice(0, 16)
}

/**
 * Polynomial rolling hash mod 2^32 of a lowercased token: a cheap prefilter in front of `tokenHash`. It composes, so
 * the scanner derives an n-gram's value from its parts: `poly(a + '-' + b) = (poly(a) * B + '-') * B^len(b) + poly(b)`.
 */
const POLY_BASE = 0x01000193
const DASH = 45
const lower = (c: number): number => (c >= 65 && c <= 90 ? c + 32 : c)
function tokenPoly(token: string): number {
  let h = 0
  for (let i = 0; i < token.length; i++)
    h = (Math.imul(h, POLY_BASE) + lower(token.charCodeAt(i))) >>> 0
  return h
}

/** Normalized name: ASCII alnum runs, split again at each lower/digit-to-upper camelCase step, lowercased, `-`-joined. */
function normalizeName(name: string): string {
  return name
    .split(/[^A-Za-z0-9]+/)
    .flatMap(run => run.split(/(?<=[a-z0-9])(?=[A-Z])/))
    .filter(Boolean)
    .join('-')
    .toLowerCase()
}

/** Char class: 0 other, 1 lowercase/digit, 2 uppercase, 3 `-`/`_`/`.` joint. */
const CHAR_CLASS = new Uint8Array(128)
for (let c = 0; c < 128; c++)
  CHAR_CLASS[c] =
    (c >= 97 && c <= 122) || (c >= 48 && c <= 57)
      ? 1
      : c >= 65 && c <= 90
        ? 2
        : c === 45 || c === 95 || c === 46
          ? 3
          : 0
const PREFILTER_BITS = 16

type Targets = { readonly poly: ReadonlySet<number>; readonly sha: ReadonlySet<string> }
/** Every target token in a byte buffer, with its byte offset. */
type TargetMatcher = (
  bytes: Uint8Array,
) => Array<{ readonly token: string; readonly index: number }>

/**
 * Word parts are maximal ASCII alnum runs, split again at each lower/digit-to-upper camelCase step (`doneTick` is
 * `done` + `tick`; `GHub` stays whole). Consecutive parts chain across one `-`/`_`/`.` joint or a camelCase step; every
 * chain n-gram of up to CHAIN_SLOTS (3) parts, `-`-joined and lowercased, is a candidate token. One closure-free
 * pass over raw bytes (non-ASCII bytes are separators); a candidate allocates only after the prefilter bitmap and the
 * poly set both hit, and `tokenHash` confirms it.
 */
function targetMatcher(targets: Targets): TargetMatcher {
  const bitmap = new Uint8Array(1 << (PREFILTER_BITS - 3))
  const mask = (1 << PREFILTER_BITS) - 1
  for (const h of targets.poly) bitmap[(h & mask) >>> 3]! |= 1 << (h & 7)
  const confirm = (
    bytes: Uint8Array,
    start: number,
    end: number,
    out: Array<{ token: string; index: number }>,
  ) => {
    const token = normalizeName(
      Buffer.from(bytes.buffer, bytes.byteOffset + start, end - start).toString('latin1'),
    )
    if (targets.sha.has(tokenHash(token))) out.push({ token, index: start })
  }
  return bytes => {
    const out: Array<{ token: string; index: number }> = []
    // g1/g2/g3: poly of the last 1/2/3 chained parts, s1/s2/s3 their starts; ph/pp/ps: the open part's poly, B^len, start.
    let chain = 0
    let g1 = 0
    let g2 = 0
    let g3 = 0
    let s1 = 0
    let s2 = 0
    let s3 = 0
    let ph = 0
    let pp = 1
    let ps = -1
    const n = bytes.length
    for (let i = 0; i <= n; i++) {
      const c = i < n ? bytes[i]! : 0
      const cls = c < 128 ? CHAR_CLASS[c]! : 0
      const alnum = cls === 1 || cls === 2
      const camel = alnum && ps !== -1 && cls === 2 && CHAR_CLASS[bytes[i - 1]!] === 1
      if (ps !== -1 && (!alnum || camel)) {
        // Close the open part [ps, i) and test the 1/2/3-part n-grams ending here.
        if (chain >= 2) g3 = (Math.imul((Math.imul(g2, POLY_BASE) + DASH) >>> 0, pp) + ph) >>> 0
        if (chain >= 1) g2 = (Math.imul((Math.imul(g1, POLY_BASE) + DASH) >>> 0, pp) + ph) >>> 0
        g1 = ph
        s3 = s2
        s2 = s1
        s1 = ps
        if (chain < CHAIN_SLOTS) chain++
        if ((bitmap[(g1 & mask) >>> 3]! & (1 << (g1 & 7))) !== 0 && targets.poly.has(g1))
          confirm(bytes, s1, i, out)
        if (
          chain >= 2 &&
          (bitmap[(g2 & mask) >>> 3]! & (1 << (g2 & 7))) !== 0 &&
          targets.poly.has(g2)
        )
          confirm(bytes, s2, i, out)
        if (
          chain >= 3 &&
          (bitmap[(g3 & mask) >>> 3]! & (1 << (g3 & 7))) !== 0 &&
          targets.poly.has(g3)
        )
          confirm(bytes, s3, i, out)
        ps = -1
        // Only a single `-`/`_`/`.` joint followed by alnum (or a camelCase step) keeps the chain.
        if (!camel) {
          const next = i + 1 < n ? bytes[i + 1]! : 0
          if (!(cls === 3 && next < 128 && CHAR_CLASS[next]! !== 0 && CHAR_CLASS[next]! !== 3))
            chain = 0
        }
      } else if (!alnum) chain = 0
      if (alnum) {
        if (ps === -1) {
          ps = i
          ph = 0
          pp = 1
        }
        ph = (Math.imul(ph, POLY_BASE) + (cls === 2 ? c + 32 : c)) >>> 0
        pp = Math.imul(pp, POLY_BASE) >>> 0
      }
    }
    return out
  }
}

/** 1-based line of byte `index`. */
function lineAt(bytes: Uint8Array, index: number): number {
  let line = 1
  for (let i = bytes.indexOf(10); i !== -1 && i < index; i = bytes.indexOf(10, i + 1)) line++
  return line
}

function scanBytes(bytes: Uint8Array, where: string, matcher: TargetMatcher): Hit[] {
  const hits: Hit[] = []
  const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length).toString('latin1')
  for (const m of text.matchAll(DISCLOSURE_ID))
    hits.push({ kind: 'disclosure-id', where, line: lineAt(bytes, m.index), text: m[0] })
  for (const { token, index } of matcher(bytes))
    hits.push({ kind: 'target-token', where, line: lineAt(bytes, index), text: token })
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

function targetsOf(privateTargets: string | undefined): Targets {
  const poly = new Set(TARGET_TOKENS.map(t => t[0]))
  const sha = new Set(TARGET_TOKENS.map(t => t[1]))
  if (privateTargets !== undefined)
    for (const name of readPrivateTargets(privateTargets))
      (poly.add(tokenPoly(name)), sha.add(tokenHash(name)))
  return { poly, sha }
}

/** The target-name scanner of this guard for one text (`privateTargets`: the `--private-targets` file). */
export function targetScanner(privateTargets?: string): TargetScanner {
  const matcher = targetMatcher(targetsOf(privateTargets))
  return text => [...new Set(matcher(Buffer.from(text)).map(m => m.token))]
}

/** Plaintext private names as tokens, under the `TARGET_TOKENS` contract: `-`-joined parts plus, when multi-part, the compact join. */
function readPrivateTargets(file: string): string[] {
  return readFileSync(file, 'utf8')
    .split('\n')
    .map(l => l.trim())
    .filter(l => l !== '' && !l.startsWith('#'))
    .map(normalizeName)
    .filter(Boolean)
    .flatMap(name => (name.includes('-') ? [name, name.replaceAll('-', '')] : [name]))
}

type Scan = {
  readonly fileHits: Hit[]
  readonly commitHits: Hit[]
  readonly files: number
}

function scanRepo(root: string, base: string, matcher: TargetMatcher): Scan {
  const fileHits: Hit[] = []
  let files = 0
  for (const entry of git(root, ['ls-files', '-s', '-z']).split('\0')) {
    if (!entry) continue
    const tab = entry.indexOf('\t')
    const mode = entry.slice(0, 6)
    const path = entry.slice(tab + 1)
    if (path === 'plans' || path.startsWith('plans/'))
      fileHits.push({ kind: 'plans', where: path, line: 0, text: path })
    if (UPPER_BOUND_SPEC.test(path))
      fileHits.push({ kind: 'upper-bound-spec', where: path, line: 0, text: path })
    if (EXEMPT_PATH.some(re => re.test(path))) continue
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
    if (buf.subarray(0, BINARY_PROBE_BYTES).includes(0)) continue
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
  // ONE `git log` for every message in fork..HEAD (records `<sha>\0<body>\0`); HEAD itself when the range is empty.
  const fmt = ['-z', '--format=%H%x00%B']
  const logged =
    git(root, ['log', ...fmt, `${fork}..HEAD`]) || git(root, ['log', '-1', ...fmt, 'HEAD'])
  const parts = logged.split('\0')
  const commitHits: Hit[] = []
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const sha = parts[i]!
    if (!/^[0-9a-f]{40,64}$/.test(sha))
      throw new Error(`unparsable git log record near ${JSON.stringify(sha.slice(0, 40))}`)
    commitHits.push(...scanBytes(Buffer.from(parts[i + 1]!), `commit ${sha.slice(0, 12)}`, matcher))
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
    scan = scanRepo(root, values.base, targetMatcher(targets))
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
    console.log(`${NAME}: OK (${scan.files} files, ${values.base}...HEAD commit messages, ${ms}ms)`)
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
  for (const h of scan.commitHits)
    console.error(`  FAIL ${h.where} message line ${h.line}: ${h.kind} ${h.text}`)
  return 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
