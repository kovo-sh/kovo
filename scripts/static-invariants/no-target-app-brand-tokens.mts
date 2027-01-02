/**
 * No benchmark-target brand word appears in executable `src/server/**` code: a kernel or harness rule that names a target
 * app is overfitted to it. Identifiers and string / template / regex literals are scanned; comments never count.
 *
 * Brands are matched as whole camelCase / snake / kebab / dot words by SHA-256 digest, so this public file never spells
 * one. `supabase` is also an auth-provider platform: its generic integration files hold a shrink-only occurrence ceiling.
 */
import { hash } from 'node:crypto'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOT = 'src/server'
const PLATFORM = 'supabase'
const digestOf = (word: string): string => hash('sha256', word, 'hex').slice(0, 16)
/** First 16 hex digits of each brand word's SHA-256. */
const WORD_DIGESTS: ReadonlySet<string> = new Set([
  '066034ee21704983',
  'f1c5f653c6185943',
  '7c2c4df740f720b0',
  'ececf65b0e10bfa3',
  digestOf(PLATFORM),
])
/** Two-word brands, digested as `a.b`. */
const BIGRAM_DIGESTS: ReadonlySet<string> = new Set(['b1ac2dfbb02120c4'])
/** Shrink-only occurrences of the platform word per generic integration file. */
const PLATFORM_CEILINGS: Readonly<Record<string, number>> = {
  'src/server/public-suffix-list.ts': 5,
}

const LOWER_UPPER = /([a-z0-9])([A-Z])/g
const ACRONYM_WORD = /([A-Z]+)([A-Z][a-z])/g
const NON_WORD = /[^a-z0-9]+/
const wordsOf = (text: string): string[] =>
  text
    .replace(LOWER_UPPER, '$1 $2')
    .replace(ACRONYM_WORD, '$1 $2')
    .toLowerCase()
    .split(NON_WORD)
    .filter(Boolean)

interface SeenWord {
  readonly brand: boolean
  /** Words seen right after this one -> the two form a brand. */
  readonly next: Map<string, boolean>
}

/** Digests memoized per word and per adjacent pair: the same identifiers repeat across the whole tree. */
function brandMatcher(): (text: string) => string[] {
  const memo = new Map<string, SeenWord>()
  return text => {
    const hits: string[] = []
    let prev: { readonly word: string; readonly seen: SeenWord } | null = null
    for (const word of wordsOf(text)) {
      let seen = memo.get(word)
      if (seen === undefined)
        memo.set(word, (seen = { brand: WORD_DIGESTS.has(digestOf(word)), next: new Map() }))
      if (seen.brand) hits.push(word)
      if (prev !== null) {
        let pair = prev.seen.next.get(word)
        if (pair === undefined)
          prev.seen.next.set(word, (pair = BIGRAM_DIGESTS.has(digestOf(`${prev.word}.${word}`))))
        if (pair) hits.push(`${prev.word}.${word}`)
      }
      prev = { word, seen }
    }
    return hits
  }
}

/** Source text of every identifier and string / template / regex literal (comments are no AST node). */
function executableTexts(sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isIdentifier(n) ||
      ts.isPrivateIdentifier(n) ||
      ts.isStringLiteralLike(n) ||
      ts.isTemplateHead(n) ||
      ts.isTemplateMiddleOrTemplateTail(n) ||
      ts.isRegularExpressionLiteral(n)
    )
      out.push(n.getText(sf))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const brandsIn = brandMatcher()
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts') || rel.endsWith('.d.ts') || rel.endsWith('.test.ts')) continue
    const ceiling = PLATFORM_CEILINGS[rel] ?? 0
    // Every token's words are words of the whole text: a file whose text names no brand is never parsed.
    const hits = ctx.scan(import.meta.url, 'brands', rel, (_rel, text, sf) =>
      brandsIn(text).length > 0 ? executableTexts(sf()).flatMap(brandsIn) : [],
    )
    const platform = hits.filter(h => h === PLATFORM).length
    for (const brand of new Set(hits.filter(h => h !== PLATFORM)))
      out.push(`${rel}: executable code names the target-app brand '${brand}'`)
    if (platform > ceiling)
      out.push(`${rel}: '${PLATFORM}' x${platform} in executable code (ceiling ${ceiling})`)
    else if (platform < ceiling)
      out.push(`${rel}: '${PLATFORM}' shrank to x${platform}: lower its PLATFORM_CEILINGS entry`)
  }
  for (const rel of Object.keys(PLATFORM_CEILINGS))
    if (!ctx.exists(rel)) out.push(`${rel} is gone: drop its PLATFORM_CEILINGS entry`)
  return out
}

const CLEAN = {
  'src/server/public-suffix-list.ts': `export const SUFFIXES = [${"'supabase.co', ".repeat(5)}]\n`,
  'src/server/ok.ts':
    '// supabase is named in a comment only\nexport const resolveSupabaselike = `supabases${1}`\n',
}

export const invariant: RepoInvariant = {
  id: 'no-target-app-brand-tokens',
  description: 'executable src/server code never names a benchmark-target app (comments excluded)',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'src/server/bad.ts': 'export const isSupabaseApp = (h: string) => /my-supabase/.test(h)\n',
    },
  },
}
