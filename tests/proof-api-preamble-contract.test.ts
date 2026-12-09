/**
 * Proof-script API preamble contract (Shift-Left Audit L5 #4, `LLM-FIRST-LIVE-DISCOVERY: a`).
 *
 * The engine-neutral Script API core (`CODING_SWARM_PROOF_API_PREAMBLE`) must never drift from the host sandbox:
 * every skeleton block compiles through the real sandbox compiler (`compileProveScript`), the advertised mint kinds
 * and boolean styles equal the host catalog sets, the core names no verdict tool, and it carries the no-module-syntax
 * and source-to-live discovery guidance. Hermetic, `$0`, well under 5s.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import {
  CODING_SWARM_PROOF_API_PREAMBLE as CORE,
  codingSwarmProofApiPreamble,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { compileProveScript } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  ALLOWED_BOOLEAN_STYLES,
  ALLOWED_MINT_KINDS,
} from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'

/** Skeleton code blocks: the 2-space-indented code lines under each `Skeleton <X> - ...:` header. */
function skeletonBlocks(text: string): Map<string, string> {
  const out = new Map<string, string>()
  let current: string[] | null = null
  for (const line of text.split('\n')) {
    const header = /^Skeleton (\w+) - /.exec(line)
    if (header) {
      current = []
      out.set(header[1]!, '')
      continue
    }
    if (current === null) continue
    if (!line.startsWith('  ')) {
      current = null
      continue
    }
    const code = line.trim()
    if (code.startsWith('(')) continue // prose variant note, not code
    current.push(code)
    out.set([...out.keys()].at(-1)!, current.join('\n'))
  }
  return out
}

/** Upper-case placeholders (`OWNER`, `ITEM_PATH`, ...) bound as string constants ahead of the skeleton body. */
function withPlaceholders(body: string): string {
  const placeholders = new Set(body.match(/\b[A-Z][A-Z_]*\b/g) ?? [])
  const decls = [...placeholders].map(p => `const ${p} = '${p.toLowerCase()}'`)
  return [...decls, body].join('\n')
}

/** The `- kovo.mint(kind, opts?)` API paragraph (up to the next `- ` bullet). */
function mintParagraph(text: string): string {
  const start = text.indexOf('- kovo.mint(kind, opts?)')
  assert.ok(start >= 0, 'mint API line present')
  const end = text.indexOf('\n- ', start + 1)
  return text.slice(start, end === -1 ? undefined : end)
}

const quoted = (s: string): string[] => [...s.matchAll(/'([A-Za-z_]+)'/g)].map(m => m[1]!)

describe('proof API preamble contract: Script API core matches the host sandbox', () => {
  test('every skeleton block compiles through the real sandbox compiler', () => {
    const blocks = skeletonBlocks(CORE)
    assert.deepEqual([...blocks.keys()], ['A', 'B', 'C', 'D'])
    for (const [id, body] of blocks) {
      assert.ok(body.includes('kovo.'), `skeleton ${id} calls the kovo API`)
      assert.doesNotThrow(
        () => compileProveScript(withPlaceholders(body), `skeleton-${id}.js`, false),
        id,
      )
    }
  })

  test('top-level module syntax fails to compile in the sandbox (why the core forbids it)', () => {
    assert.throws(
      () => compileProveScript("import x from 'node:fs'\nreturn x", 'imp.js', false),
      SyntaxError,
    )
    assert.throws(() => compileProveScript('export const x = 1', 'exp.js', false), SyntaxError)
  })

  test('advertised mint kinds and boolean styles equal the host catalog sets', () => {
    const para = mintParagraph(CORE)
    const styleMatch = /style: ((?:'[a-z_]+'\|?)+)/.exec(para)
    assert.ok(styleMatch, 'boolean style list present')
    const styles = quoted(styleMatch[1]!)
    assert.deepEqual(new Set(styles), new Set(ALLOWED_BOOLEAN_STYLES))
    const kinds = quoted(para.replace(styleMatch[0], ''))
    assert.deepEqual(new Set(kinds), new Set(ALLOWED_MINT_KINDS))
  })

  test('core carries the no-import/require and source-to-live discovery guidance (no Next.js nouns)', () => {
    assert.match(CORE, /BODY of an async function with kovo as a global/)
    assert.match(CORE, /NEVER write\s+top-level import \/ export statements or require\(\)/)
    assert.match(CORE, /every live HTTP request goes through kovo\.http \/ kovo\.get/)
    assert.match(CORE, /Source-to-live discovery/)
    assert.match(CORE, /advisory surface index/)
    assert.match(CORE, /read a live API collection as a\s+credentialed persona/)
    assert.match(CORE, /<script src> bundles/)
    assert.doesNotMatch(CORE, /Server Action|lazy chunks/)
    // The no-curl rule lives once, in the bash tool schema (tool-surface.ts), never repeated in the Script API.
    assert.doesNotMatch(CORE, /curl|wget/)
  })

  test('live-read discovery: the core points at explore rounds, the bash channel at kovo.get explore reads', () => {
    assert.equal(/resolve them yourself in a script/.test(CORE), false)
    assert.match(CORE, /resolve them with live reads in an explore round/)
    assert.match(
      codingSwarmProofApiPreamble('bash'),
      /Resolve missing live ids with kovo\.get reads in an explore/,
    )
  })

  test('core is engine-neutral: it names no verdict tool or shell command', () => {
    for (const name of [
      'kovo-run',
      'kovo-board',
      'run_proof_script',
      'prove_kernel',
      'http_request',
    ]) {
      assert.equal(CORE.includes(name), false, name)
    }
    assert.equal(/(?<![\w-])prove(?![\w-])/.test(CORE), false, 'bare prove tool name')
  })

  test('the one preamble is the core plus the kovo-run verdict channel', () => {
    const full = codingSwarmProofApiPreamble('bash')
    assert.ok(full.startsWith(`${CORE}\n`))
    assert.match(full, /kovo-run --prove <oracle> --mode <mode>/)
    assert.doesNotMatch(full, /run_proof_script|prove_kernel|http_request|Briefing channel/)
  })
})
