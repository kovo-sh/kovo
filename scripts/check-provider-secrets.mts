/**
 * Provider secret-shape gate: fail a landing range whose ADDED lines carry a credential shape that GitHub push
 * protection rejects (Stripe live keys, GitHub tokens, AWS access key ids, Slack tokens, PEM private keys), so a
 * fake literal bounces at the worker gate / pre-enqueue check instead of wedging `merge-batch-publish` pushes.
 *
 * A shape is a provider prefix plus a body length class over one character alphabet (never an English
 * wordlist). Fixtures build such strings at runtime (`'sk_' + 'live_' + body`), which this scan never sees as
 * one literal. Findings name `file:line` and the provider only: the matched value is never printed.
 *
 *   node scripts/check-provider-secrets.mts [--base <ref>] [--head <ref>]
 *
 * Scans `merge-base(base, head)..head` (default `main..HEAD`): the branch's own added lines. Exit 0 clean,
 * 1 finding or unreadable range (fail closed), 2 usage.
 */

import { spawnSync } from 'node:child_process'
import { parseArgs } from 'node:util'

/** worker-gate.sh static phase label (`static: <label>`); the pre-enqueue check renders the same phase. */
export const PROVIDER_SECRET_LABEL = 'provider secret shapes (GitHub push protection)'

type BodyClass = 'alnum' | 'upperAlnum' | 'word' | 'slack' | 'base64'
const BODY_CHAR: Record<BodyClass, RegExp> = {
  alnum: /^[A-Za-z0-9]$/,
  upperAlnum: /^[A-Z0-9]$/,
  word: /^[A-Za-z0-9_]$/,
  slack: /^[A-Za-z0-9-]$/,
  base64: /^[A-Za-z0-9+/=]$/,
}
/** A token-boundary char before a prefix: anything that could not continue an identifier / token. */
const TOKEN_CHAR = /^[A-Za-z0-9_]$/

interface SecretShape {
  provider: string
  prefixes: readonly string[]
  body: BodyClass
  /** Inclusive body length class; `max: null` = open-ended (a longer run is still the same shape). */
  min: number
  max: number | null
}

/** One row per push-protected provider shape. */
const SECRET_SHAPES: readonly SecretShape[] = [
  {
    provider: 'stripe-live-key',
    prefixes: ['sk_live_', 'rk_live_'],
    body: 'alnum',
    min: 24,
    max: null,
  },
  {
    provider: 'github-token',
    prefixes: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'],
    body: 'alnum',
    min: 36,
    max: 36,
  },
  {
    provider: 'github-fine-grained-pat',
    prefixes: ['github_pat_'],
    body: 'word',
    min: 82,
    max: 82,
  },
  {
    provider: 'aws-access-key-id',
    prefixes: ['AKIA', 'ASIA'],
    body: 'upperAlnum',
    min: 16,
    max: 16,
  },
  {
    provider: 'slack-token',
    prefixes: ['xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxs-', 'xoxe-'],
    body: 'slack',
    min: 20,
    max: null,
  },
]
/** PEM private-key armor: a header line followed by a base64 body line of at least this length. */
const PEM_HEAD = '-----BEGIN '
const PEM_TAIL = 'PRIVATE KEY-----'
const PEM_BODY_MIN = 40

export interface ProviderSecretFinding {
  file: string
  line: number
  provider: string
}
interface AddedLine {
  file: string
  line: number
  text: string
}

function bodyRun(text: string, from: number, body: BodyClass): number {
  let end = from
  while (end < text.length && BODY_CHAR[body].test(text[end]!)) end++
  return end - from
}

function lineProviders(text: string): string[] {
  const hits = SECRET_SHAPES.filter(shape =>
    shape.prefixes.some(prefix => {
      for (let at = text.indexOf(prefix); at >= 0; at = text.indexOf(prefix, at + 1)) {
        if (at > 0 && TOKEN_CHAR.test(text[at - 1]!)) continue
        const run = bodyRun(text, at + prefix.length, shape.body)
        if (run >= shape.min && (shape.max === null || run <= shape.max)) return true
      }
      return false
    }),
  )
  return hits.map(shape => shape.provider)
}

const isPemHeader = (text: string): boolean => {
  const at = text.indexOf(PEM_HEAD)
  return at >= 0 && text.indexOf(PEM_TAIL, at + PEM_HEAD.length) >= 0
}

/** Provider findings over the added lines (a PEM header counts only with a key body on the next added line). */
function scanAddedLines(lines: readonly AddedLine[]): ProviderSecretFinding[] {
  return lines.flatMap((added, i) => {
    const providers = lineProviders(added.text)
    const next = lines[i + 1]
    const pemBody =
      next?.file === added.file &&
      next.line === added.line + 1 &&
      bodyRun(next.text.trim(), 0, 'base64') >= PEM_BODY_MIN
    if (isPemHeader(added.text) && pemBody) providers.push('pem-private-key')
    return providers.map(provider => ({ file: added.file, line: added.line, provider }))
  })
}

/** Added lines (new-file line numbers) of a `git diff -U0` patch. */
function addedLines(patch: string): AddedLine[] {
  const out: AddedLine[] = []
  let file: string | null = null
  let line = 0
  // `+++ <path>` is a header only between `diff --git` and the first hunk (an added `++ x` line is not).
  let inHeader = false
  for (const row of patch.split('\n')) {
    if (row.startsWith('diff --git ')) {
      inHeader = true
      file = null
    } else if (inHeader && row.startsWith('+++ ')) {
      const path = row.slice(4)
      file = path === '/dev/null' ? null : path.startsWith('b/') ? path.slice(2) : path
    } else if (row.startsWith('@@ ')) {
      inHeader = false
      const plus = row.indexOf(' +')
      line = Number.parseInt(row.slice(plus + 2), 10)
    } else if (!inHeader && file !== null && row.startsWith('+')) {
      out.push({ file, line, text: row.slice(1) })
      line++
    }
  }
  return out
}

const git = (cwd: string, args: string[]): { code: number; stdout: string } => {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 256 << 20 })
  return { code: r.status ?? 1, stdout: r.stdout ?? '' }
}

/** Findings over the added lines of `merge-base(base, head)..head`; throws when the range is unreadable. */
export function providerSecretFindings({
  cwd,
  base,
  head,
}: {
  cwd: string
  base: string
  head: string
}): ProviderSecretFinding[] {
  const fork = git(cwd, ['merge-base', base, head])
  if (fork.code !== 0) throw new Error(`no merge-base of ${base} and ${head}`)
  const diffArgs = ['-c', 'core.quotePath=false', 'diff', '-U0', '--no-color', '--no-ext-diff']
  const diff = git(cwd, [...diffArgs, '--no-renames', fork.stdout.trim(), head])
  if (diff.code !== 0) throw new Error(`cannot diff ${head} against ${base}`)
  return scanAddedLines(addedLines(diff.stdout))
}

/** `file:line provider=<id>`: the value itself is never rendered. */
export const formatProviderSecretFinding = (f: ProviderSecretFinding): string =>
  `${f.file}:${f.line} provider=${f.provider}`

const HINT =
  'build provider-shaped fixtures at runtime (e.g. concatenate the prefix and body) so no literal lands'

export function main(argv: string[] = process.argv.slice(2)): number {
  let values: { base: string; head: string }
  try {
    const opts = {
      base: { type: 'string', default: 'main' },
      head: { type: 'string', default: 'HEAD' },
    } as const
    values = parseArgs({ args: argv, options: opts }).values
  } catch (err) {
    console.error(`check-provider-secrets: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  let findings: ProviderSecretFinding[]
  try {
    findings = providerSecretFindings({ cwd: process.cwd(), ...values })
  } catch (err) {
    console.error(
      `check-provider-secrets: ERROR: ${err instanceof Error ? err.message : String(err)}`,
    )
    return 1
  }
  if (findings.length === 0) {
    console.log(`check-provider-secrets: OK (${values.base}...${values.head})`)
    return 0
  }
  console.error(`check-provider-secrets: FAIL ${findings.length} provider secret shape(s); ${HINT}`)
  for (const f of findings) console.error(`  FAIL ${formatProviderSecretFinding(f)}`)
  return 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
