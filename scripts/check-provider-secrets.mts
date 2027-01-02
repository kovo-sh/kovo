/**
 * Provider secret-shape gate: fail a landing range whose ADDED lines carry a credential shape that GitHub push
 * protection rejects or a provider of ours issues (Stripe, GitHub, AWS, Slack, OpenRouter, Anthropic, OpenAI, Google,
 * npm, Hugging Face, GitLab and Tailscale keys, PEM private keys), so a
 * fake literal bounces at the worker gate / pre-enqueue check instead of wedging `merge-batch-publish` pushes.
 *
 * A shape is a provider prefix plus a body length class over one character alphabet (never an English
 * wordlist). Fixtures build such strings at runtime (`'sk_' + 'live_' + body`), which this scan never sees as
 * one literal. Findings name `file:line` and the provider only: the matched value is never printed.
 *
 *   node scripts/check-provider-secrets.mts [--base <ref>] [--head <ref>]
 *
 * Scans every commit of `base..head` (default `main..HEAD`) through the one reader of commits (lib/public-push-commits.mts):
 * its message, added lines and new paths. A later commit that deletes the key does not help: both are pushed. Exit 0
 * clean, 1 finding or unreadable range (fail closed), 2 usage.
 */

import { parseArgs } from 'node:util'
import { type PublicCommit, gitOutput, publicCommits } from './lib/public-push-commits.mts'

/** worker-gate.sh static phase label (`static: <label>`); the pre-enqueue check renders the same phase. */
export const PROVIDER_SECRET_LABEL = 'provider secret shapes (GitHub push protection)'

type BodyClass = 'alnum' | 'upperAlnum' | 'word' | 'wordDash' | 'slack' | 'base64'
const BODY_CHAR: Record<BodyClass, RegExp> = {
  alnum: /^[A-Za-z0-9]$/,
  upperAlnum: /^[A-Z0-9]$/,
  word: /^[A-Za-z0-9_]$/,
  wordDash: /^[A-Za-z0-9_-]$/,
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
  {
    provider: 'openrouter-key',
    prefixes: ['sk-or-v1-'],
    body: 'alnum',
    min: 64,
    max: null,
  },
  {
    provider: 'anthropic-key',
    prefixes: ['sk-ant-'],
    body: 'wordDash',
    min: 80,
    max: null,
  },
  {
    provider: 'openai-key',
    prefixes: ['sk-proj-', 'sk-svcacct-'],
    body: 'wordDash',
    min: 40,
    max: null,
  },
  {
    provider: 'google-api-key',
    prefixes: ['AIzaSy'],
    body: 'wordDash',
    min: 33,
    max: 33,
  },
  {
    provider: 'npm-token',
    prefixes: ['npm_'],
    body: 'alnum',
    min: 36,
    max: 36,
  },
  {
    provider: 'hugging-face-token',
    prefixes: ['hf_'],
    body: 'alnum',
    min: 34,
    max: null,
  },
  {
    provider: 'gitlab-token',
    prefixes: ['glpat-'],
    body: 'wordDash',
    min: 20,
    max: null,
  },
  {
    provider: 'tailscale-key',
    prefixes: ['tskey-'],
    body: 'wordDash',
    min: 30,
    max: null,
  },
]
/** PEM private-key armor: a header line followed by a base64 body line of at least this length. */
const PEM_HEAD = '-----BEGIN '
const PEM_TAIL = 'PRIVATE KEY-----'
const PEM_BODY_MIN = 40

export interface ProviderSecretFinding {
  commit: string
  /** The file, or `(commit message)`; a file name that holds the key itself is withheld. */
  file: string
  /** 0: the file name itself. */
  line: number
  provider: string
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

/**
 * The header lines (from 1) of the private keys in `text`, each a PEM header with a key body from the next line on, that
 * have a line of their body among the new ones. The header says nothing: a public test key under another name is no new key.
 */
function newPemLines(text: string, isNew: (line: number) => boolean): number[] {
  if (!text.includes(PEM_HEAD)) return []
  const rows = text.split('\n')
  const bodyOf = (i: number) => bodyRun((rows[i] ?? '').trim(), 0, 'base64')
  const opensNew = (row: string, i: number) => {
    if (!isPemHeader(row) || bodyOf(i + 1) < PEM_BODY_MIN) return false
    let at = i + 1
    while (bodyOf(at) > 0 && !isNew(at + 1)) at++
    return bodyOf(at) > 0
  }
  return rows.flatMap((row, i) => (opensNew(row, i) ? [i + 1] : []))
}

/** Places that are no file; both start with `(`. */
const MESSAGE = '(commit message)'
const WITHHELD = '(file name withheld)'

/** Findings in everything one commit makes public: its message, its new paths (line 0) and its new lines. */
function commitFindings({ sha: commit, messages, files }: PublicCommit): ProviderSecretFinding[] {
  const at = (file: string, line: number, providers: readonly string[]) =>
    providers.map(provider => ({ commit, file, line, provider }))
  const pem = (file: string, lines: readonly number[]) =>
    lines.flatMap(line => at(file, line, ['pem-private-key']))
  return [
    ...messages.flatMap(message => [
      ...message.split('\n').flatMap((text, i) => at(MESSAGE, i + 1, lineProviders(text))),
      ...pem(
        MESSAGE,
        newPemLines(message, () => true),
      ),
    ]),
    ...files.flatMap(({ path, created, content, added, lines }) => {
      const inPath = lineProviders(path)
      const file = inPath.length > 0 ? WITHHELD : path
      const texts = added.toString().split('\n')
      const fresh = new Set(lines)
      return [
        ...(created ? at(file, 0, inPath) : []),
        ...lines.flatMap((line, i) => at(file, line, lineProviders(texts[i]!))),
        ...pem(
          file,
          newPemLines(content.toString(), line => fresh.has(line)),
        ),
      ]
    }),
  ]
}

/** Findings in every commit of `base..head`; throws when the range is unreadable. */
export function providerSecretFindings({
  cwd,
  base,
  head,
}: {
  cwd: string
  base: string
  head: string
}): ProviderSecretFinding[] {
  if (gitOutput(cwd, ['merge-base', base, head]) === null)
    throw new Error(`no merge-base of ${base} and ${head}`)
  const findings: ProviderSecretFinding[] = []
  for (const commit of publicCommits(cwd, [base], head)) findings.push(...commitFindings(commit))
  return findings
}

/** `file:line provider=<id> commit=<sha>`: the value itself is never rendered. */
export const formatProviderSecretFinding = (f: ProviderSecretFinding): string =>
  `${f.file}:${f.line} provider=${f.provider} commit=${f.commit.slice(0, 12)}`

const HINT =
  'build provider-shaped fixtures at runtime (e.g. concatenate the prefix and body) and rewrite the commit that holds ' +
  'the literal: every commit of a branch is pushed, so a later commit that deletes it is not enough'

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
