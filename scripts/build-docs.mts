#!/usr/bin/env node
// @keep-rare: docs site generator
/**
 * Generates the static docs site under `docs/guide/` (published as kovo.sh/guide/):
 *   1. reads the live SDK spec, mints, topic guides, `kovo.d.ts`, Tier 2 reviewer prompt, oracle routes, code-graph
 *      languages, Golden Tenets and Harness Laws from this checkout, and for the Setup pages what the CLI needs;
 *   2. compiles `docs/guide/content/*.md` to `docs/guide/*.html`;
 *   3. writes `docs/guide/data/generated.json`, which the Web Components fetch at runtime.
 *
 * The output depends only on the checkout (no timestamps), so an unchanged tree rebuilds byte-identically.
 *
 *   node scripts/build-docs.mts [--out <dir>]
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/review-standard.ts'
import { cliFacts } from './lib/docs-cli-facts.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const GUIDE_DIR = join(REPO_ROOT, 'docs', 'guide')
const CONTENT_DIR = join(GUIDE_DIR, 'content')

interface DocPage {
  source: string
  page: string
  toc: boolean
}

/** Pages that are gone: their addresses lead to where their text is now. */
const MOVED: Readonly<Record<string, string>> = {
  'setup-your-computer': 'usage.html#sandbox',
  'setup-your-app': 'usage.html#scan-your-app',
  'setup-everyday': 'usage.html#everyday',
  'setup-help': 'usage.html#help-section',
}

/** Content source -> published page. */
const PAGES: readonly DocPage[] = [
  { source: 'architecture', page: 'index', toc: true },
  { source: 'setup', page: 'setup', toc: true },
  { source: 'usage', page: 'usage', toc: true },
  { source: 'limitations', page: 'roadmap', toc: true },
  { source: 'catalog', page: 'vulnerabilities', toc: true },
  { source: 'sdk', page: 'sdk', toc: true },
  { source: 'development', page: 'goals', toc: false },
  { source: 'glossary', page: 'glossary', toc: false },
]

const { values: args } = parseArgs({ options: { out: { type: 'string' } } })
const OUT_DIR = resolve(args.out ?? GUIDE_DIR)
const DATA_DIR = join(OUT_DIR, 'data')
mkdirSync(DATA_DIR, { recursive: true })

/** The source documents are parsed by shape: an extraction that finds nothing means the source moved. */
function nonEmpty<T extends string | readonly unknown[]>(value: T | undefined, what: string): T {
  if (value === undefined || value.length === 0) throw new Error(`build-docs: found no ${what}`)
  return value
}

const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
}
const escHtml = (s: unknown): string =>
  String(s ?? '').replace(/[&<>"']/g, c => HTML_ESCAPES[c] ?? c)

// Clean inline markdown renderer (bold, code, links, em)
// IMPORTANT: protect backtick code spans FIRST so angle brackets like `-e <code>` or `<slot>` never become raw HTML tags!
function inlineMd(text: string): string {
  const codeSlots: string[] = []
  let s = text.replace(/`([^`]+)`/g, (_, c) => {
    const idx = codeSlots.push(`<code>${escHtml(c)}</code>`) - 1
    return `\u0000CODE${idx}\u0000`
  })
  // Protect genuine inline HTML tags outside backticks (e.g. <a ...>, <strong>, <code>)
  const htmlSlots: string[] = []
  s = s.replace(/<\/?(?:a|strong|em|code|span|br|sub|sup)\b[^>]*>/gi, m => {
    const idx = htmlSlots.push(m) - 1
    return `\u0000HTML${idx}\u0000`
  })
  s = s.replace(
    /\[([^\]]+)\]\(([^)]+)\)/g,
    (_, lbl, href) => `<a href="${escHtml(href)}">${lbl}</a>`,
  )
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  s = s.replace(/(^|[\s(])\*([^*]+)\*(?=[\s).,;:]|$)/g, '$1<em>$2</em>')
  s = s.replace(/\u0000HTML(\d+)\u0000/g, (_, i) => htmlSlots[Number(i)]!)
  s = s.replace(/\u0000CODE(\d+)\u0000/g, (_, i) => codeSlots[Number(i)]!)
  return s
}

const isOrderedItem = (line: string): boolean => /^\d+\.\s+/.test(line)
const isTableRow = (line: string): boolean => /^\|.*\|\s*$/.test(line)
const tableCells = (row: string): string[] =>
  row
    .trim()
    .slice(1, -1)
    .split('|')
    .map(cell => inlineMd(cell.trim()))

/** A `|` table: header row, separator row, body rows. */
function compileTable(rows: string[]): string {
  const [head, separator, ...body] = rows
  if (!head || !separator || !/^\|[\s:|-]+\|\s*$/.test(separator))
    throw new Error(`build-docs: a table needs a header and a separator row: ${head}`)
  const ths = tableCells(head)
  const trs = body.map(row => {
    const cells = tableCells(row)
    if (cells.length !== ths.length)
      throw new Error(`build-docs: a table row needs ${ths.length} cells: ${row}`)
    return `<tr>${cells.map(cell => `<td>${cell}</td>`).join('')}</tr>`
  })
  const thead = `<thead><tr>${ths.map(cell => `<th>${cell}</th>`).join('')}</tr></thead>`
  return `<div class="rfd-table-wrap"><table class="rfd-table">${thead}<tbody>\n${trs.join('\n')}\n</tbody></table></div>`
}

/** The systems a command is written for; the page shows one of them, the same in all its tabs (`components/tabs.js`). */
const SYSTEMS: Record<string, string> = {
  'macOS / Linux': 'unix',
  'Windows (PowerShell)': 'windows',
}

function compileTabs(md: string): string {
  const parts = md
    .split(/^== /m)
    .slice(1)
    .map(part => {
      const [name = '', ...rest] = part.split('\n')
      const system = SYSTEMS[name.trim()]
      if (system === undefined) throw new Error(`build-docs: no tab is called "${name}"`)
      return { name: name.trim(), system, html: compileMarkdown(rest.join('\n')) }
    })
  const buttons = parts.map(
    ({ name, system }) =>
      `<button type="button" role="tab" data-system="${system}">${escHtml(name)}</button>`,
  )
  // Without scripts every part stays visible under its own name.
  const panels = parts.map(
    ({ name, system, html }) =>
      `<div role="tabpanel" data-system="${system}" aria-label="${escHtml(name)}">${html}</div>`,
  )
  return `<div class="os-tabs"><div role="tablist" aria-label="Your system">${buttons.join('')}</div>${panels.join('')}</div>`
}

const compileDetails = (summary: string, md: string): string =>
  `<details><summary>${inlineMd(summary)}</summary>\n${compileMarkdown(md)}\n</details>`

// Block Markdown compiler (handles headings with {#id}, fenced code, ul, ol, tables, paragraphs, and raw HTML/Web Components)
function compileMarkdown(md: string): string {
  const lines = md.replace(/\r\n/g, '\n').split('\n')
  const out: string[] = []
  let i = 0

  const isHtmlBlockStart = (line: string): boolean =>
    /^\s*<(?:div|figure|section|ol|ul|dl|table|pre|p|details|kovo-[a-z0-9-]+|!--)\b/i.test(line)

  while (i < lines.length) {
    const line = lines[i]
    if (!line.trim()) {
      i++
      continue
    }

    // Fenced code block
    const fence = /^```([a-zA-Z0-9_-]*)\s*$/.exec(line)
    if (fence) {
      const lang = fence[1] || 'text'
      i++
      const codeLines: string[] = []
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        codeLines.push(lines[i])
        i++
      }
      i++ // closing ```
      out.push(
        `<pre><code class="language-${escHtml(lang)}">${escHtml(codeLines.join('\n'))}</code></pre>`,
      )
      continue
    }

    // `:::tabs` with one `== <system>` part each, or `:::details <summary>`, up to a line `:::`
    const box = /^:::(tabs|details)(?:\s+(.+))?$/.exec(line)
    if (box) {
      const end = lines.indexOf(':::', i)
      if (end === -1) throw new Error(`build-docs: no ::: ends "${line}"`)
      const inner = lines.slice(i + 1, end).join('\n')
      out.push(box[1] === 'tabs' ? compileTabs(inner) : compileDetails(box[2] ?? '', inner))
      i = end + 1
      continue
    }

    // Headings ## / ### with optional {#id}
    const hd = /^(#{2,4})\s+(.+?)(?:\s+\{#([a-zA-Z0-9_-]+)\})?\s*$/.exec(line)
    if (hd) {
      const level = hd[1].length
      let title = hd[2].trim()
      const id =
        hd[3] ||
        title
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '')
      const numMatch = /^(\d+(?:\.\d+)?\.?)\s+(.+)$/.exec(title)
      if (numMatch) {
        title = `<span class="sec-num">${escHtml(numMatch[1])}</span>${inlineMd(numMatch[2])}`
      } else {
        title = inlineMd(title)
      }
      out.push(`<h${level} id="${escHtml(id)}">${title}</h${level}>`)
      i++
      continue
    }

    // A placeholder alone on its line stands for block HTML, which must not be wrapped in <p>
    if (/^\{\{[A-Z_]+\}\}$/.test(line)) {
      out.push(line)
      i++
      continue
    }

    // Raw HTML / Web Component block (reads until matching closing tag or blank line for self-contained single-line tags)
    if (isHtmlBlockStart(line)) {
      const tagMatch = /^\s*<([a-zA-Z0-9-]+)/.exec(line)
      const tag = tagMatch?.[1]?.toLowerCase()
      const block = [line]
      if (tag && !line.includes(`</${tag}>`) && !/\/>\s*$/.test(line)) {
        let depth = 1
        const openRe = new RegExp(`<${tag}(?:\\s|>)`, 'gi')
        const closeRe = new RegExp(`</${tag}>`, 'gi')
        // Count additional opens/closes on the first line
        const opens0 = (line.match(openRe) || []).length
        const closes0 = (line.match(closeRe) || []).length
        depth = opens0 - closes0
        i++
        while (i < lines.length && depth > 0) {
          const cur = lines[i]
          block.push(cur)
          depth += (cur.match(openRe) || []).length
          depth -= (cur.match(closeRe) || []).length
          i++
        }
      } else {
        i++
      }
      out.push(block.join('\n'))
      continue
    }

    // Unordered list
    if (/^\s*-\s+/.test(line)) {
      const indentOf = (text: string): number => text.search(/\S/)
      const isItem = (text: string | undefined): text is string => /^\s*-\s+/.test(text ?? '')
      const list = (indent: number): string => {
        const items: string[] = []
        while (isItem(lines[i]) && indentOf(lines[i]) >= indent) {
          let item = lines[i].replace(/^\s*-\s+/, '')
          i++
          while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !isItem(lines[i])) {
            item += ' ' + lines[i].trim()
            i++
          }
          const next = lines[i]
          const inner = isItem(next) && indentOf(next) > indent ? `\n${list(indentOf(next))}` : ''
          items.push(`<li>${inlineMd(item)}${inner}</li>`)
        }
        return `<ul>\n${items.join('\n')}\n</ul>`
      }
      out.push(list(indentOf(line)))
      continue
    }

    // Ordered list
    if (isOrderedItem(line)) {
      const items: string[] = []
      while (i < lines.length && isOrderedItem(lines[i])) {
        let item = lines[i].replace(/^\d+\.\s+/, '')
        i++
        while (i < lines.length && /^\s{2,}\S/.test(lines[i])) {
          item += ' ' + lines[i].trim()
          i++
        }
        items.push(`<li>${inlineMd(item)}</li>`)
      }
      out.push(`<ol>\n${items.join('\n')}\n</ol>`)
      continue
    }

    // Table
    if (isTableRow(line)) {
      const rows: string[] = []
      while (i < lines.length && isTableRow(lines[i])) rows.push(lines[i++])
      out.push(compileTable(rows))
      continue
    }

    // Plain paragraph
    const para: string[] = []
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^#{2,4}\s+/.test(lines[i]) &&
      !/^```/.test(lines[i]) &&
      !/^\s*-\s+/.test(lines[i]) &&
      !isHtmlBlockStart(lines[i])
    ) {
      para.push(lines[i].trim())
      i++
    }
    out.push(`<p>${inlineMd(para.join(' '))}</p>`)
  }

  return out.join('\n\n')
}

function parseFrontmatter(raw: string): { meta: Record<string, string>; body: string } {
  const m = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(raw.replace(/\r\n/g, '\n'))
  if (!m) throw new Error('build-docs: content page has no frontmatter')
  const meta: Record<string, string> = {}
  for (const line of m[1].split('\n')) {
    const kv = /^([a-zA-Z0-9_-]+):\s*(.*)$/.exec(line)
    if (kv) meta[kv[1]] = kv[2].trim()
  }
  return { meta, body: m[2] }
}

// Strip internal repo file links / `Gates:` clauses so auto-extracted principles stay 100% evergreen
function evergreenClean(line: string): string {
  return line
    .replace(/\s*Gates:.*$/i, '')
    .replace(/\s*\(see \[`[^`]+`\]\([^)]+\)\)/gi, '')
    .replace(/\s*via `src\/[^`]+`/gi, '')
    .replace(/\[`([^`]+)`\]\([^)]+\)/g, '`$1`')
    .replace(/\[([^\]]+)\]\((?:src|scripts|tests|\.agents)[^)]*\)/g, '$1')
    .replace(/\s+([.,;:])/g, '$1')
    .trim()
}

function extractTenetsTable() {
  const raw = readFileSync(join(REPO_ROOT, 'AGENTS.md'), 'utf8')
  const sec = nonEmpty(/## Golden Architecture\n([\s\S]*?)\n## /.exec(raw)?.[1], 'Golden Tenets')
  const rows: string[] = []
  for (const line of sec.split('\n')) {
    const m = /^(\d+)\.\s+\*\*([^*]+)\*\*\s*(.+)$/.exec(line.trim())
    if (!m) continue
    const num = String(m[1]).padStart(2, '0')
    const title = m[2].replace(/:$/, '').trim()
    const body = evergreenClean(m[3])
    rows.push(
      `<div class="gloss-item"><dt><span class="goal-idx">${escHtml(num)}</span>${escHtml(title)}</dt><dd>${inlineMd(body)}</dd></div>`,
    )
  }
  return `<section class="gloss-section"><h2 class="gloss-cat-heading" id="golden-tenets">Golden Architecture Tenets</h2><dl class="gloss-dl">${nonEmpty(rows, 'Golden Tenets').join('')}</dl></section>`
}

function extractHarnessLaws() {
  const raw = readFileSync(join(REPO_ROOT, '.agents/rules/harness-design-laws.md'), 'utf8')
  const items: string[] = []
  for (const line of raw.split('\n')) {
    const m = /^(\d+)\.\s+\*\*([^*]+)\*\*\s*(.+)$/.exec(line.trim())
    if (!m) continue
    const num = String(m[1]).padStart(2, '0')
    const title = m[2].replace(/:$/, '').trim()
    const body = evergreenClean(m[3])
    items.push(
      `<div class="gloss-item"><dt><span class="goal-idx">${escHtml(num)}</span>${escHtml(title)}</dt><dd>${inlineMd(body)}</dd></div>`,
    )
  }
  return `<section class="gloss-section"><h2 class="gloss-cat-heading" id="harness-laws">Six Harness Design Laws</h2><dl class="gloss-dl">${nonEmpty(items, 'Harness Laws').join('')}</dl></section>`
}

function extractUnforkableTopologies() {
  const raw = readFileSync(join(REPO_ROOT, 'src/server/core/ports/target-forkability.ts'), 'utf8')
  const block = nonEmpty(
    /export type StandingUnforkableReason =([\s\S]*?)\n\n/.exec(raw)?.[1],
    'StandingUnforkableReason union',
  )
  const reasons = nonEmpty(
    [...block.matchAll(/\|\s*'([a-z0-9_]+)'/g)].map(m => m[1]!),
    'StandingUnforkableReason members',
  )
  const descriptions: Record<string, [string, string]> = {
    run_has_no_lab: [
      'No access to the app’s containers',
      'A lab from `kovo setup`, or an app on your computer that runs outside Docker, such as a dev server. Kovo tests the running app itself.',
    ],
    engine_unforkable: [
      'Mounts Kovo cannot copy',
      'A container uses a mount that Kovo cannot copy or trace, such as a folder of this computer when Docker runs in a virtual machine.',
    ],
    db_connections_ambiguous: [
      'Multiple ambiguous database links',
      'Kovo cannot safely determine which database connection to point at a cloned copy.',
    ],
    db_env_unrewritable: [
      'Hardcoded database connection',
      'The connection URL is static and cannot be redirected via environment variables.',
    ],
    live_mount_shared: [
      'Shared writable host folder',
      'A shared writable directory or Unix socket is mounted directly into the container.',
    ],
    sqlite_tmpfs_unshareable: [
      'SQLite on temporary memory disk',
      'The SQLite file lives on an in-memory tmpfs mount that cannot be snapshotted across containers.',
    ],
    sqlite_root_owned: [
      'Root-owned SQLite file',
      'The SQLite file is owned by root and unreadable by unprivileged snapshot helpers.',
    ],
    attach_network_ambiguous: [
      'Complex attached Docker network',
      'An externally attached multi-container network cannot be isolated safely.',
    ],
    fork_peers_unreachable: [
      'Unreachable companion containers',
      'Sibling containers cannot be bridged into an isolated clone yet.',
    ],
  }
  const rows = reasons.map(r => {
    const [title, desc] = descriptions[r] || [
      r.replace(/_/g, ' '),
      'Kovo cannot copy this setup, so tests share the one running app.',
    ]
    return `<tr><td><strong>${escHtml(title)}</strong></td><td>${inlineMd(desc)}</td></tr>`
  })
  return {
    count: reasons.length,
    html: `<div class="rfd-table-wrap"><table class="rfd-table"><thead><tr><th style="width:36%;">Setup</th><th>Why There Is No Private Copy</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`,
  }
}

function extractEmulateCompat() {
  const raw = readFileSync(join(REPO_ROOT, 'docs/emulate-compat.md'), 'utf8')
  const layerSec = nonEmpty(
    /## With the Kovo compatibility layer[\s\S]*?\n(\|[\s\S]*?)\n\nCalls that still do not work/.exec(
      raw,
    )?.[1],
    'emulate-compat layer table',
  )
  const serviceLabels: Record<string, string> = {
    stripe: 'Stripe',
    github: 'GitHub',
    aws: 'AWS (S3 + Core)',
    clerk: 'Clerk',
    slack: 'Slack',
    resend: 'Resend',
  }
  const summaryRows: string[] = []
  for (const line of layerSec.split('\n')) {
    const m =
      /^\|\s*([a-z]+)\s*\|\s*[^|]*→\s*(\d+)\s*\|\s*[^|]*→\s*(\d+)\s*\|\s*[^|]*→\s*(\d+)\s*\|\s*[^|]*→\s*(\d+)\s*\|/.exec(
        line,
      )
    if (!m) continue
    const [, svc, works, differs, missing] = m
    const gaps = Number(differs) + Number(missing)
    const statusTag =
      gaps === 0
        ? `<span class="tag-mono">Full offline parity</span>`
        : `<span class="tag-mono warn">${gaps} gap${gaps === 1 ? '' : 's'} remaining</span>`
    summaryRows.push(
      `<tr><td><strong>${escHtml(serviceLabels[svc!] || svc)}</strong></td><td>${escHtml(works)} API calls passing</td><td>${statusTag}</td></tr>`,
    )
  }

  const gapSec = nonEmpty(
    /Calls that still do not work through the layer:\n\n([\s\S]*?)\n\n## Results/.exec(raw)?.[1],
    'emulate-compat gap list',
  )
  const gapLines: string[] = []
  for (const line of gapSec.split('\n')) {
    const m = /^\|\s*([a-z]+)\s*\|\s*([^|]+)\|\s*(missing|differs)\s*\|/.exec(line)
    if (!m) continue
    const [, svc, call, kind] = m
    gapLines.push(
      `<li><strong>${escHtml(serviceLabels[svc!] || svc)}:</strong> ${escHtml(call!.trim())} (${kind === 'missing' ? 'not yet mocked' : 'behavior differs'})</li>`,
    )
  }

  return {
    tableHtml: `<div class="rfd-table-wrap"><table class="rfd-table"><thead><tr><th>Offline Mock</th><th>Verified Coverage</th><th>Status</th></tr></thead><tbody>${nonEmpty(summaryRows, 'emulate-compat services').join('')}</tbody></table></div>`,
    gapsHtml: `<ul style="margin:0;padding-left:20px;font-size:13.5px;">${gapLines.join('\n')}</ul>`,
    gapCount: gapLines.length,
  }
}

function extractCodeGraphLanguages() {
  const raw = readFileSync(
    join(REPO_ROOT, 'src/server/discovery/code-graph/grammar-fields.ts'),
    'utf8',
  )
  const labels: Record<string, string> = {
    typescript: 'TypeScript',
    javascript: 'JavaScript',
    python: 'Python',
    java: 'Java',
    php: 'PHP',
    go: 'Go',
    ruby: 'Ruby',
    rust: 'Rust',
    'c-sharp': 'C#',
    cpp: 'C/C++',
  }
  const found: string[] = []
  for (const m of raw.matchAll(/return '([a-z-]+)'/g)) {
    const name = labels[m[1]!]
    if (name && !found.includes(name)) found.push(name)
  }
  return nonEmpty(found, 'code-graph languages')
}

const members = Object.entries(SDK_SURFACE_SPEC.members).map(([name, m]) => ({
  name,
  type: m.type,
  optional: Boolean(m.optional),
  doc: Array.isArray(m.doc) ? m.doc.join(' ') : String(m.doc || ''),
}))

const mints = Object.entries(SDK_SURFACE_SPEC.mints).map(([kind, m]) => ({
  kind,
  opts: m.opts,
  optsRequired: Boolean(m.optsRequired),
  returns: m.returns,
  doc: String(m.doc || ''),
}))

const topics = renderProveSdkDocs().map(d => {
  const lines = d.markdown.split('\n')
  const title = lines[0]?.replace(/^#\s+/, '').trim() || d.file
  const bodyMd = lines.slice(1).join('\n').trim()
  return {
    file: d.file,
    title,
    html: compileMarkdown(bodyMd),
  }
})

const accessControlPrompt = defenseAttorneySystemPromptOf()
const oracles = describeOracles()
const oracleMap = new Map<string, (typeof oracles)[number]>(oracles.map(o => [o.canonical, o]))
const codeGraphLangs = extractCodeGraphLanguages()
const unforkable = extractUnforkableTopologies()
const emulate = extractEmulateCompat()

const formatOracleVariants = (canonical: string): string => {
  const o = oracleMap.get(canonical)
  if (!o) throw new Error(`build-docs: catalog names unknown oracle "${canonical}"`)
  const uniq = [...new Set(o.dialects.map(d => d.mode))].map(m => String(m).replace(/_/g, ' '))
  return uniq.length ? `Covers: ${uniq.join(', ')}` : ''
}

const generatedData = {
  meta: {
    oracleCount: oracles.length,
    memberCount: members.length,
    mintCount: mints.length,
    languageCount: codeGraphLangs.length,
    languages: codeGraphLangs,
  },
  sdk: {
    members,
    mints,
    topics,
    dts: renderKovoSdkDts(),
  },
  prompts: {
    access_control: accessControlPrompt,
  },
  oracles: oracles.map(o => ({
    canonical: o.canonical,
    aliases: o.aliases,
    defaultMode: o.defaultMode || null,
    dialects: o.dialects.map(d => d.mode),
  })),
}

writeFileSync(
  join(DATA_DIR, 'generated.json'),
  JSON.stringify(generatedData, null, 2) + '\n',
  'utf8',
)

// 2. Render each Markdown page in content/ into <page>.html
const PLACEHOLDERS: Record<string, string> = {
  '{{LIVE_PROMPT_ACCESS_CONTROL}}': escHtml(accessControlPrompt),
  '{{GOLDEN_TENETS}}': extractTenetsTable(),
  '{{HARNESS_LAWS}}': extractHarnessLaws(),
  '{{LANG_COUNT}}': String(codeGraphLangs.length),
  '{{LANG_LIST}}': codeGraphLangs.join(', '),
  '{{UNFORKABLE_COUNT}}': String(unforkable.count),
  '{{UNFORKABLE_TOPOLOGIES}}': unforkable.html,
  '{{EMULATE_COMPAT_TABLE}}': emulate.tableHtml,
  '{{EMULATE_GAPS_LIST}}': emulate.gapsHtml,
  '{{EMULATE_GAP_COUNT}}': String(emulate.gapCount),
  ...Object.fromEntries(Object.entries(await cliFacts()).map(([k, v]) => [k, escHtml(v)])),
}

const readPage = (source: string): ReturnType<typeof parseFrontmatter> =>
  parseFrontmatter(readFileSync(join(CONTENT_DIR, `${source}.md`), 'utf8'))

function renderDocPage({ source, page, toc }: DocPage): void {
  const { meta, body } = readPage(source)
  let htmlBody = compileMarkdown(body)
  for (const [k, v] of Object.entries(PLACEHOLDERS)) {
    htmlBody = htmlBody.replaceAll(k, () => v)
  }
  htmlBody = htmlBody.replace(/\{\{ORACLE_MODES:([a-z0-9_]+)\}\}/g, (_, key) =>
    escHtml(formatOracleVariants(key)),
  )

  const navFooterLinks: string[] = []
  if (meta.prevHref)
    navFooterLinks.push(`<a href="${escHtml(meta.prevHref)}">&larr; ${escHtml(meta.prevLabel)}</a>`)
  if (meta.nextHref)
    navFooterLinks.push(`<a href="${escHtml(meta.nextHref)}">${escHtml(meta.nextLabel)} &rarr;</a>`)

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escHtml(meta.title)} — Kovo Docs</title>
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/svg+xml" href="./favicon.svg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<script>(function(){try{var p=localStorage.getItem('kovo-rfd-theme');document.documentElement.dataset.theme=(p==='light'||p==='dark')?p:(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');}catch(_){document.documentElement.dataset.theme='dark';}})();</script>
<link rel="stylesheet" href="./rfd.css">
</head>
<body>

<kovo-topbar active="${escHtml(meta.id || page)}"></kovo-topbar>

<section class="rfd-hero">
  <div class="container">
    <div class="rfd-hero-inner">
      <h1>${escHtml(meta.title || '')}</h1>
      ${meta.subtitle ? `<p class="rfd-hero-sub">${escHtml(meta.subtitle)}</p>` : ''}
    </div>
  </div>
</section>

<div class="rfd-body-wrap">
  <div class="container">
    <div class="rfd-body-cols${toc ? '' : ' no-toc'}">
      <article class="asciidoc-body">
        ${htmlBody}
        <footer class="rfd-footer">
          <span>Kovo Engineering Docs</span>
          <span>${navFooterLinks.join(' &middot; ')}</span>
        </footer>
      </article>
      ${toc ? '<kovo-toc></kovo-toc>' : ''}
    </div>
  </div>
</div>

<kovo-review-drawer></kovo-review-drawer>
<script type="module" src="./components/index.js"></script>
</body>
</html>
`
  writeFileSync(join(OUT_DIR, `${page}.html`), html, 'utf8')
}

for (const page of PAGES) renderDocPage(page)
for (const [page, target] of Object.entries(MOVED))
  writeFileSync(
    join(OUT_DIR, `${page}.html`),
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>This page has moved — Kovo Docs</title>
<meta name="robots" content="noindex">
<meta http-equiv="refresh" content="0; url=./${target}">
</head>
<body><p>This page has moved: <a href="./${target}">Use Kovo</a>.</p></body>
</html>
`,
    'utf8',
  )

console.log(
  `Built ${PAGES.length} doc pages + data/generated.json in ${OUT_DIR} ` +
    `(${members.length} SDK members, ${mints.length} mints, ${topics.length} topic guides, ${codeGraphLangs.length} languages)`,
)
