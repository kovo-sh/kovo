#!/usr/bin/env node
// @keep-rare: local dev review server
/**
 * Local preview of `docs/guide/` plus a human-gated inline comment queue (`/review`). Binds to 127.0.0.1 only and never
 * runs anything: comments, screenshots and the Markdown queue are written to `~/.cache/kovo-docs-review`, outside the
 * repo. The published static site has no `/api/annotations`, so `<kovo-review-drawer>` stays dormant there.
 *
 *   npm run docs:dev            (PORT=8791 by default; PORT=0 picks a free port)
 */
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { homedir } from 'node:os'
import { extname, join, resolve } from 'node:path'

const GUIDE_DIR = resolve(import.meta.dirname, '..', 'docs', 'guide')
const STATE_DIR = join(homedir(), '.cache', 'kovo-docs-review')
const SHOTS_DIR = join(STATE_DIR, 'screenshots')
const ANNO_FILE = join(STATE_DIR, 'annotations.json')
const QUEUE_MD = join(STATE_DIR, 'review-queue.md')

interface Annotation {
  id: string
  page: string
  pageLabel: string
  section: string
  sectionId: string
  quote: string
  comment: string
  screenshot?: string
  screenshotPath?: string
  status: 'open' | 'resolved'
  createdAt: string
}

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
}

const SEC_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
  'content-security-policy': [
    "default-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "script-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ].join('; '),
}

const PAGES = [
  'index',
  'setup',
  'usage',
  'setup-your-computer',
  'setup-your-app',
  'setup-everyday',
  'setup-help',
  'roadmap',
  'vulnerabilities',
  'sdk',
  'goals',
  'glossary',
]
/** Friendly routes and static file names both resolve, so the pages' relative links work unchanged. */
const PAGE_ROUTES = new Map<string, string>([
  ['/', 'index.html'],
  ['/overview', 'index.html'],
  ...PAGES.map((p): [string, string] => [`/${p}`, `${p}.html`]),
  ...PAGES.map((p): [string, string] => [`/${p}.html`, `${p}.html`]),
  ['/favicon.svg', 'favicon.svg'],
  ['/rfd.css', 'rfd.css'],
  ['/data/generated.json', 'data/generated.json'],
])

/** A corrupt queue file throws: treating it as empty would overwrite the saved comments. */
function readAnnotations(): Annotation[] {
  if (!existsSync(ANNO_FILE)) return []
  const parsed: unknown = JSON.parse(readFileSync(ANNO_FILE, 'utf8'))
  if (!Array.isArray(parsed)) throw new Error(`${ANNO_FILE} is not a JSON array`)
  return parsed as Annotation[]
}

function writeFileAtomic(path: string, text: string): void {
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, text, 'utf8')
  renameSync(tmp, path)
}

const escapeCell = (s: string): string =>
  s
    .replace(/[\r\n]+/g, ' ')
    .replace(/\|/g, '\\|')
    .trim()

function formatReviewPrompt(items: readonly Annotation[]): string {
  const open = items.filter(it => it.status === 'open')
  if (open.length === 0) return ''
  const lines = [
    `Apply these ${open.length} reviewed comment${open.length === 1 ? '' : 's'} to the Kovo docs:`,
    '',
  ]
  open.forEach((it, i) => {
    lines.push(`${i + 1}. [${it.pageLabel || it.page}${it.section ? ` · ${it.section}` : ''}]`)
    if (it.quote) lines.push(`   Quote: "${it.quote}"`)
    if (it.screenshotPath) lines.push(`   Screenshot: ${it.screenshotPath}`)
    lines.push(`   Request: ${it.comment}`, '')
  })
  return lines.join('\n').trim()
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
const PNG_DATA_URL = 'data:image/png;base64,'

function saveScreenshotPng(
  id: string,
  dataUrl: string,
): { screenshot: string; screenshotPath: string } | null {
  if (!dataUrl.startsWith(PNG_DATA_URL)) return null
  const buf = Buffer.from(dataUrl.slice(PNG_DATA_URL.length), 'base64')
  if (!buf.subarray(0, PNG_MAGIC.length).equals(PNG_MAGIC)) return null
  const screenshotPath = join(SHOTS_DIR, `${id}.png`)
  writeFileSync(screenshotPath, buf)
  return { screenshot: `./screenshots/${id}.png`, screenshotPath }
}

function removeScreenshotPng(it: Annotation): void {
  if (it.screenshot && /^an_[a-f0-9]+$/.test(it.id))
    rmSync(join(SHOTS_DIR, `${it.id}.png`), { force: true })
}

function writeQueueMarkdown(items: readonly Annotation[]): void {
  const open = items.filter(it => it.status === 'open')
  const applied = items.length - open.length
  const lines = [
    `${open.length} open, ${applied} applied. Edit comments at /review while \`npm run docs:dev\` is running.`,
    '',
    '| # | Page & Section | Quoted Text | Requested Change | Status |',
    '| --- | --- | --- | --- | --- |',
    ...open.map((it, idx) => {
      const loc =
        escapeCell(it.pageLabel || it.page) + (it.section ? ` · ${escapeCell(it.section)}` : '')
      const quote = it.quote ? `"${escapeCell(it.quote)}"` : '—'
      const shot = it.screenshotPath ? ` [screenshot: ${it.screenshotPath}]` : ''
      return `| ${idx + 1} | ${loc} | ${quote} | ${escapeCell(it.comment)}${shot} | open |`
    }),
  ]
  writeFileAtomic(QUEUE_MD, lines.join('\n') + '\n')
}

function saveAnnotations(items: readonly Annotation[]): void {
  writeFileAtomic(ANNO_FILE, JSON.stringify(items, null, 2) + '\n')
  writeQueueMarkdown(items)
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'))
  if (typeof parsed !== 'object' || parsed === null) throw new Error('Expected a JSON object body')
  return parsed as Record<string, unknown>
}

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, { ...SEC_HEADERS, 'content-type': 'application/json; charset=utf-8' })
  res.end(JSON.stringify(data))
}

function isSameOriginWrite(req: IncomingMessage): boolean {
  const origin = req.headers.origin
  const host = req.headers['x-forwarded-host'] ?? req.headers.host
  return origin !== undefined && URL.canParse(origin) && new URL(origin).host === host
}

const text = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

async function handleAnnotations(
  req: IncomingMessage,
  res: ServerResponse,
  urlPath: string,
): Promise<void> {
  const reply = (status: number, items: readonly Annotation[]): void =>
    sendJson(res, status, { devMode: true, prompt: formatReviewPrompt(items), items })
  const items = readAnnotations()
  if (req.method === 'GET' && urlPath === '/api/annotations') return reply(200, items)
  if (!isSameOriginWrite(req)) return sendJson(res, 403, { error: 'Same-origin request required' })

  if (urlPath === '/api/annotations') {
    if (req.method === 'POST') {
      const body = await readJsonBody(req)
      const comment = text(body.comment)
      if (!comment) return sendJson(res, 400, { error: 'Comment is required' })
      const page = text(body.page)
      if (page !== './' && !PAGES.some(p => page === `./${p}.html`))
        return sendJson(res, 400, { error: 'Unknown docs page' })
      const id = `an_${randomBytes(4).toString('hex')}`
      const next: Annotation[] = [
        ...readAnnotations(),
        {
          id,
          page,
          pageLabel: text(body.pageLabel),
          section: text(body.section),
          sectionId: text(body.sectionId),
          quote: text(body.quote),
          comment,
          ...saveScreenshotPng(id, text(body.screenshotDataUrl)),
          status: 'open',
          createdAt: new Date().toISOString(),
        },
      ]
      saveAnnotations(next)
      return reply(201, next)
    }
    if (req.method === 'DELETE') {
      const open = items.filter(it => it.status === 'open')
      for (const it of items) if (it.status !== 'open') removeScreenshotPng(it)
      saveAnnotations(open)
      return reply(200, open)
    }
    return sendJson(res, 405, { error: 'Method not allowed' })
  }

  const id = urlPath.slice('/api/annotations/'.length)
  const target = items.find(it => it.id === id)
  if (!target) return sendJson(res, 404, { error: 'Not found' })
  if (req.method === 'DELETE') {
    const next = items.filter(it => it !== target)
    removeScreenshotPng(target)
    saveAnnotations(next)
    return reply(200, next)
  }
  if (req.method === 'PATCH') {
    const body = await readJsonBody(req)
    const next = readAnnotations().map(it =>
      it.id === id
        ? {
            ...it,
            comment: text(body.comment) || it.comment,
            status: body.status === 'open' || body.status === 'resolved' ? body.status : it.status,
          }
        : it,
    )
    saveAnnotations(next)
    return reply(200, next)
  }
  return sendJson(res, 405, { error: 'Method not allowed' })
}

function resolveFile(urlPath: string): string | null {
  const page = PAGE_ROUTES.get(urlPath)
  if (page) return join(GUIDE_DIR, page)
  if (/^\/components\/[a-z0-9-]+\.js$/.test(urlPath)) return join(GUIDE_DIR, urlPath)
  if (/^\/screenshots\/an_[a-f0-9]+\.png$/.test(urlPath)) return join(STATE_DIR, urlPath)
  return null
}

/** Served from here only: the published static site must not ship a review page. */
const REVIEW_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review Queue — Kovo Docs</title>
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/svg+xml" href="./favicon.svg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<script>(function(){try{var p=localStorage.getItem('kovo-rfd-theme');document.documentElement.dataset.theme=(p==='light'||p==='dark')?p:(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');}catch(_){document.documentElement.dataset.theme='dark';}})();</script>
<link rel="stylesheet" href="./rfd.css">
<style>
  .rev-grid { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.85fr); gap: 24px; align-items: start; margin-top: 22px; }
  .rev-list { display: flex; flex-direction: column; gap: 12px; }
  .rev-card { padding: 16px 18px; border-radius: 12px; background: var(--panel); box-shadow: var(--shadow-card); display: flex; flex-direction: column; gap: 10px; }
  .rev-card.resolved { opacity: 0.6; }
  .rev-card-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .rev-loc { font-family: var(--font-mono); font-size: 11.5px; color: var(--fg-3); }
  .rev-quote { font-size: 13px; line-height: 1.5; color: var(--fg-2); padding: 8px 12px; border-radius: 8px; background: var(--warn-soft); border-left: 3px solid var(--warn); }
  .rev-comment { font-size: 14px; line-height: 1.55; color: var(--fg); white-space: pre-wrap; }
  .rev-edit-ta { width: 100%; min-height: 78px; padding: 9px 11px; border-radius: 8px; border: 1px solid var(--accent); background: var(--bg); color: var(--fg); font-family: var(--font-sans); font-size: 13.5px; line-height: 1.5; }
  .rev-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; padding-top: 4px; border-top: 1px solid var(--line); }
  .rev-preview { position: sticky; top: 82px; border-radius: 12px; background: var(--panel); box-shadow: var(--shadow-lift); overflow: hidden; }
  .rev-prev-head { padding: 12px 16px; background: var(--sunk); border-bottom: 1px solid var(--line); display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .rev-prev-head strong { font-size: 13.5px; color: var(--fg); }
  .rev-prev-body { padding: 14px 16px 16px; display: flex; flex-direction: column; gap: 12px; }
  .rev-prompt-box { width: 100%; min-height: 240px; max-height: 460px; resize: vertical; padding: 12px 14px; border-radius: 9px; border: 1px solid var(--line); background: var(--sunk); color: var(--fg); font-family: var(--font-mono); font-size: 12.5px; line-height: 1.58; }
  .rev-submit-bar { display: flex; gap: 8px; flex-wrap: wrap; }
  .rev-note { font-size: 12.5px; line-height: 1.5; color: var(--fg-3); margin: 0; }
  @media (max-width: 960px) { .rev-grid { grid-template-columns: 1fr; } .rev-preview { position: static; } }
</style>
</head>
<body>

<kovo-topbar active="review"></kovo-topbar>

<section class="rfd-hero">
  <div class="container">
    <div class="rfd-hero-inner">
      <h1>Review Queue</h1>
      <p class="rfd-hero-sub">Inspect, edit, or delete inline comments before anything reaches the agent.</p>
    </div>
  </div>
</section>

<div class="rfd-body-wrap">
  <div class="container">
    <p class="lead" style="max-width:74ch;">
      Inspect, edit, or delete every inline comment before anything reaches the agent. When everything looks right,
      click <strong>Copy prompt</strong> and paste it into Pino, or type <code>apply review queue</code> in the room.
    </p>
    <div class="rev-grid">
      <div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
          <strong style="font-size:14px;color:var(--fg);" id="rev-summary">Loading comments...</strong>
          <button type="button" class="fs-btn" id="rev-clear-applied" style="display:none;">Clear applied</button>
        </div>
        <div class="rev-list" id="rev-list"></div>
      </div>
      <aside class="rev-preview">
        <div class="rev-prev-head">
          <strong>Exact Prompt Preview</strong>
          <span class="tag-mono accent" id="rev-open-badge">0 open</span>
        </div>
        <div class="rev-prev-body">
          <textarea class="rev-prompt-box" id="rev-prompt" readonly placeholder="No open comments yet."></textarea>
          <div class="rev-submit-bar">
            <button type="button" class="anno-flush-btn" id="rev-copy-prompt" disabled>Copy prompt for Pino</button>
            <button type="button" class="anno-copy-btn" id="rev-copy-cmd" disabled>Copy "apply review queue"</button>
          </div>
          <p class="rev-note">Nothing executes automatically until you send a message in Pino.</p>
        </div>
      </aside>
    </div>
  </div>
</div>

<script type="module" src="./components/kovo-topbar.js"></script>
<script type="module">
import { esc } from './components/highlight.js'

const listEl = document.getElementById('rev-list')
const promptEl = document.getElementById('rev-prompt')
const summaryEl = document.getElementById('rev-summary')
const badgeEl = document.getElementById('rev-open-badge')
const copyBtn = document.getElementById('rev-copy-prompt')
const cmdBtn = document.getElementById('rev-copy-cmd')
const clearBtn = document.getElementById('rev-clear-applied')

let state = { items: [], prompt: '' }

const toast = msg => {
  const t = document.createElement('div')
  t.className = 'anno-toast'
  t.textContent = msg
  document.body.appendChild(t)
  setTimeout(() => t.remove(), 2600)
}

async function load() {
  const r = await fetch('./api/annotations', { cache: 'no-store' })
  if (!r.ok) return
  state = await r.json()
  render()
}

function render() {
  const items = state.items || []
  const open = items.filter(it => it.status === 'open')
  const applied = items.filter(it => it.status === 'resolved')
  summaryEl.textContent = \`\${open.length} open comment\${open.length === 1 ? '' : 's'}\${applied.length ? \` · \${applied.length} applied\` : ''}\`
  badgeEl.textContent = \`\${open.length} open\`
  promptEl.value = state.prompt || ''
  copyBtn.disabled = open.length === 0
  cmdBtn.disabled = open.length === 0
  clearBtn.style.display = applied.length > 0 ? '' : 'none'

  const buildCard = it => {
    const card = document.createElement('div')
    card.className = \`rev-card \${it.status}\`
    const tag = it.status === 'resolved' ? '<span class="tag-mono">Applied</span>' : '<span class="tag-mono warn">Open</span>'
    card.innerHTML = \`
      <div class="rev-card-top">
        <span class="rev-loc">\${esc(it.pageLabel)}\${it.section ? \` &middot; \${esc(it.section)}\` : ''}</span>
        \${tag}
      </div>
      \${it.quote ? \`<div class="rev-quote">&ldquo;\${esc(it.quote)}&rdquo;</div>\` : ''}
      \${it.screenshot ? \`<a class="anno-shot-link" href="\${esc(it.screenshot)}" target="_blank" rel="noopener" title="Open full screenshot"><img class="anno-shot-thumb" src="\${esc(it.screenshot)}" alt="Pinned component screenshot"></a>\` : ''}
      <div class="rev-comment" data-body>\${esc(it.comment)}</div>
      <div class="rev-actions">
        <a class="anno-link-btn" href="\${esc(it.page)}\${it.sectionId ? '#' + esc(it.sectionId) : ''}">Open on page</a>
        <button type="button" class="anno-link-btn" data-act="edit">Edit</button>
        <button type="button" class="anno-link-btn" data-act="toggle">\${it.status === 'resolved' ? 'Reopen' : 'Mark applied'}</button>
        <button type="button" class="anno-link-btn danger" data-act="delete">Delete</button>
      </div>
    \`
    card.querySelector('[data-act="delete"]').addEventListener('click', async () => {
      const r = await fetch(\`./api/annotations/\${it.id}\`, { method: 'DELETE' })
      if (r.ok) { state = await r.json(); render(); toast('Deleted comment') }
    })
    card.querySelector('[data-act="toggle"]').addEventListener('click', async () => {
      const next = it.status === 'resolved' ? 'open' : 'resolved'
      const r = await fetch(\`./api/annotations/\${it.id}\`, { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ status: next }) })
      if (r.ok) { state = await r.json(); render() }
    })
    card.querySelector('[data-act="edit"]').addEventListener('click', () => {
      const bodyEl = card.querySelector('[data-body]')
      const ta = document.createElement('textarea')
      ta.className = 'rev-edit-ta'
      ta.value = it.comment
      const saveBtn = document.createElement('button')
      saveBtn.type = 'button'
      saveBtn.className = 'scrub-btn primary'
      saveBtn.textContent = 'Save edit'
      saveBtn.style.marginTop = '8px'
      saveBtn.addEventListener('click', async () => {
        const val = ta.value.trim()
        if (!val) return
        const r = await fetch(\`./api/annotations/\${it.id}\`, { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ comment: val }) })
        if (r.ok) { state = await r.json(); render(); toast('Comment updated') }
      })
      bodyEl.replaceWith(ta)
      ta.insertAdjacentElement('afterend', saveBtn)
      ta.focus()
    })
    return card
  }

  listEl.innerHTML = ''
  if (open.length === 0) {
    listEl.innerHTML = '<div class="rev-card"><p style="margin:0;color:var(--fg-2);font-size:14px;">No open comments right now. Highlight text or click the Pin icon on any doc page to queue feedback (Pin automatically attaches a component screenshot).</p></div>'
  } else {
    for (const it of [...open].reverse()) listEl.appendChild(buildCard(it))
  }

  if (applied.length > 0) {
    const details = document.createElement('details')
    details.className = 'rev-applied-group'
    details.innerHTML = \`<summary><span>Applied comments (\${applied.length})</span><span class="rev-applied-chev">Show</span></summary><div class="rev-applied-list"></div>\`
    const inner = details.querySelector('.rev-applied-list')
    for (const it of [...applied].reverse()) inner.appendChild(buildCard(it))
    details.addEventListener('toggle', () => {
      const ch = details.querySelector('.rev-applied-chev')
      if (ch) ch.textContent = details.open ? 'Hide' : 'Show'
    })
    listEl.appendChild(details)
  }
}

copyBtn.addEventListener('click', async () => {
  if (!state.prompt) return
  await navigator.clipboard.writeText(state.prompt)
  toast('Copied prompt — paste into Pino when ready')
})
cmdBtn.addEventListener('click', async () => {
  await navigator.clipboard.writeText('apply review queue')
  toast('Copied "apply review queue"')
})
clearBtn.addEventListener('click', async () => {
  const r = await fetch('./api/annotations', { method: 'DELETE' })
  if (r.ok) { state = await r.json(); render(); toast('Cleared applied comments') }
})
load()
</script>
</body>
</html>
`

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const urlPath = new URL(req.url ?? '/', 'http://localhost').pathname
  if (urlPath === '/api/annotations' || urlPath.startsWith('/api/annotations/'))
    return handleAnnotations(req, res, urlPath)
  if (urlPath.length > 1 && urlPath.endsWith('/') && PAGE_ROUTES.has(urlPath.slice(0, -1))) {
    // Relative links on the page only resolve from the slash-less route.
    res.writeHead(308, { ...SEC_HEADERS, location: urlPath.slice(0, -1) })
    res.end()
    return
  }
  if (urlPath === '/review') {
    res.writeHead(200, { ...SEC_HEADERS, 'content-type': MIME['.html'] })
    res.end(REVIEW_HTML)
    return
  }
  const file = resolveFile(urlPath)
  if (file === null || !existsSync(file)) {
    res.writeHead(404, { ...SEC_HEADERS, 'content-type': 'text/plain; charset=utf-8' })
    res.end('Not found\n')
    return
  }
  res.writeHead(200, { ...SEC_HEADERS, 'content-type': MIME[extname(file)] })
  res.end(readFileSync(file))
}

mkdirSync(SHOTS_DIR, { recursive: true })
writeQueueMarkdown(readAnnotations())

const server = createServer((req, res) => {
  handle(req, res).catch((err: unknown) => {
    console.error(err)
    if (res.headersSent) res.destroy()
    else sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) })
  })
})
server.listen(Number(process.env.PORT ?? 8791), '127.0.0.1', () => {
  const { port } = server.address() as AddressInfo
  console.log(`Kovo docs: http://127.0.0.1:${port}/ (review queue: /review, saved in ${STATE_DIR})`)
})
