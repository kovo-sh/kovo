// <kovo-fact-cards> — Clickable, expanding Host Fact categories
// Each card opens with a simple plain-English summary + chips; clicking expands full details & examples.

import { esc, highlightAllCode } from './highlight.js'

const FACT_CATEGORIES = [
  {
    num: '01',
    badge: '11 transports',
    title: 'HTTP & API Traffic',
    summary:
      'Records every request and response across REST, GraphQL, RPCs, and WebSockets—even inside batched HTTP 200 replies.',
    pills: [
      'REST',
      'GraphQL',
      'GraphQL-WS',
      'tRPC',
      'Next Actions',
      'JSON-RPC',
      'SSE',
      'WebSockets',
      'Socket.IO',
    ],
    detailLead:
      'Multiplexed APIs (like GraphQL, tRPC, and Next.js Server Actions) often return HTTP 200 even when an inner operation failed with Forbidden. Kovo decodes each protocol so inner operations never collide on the board and inner auth errors are caught accurately.',
    bullets: [
      '<strong>REST, Form & Multipart:</strong> Preserves exact ordered query parameters, multipart field boundaries, and binary bodies.',
      '<strong>GraphQL &amp; GraphQL-WS:</strong> Splits batched operations, resolves fragments, and reads per-field auth denials.',
      '<strong>tRPC &amp; Next.js Server Actions:</strong> Unwraps SuperJSON batches and RSC Flight auth denials.',
      '<strong>JSON-RPC 2.0, SSE, WebSockets &amp; Socket.IO:</strong> Matches batch reply IDs strictly and namespaces Socket.IO events.',
      '<strong>Duplicate JSON keys:</strong> Parses both first-key-wins and last-key-wins; any disagreement fails closed.',
    ],
    exampleTitle: 'Example: Multiplexed tRPC batch decoded into two separate operations',
    exampleLang: 'json',
    exampleCode: `{
  "httpStatus": 200,
  "transport": "trpc-batch",
  "operations": [
    { "index": 0, "procedure": "workspace.getInvoice", "status": "ok", "body": { "tenant": "branch-a", "total": 4200 } },
    { "index": 1, "procedure": "workspace.listMembers", "status": "denied", "code": -32003, "message": "FORBIDDEN" }
  ]
}`,
  },
  {
    num: '02',
    badge: 'Real browser',
    title: 'Browser Execution',
    summary:
      'Runs real Chromium pages to prove script execution, cross-site requests, clickjacking, and postMessage leaks.',
    pills: ['XSS execution', 'CORS read', 'Clickjacking', 'CSRF', 'WebSocket tap'],
    detailLead:
      'Instead of guessing whether an HTML snippet might run, the host opens a real isolated Chromium page, watches DevTools network and DOM events, and checks whether a unique browser token actually executed.',
    bullets: [
      '<strong>XSS proof:</strong> Confirms JavaScript executed in the top-level target origin under another user, while a clean control page stayed silent.',
      '<strong>Clickjacking &amp; CSRF:</strong> Verifies a cross-site page can frame the target, dispatch a real hit-tested click, and mutate state.',
      '<strong>Cross-site SSO &amp; WebSockets:</strong> Captures cross-origin redirects, cookie-authenticated sockets, and leaked tokens.',
    ],
    exampleTitle: 'Example: Browser clickjacking & frame-survival record',
    exampleLang: 'json',
    exampleCode: `{
  "kind": "dispatched_click",
  "targetOrigin": "https://app-a.local",
  "viewportPoint": { "x": 184, "y": 412 },
  "frameSurvived": true,
  "tokenFreshInRound": true
}`,
  },
  {
    num: '03',
    badge: 'Row diffs',
    title: 'Database Changes',
    summary:
      'Where Kovo can read the app’s database, compares SQL tables before and after a probe so silent or write-only changes are proved directly.',
    pills: ['Postgres', 'MySQL / MariaDB', 'SQLite', 'Foreign-key owner', 'Zero-row detection'],
    detailLead:
      'Many write bugs return an empty 204 response with no read endpoint. Kovo brackets probes with read-only database snapshots to prove exactly which rows changed—and to reject fake 200 responses that modified zero rows. An install with <code>kovo setup</code> has no access to the lab’s database, so there the app’s own answers must show the change.',
    bullets: [
      '<strong>Consistent snapshots:</strong> Captures before/after rows inside a read-only snapshot transaction and ignores timestamp-only columns.',
      '<strong>Owner classification:</strong> Follows live foreign keys to confirm whether a modified row belonged to another user or tenant.',
      '<strong>Zero-row rejection:</strong> Catches idempotency replays and no-op endpoints automatically before any review runs.',
    ],
    exampleTitle: 'Example: Database row-diff snapshot after a cross-tenant write',
    exampleLang: 'json',
    exampleCode: `{
  "phase": "afterProbe",
  "tables": ["acme_documents"],
  "rowsChanged": [
    {
      "table": "acme_documents",
      "pk": "42",
      "owner": { "user": "alice", "tenant": "tenant-a" },
      "diff": { "title": { "before": "Q3 Budget", "after": "<host tracker>" } }
    }
  ]
}`,
  },
  {
    num: '04',
    badge: '9 carriers',
    title: 'Outbound Callbacks',
    summary:
      'Catches blind SSRF, XXE, and data exfiltration when your app makes an outbound HTTP, DNS, or TCP call to Kovo.',
    pills: ['HTTP / HTTPS', 'DNS', 'TCP', 'IMDS', 'SMTP', 'Webhook'],
    detailLead:
      'Kovo runs an isolated callback receiver inside the test network. When your app fetches a host-generated URL or triggers an email/webhook, the receiver verifies the request came from the target container itself.',
    bullets: [
      '<strong>9 callback modes:</strong> Standard HTTP/HTTPS, JSON reply, inert control, internal metadata (IMDS), raw TCP, and 3xx redirects into private addresses.',
      '<strong>Container verification:</strong> Confirms the callback originated from the app container rather than the worker.',
      '<strong>Paired inert control:</strong> Compares a live callback URL against a non-routable twin to rule out unrelated background traffic.',
    ],
    exampleTitle: 'Example: Verified out-of-band callback hit',
    exampleLang: 'json',
    exampleCode: `{
  "protocol": "http",
  "token": "cb-7f8e9d",
  "receiptKind": "internal_hit",
  "sourceContainer": "ctr-app-a1b2",
  "responseMode": "secret_readback",
  "truncated": false
}`,
  },
  {
    num: '05',
    badge: 'Isolated dirs',
    title: 'Filesystem Access',
    summary:
      'Detects path traversal, arbitrary file writes, and Zip Slip using secret files placed outside the web root.',
    pills: ['Secret file read', 'Drop directory', 'Zip Slip', 'Command exec'],
    detailLead:
      'Each test environment gets a private secret file and an empty drop directory placed outside the app’s public folder. Reading the secret file or creating a new file in the drop directory proves traversal or command execution cleanly.',
    bullets: [
      '<strong>Read boundary:</strong> The secret file’s contents never leave the host; seeing those exact bytes in an HTTP response proves arbitrary file read.',
      '<strong>Write boundary:</strong> Before/after directory snapshots prove a request created or overwrote a file outside the allowed path.',
      '<strong>Archive safety:</strong> Tracks exact entry names inside uploaded ZIP/TAR files to catch Zip Slip extraction.',
    ],
    exampleTitle: 'Example: Filesystem drop-directory snapshot',
    exampleLang: 'json',
    exampleCode: `{
  "kind": "private_write_dir",
  "writeDir": "/kovo-fs-write",
  "before": { "seq": 1, "entries": [] },
  "after":  { "seq": 2, "entries": ["drop-9b1c2d.txt"] }
}`,
  },
  {
    num: '06',
    badge: '18 generators',
    title: 'Host-Generated Tokens',
    summary:
      'Generates unforgeable trackers, math challenges, SQL boolean pairs, TOTP codes, and webhook keys inside the host.',
    pills: [
      'victimCanary',
      'mathChallenge',
      'booleanPair',
      'oobCanary',
      'timingDose',
      'stepUpFactor',
    ],
    detailLead:
      'Workers never invent their own random test tokens. They call kovo.mint() to get opaque placeholder handles that the host replaces with real values on egress—so the AI cannot fake a proof.',
    autoMints: true,
    exampleTitle: 'Example: Minting host tokens in a proof script',
    exampleLang: 'ts',
    exampleCode: `const canary = kovo.mint('victimCanary', { format: 'slug' })
const math   = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const pair   = kovo.mint('booleanPair', { baseValue: 'active' })`,
  },
  {
    num: '07',
    badge: 'Hashed proof',
    title: 'Login & Identity Custody',
    summary:
      'Proves which test account sent every request by hashing cookies and tokens on egress—never exposing raw secrets.',
    pills: ['Vault cookie', 'Session jar', 'Caller header', 'Revocation'],
    detailLead:
      'Because the host attaches logins on outbound requests, it knows with certainty whether a request carried Alice’s vault session, an anonymous cookie jar, or a forged header supplied by the caller.',
    bullets: [
      '<strong>Zero raw secrets in logs:</strong> Every cookie and auth header is stored as a run-scoped HMAC hash.',
      '<strong>Revocation checks:</strong> Tracks whether a credential still works after logout, password reset, or account disable.',
      '<strong>Self-identity reads:</strong> Records what the app’s own profile endpoint says about a user’s role.',
    ],
    exampleTitle: 'Example: Recorded credential provenance (no raw secrets)',
    exampleLang: 'json',
    exampleCode: `{
  "principal": { "handle": "alice", "tenant": "tenant-a" },
  "credentials": [
    { "carrier": "cookie", "name": "session_id", "source": "persona_vault", "hash": "sha256:9f2a..." }
  ]
}`,
  },
  {
    num: '08',
    badge: 'Single clock',
    title: 'Timing & Race Coordination',
    summary:
      'Stamps every event on one shared clock, fires synchronized race bursts, and measures exact delay doses.',
    pills: ['Shared clock', 'kovo.sync', 'Quiet window', 'Delay doses'],
    detailLead:
      'Race conditions and time-based injections fail when requests drift or overlap with noisy background traffic. Kovo coordinates exact release barriers and stamps every HTTP call and sensor event on one monotonic clock.',
    bullets: [
      '<strong>Synchronized bursts:</strong> kovo.sync() holds N requests and releases them together on the same tick, then compares against a clean serial run.',
      '<strong>Quiet windows:</strong> Confirms no unrelated write ran during a race or database diff bracket.',
      '<strong>Delay doses:</strong> Sends randomized 0×, 1×, and 2× sleep delays to confirm blind time-based SQL injection without timing noise.',
    ],
    exampleTitle: 'Example: Synchronized burst release record',
    exampleLang: 'json',
    exampleCode: `{
  "releaseTick": 210,
  "releasedRequests": ["ex-race-1", "ex-race-2"],
  "exclusiveWindow": true,
  "unrelatedMutationsInWindow": 0
}`,
  },
  {
    num: '09',
    badge: 'Isolation stamp',
    title: 'Environment Isolation',
    summary:
      'Records whether each test ran on its own private copy of the app or on a shared one, plus whether sensors stayed complete.',
    pills: ['Private copy', 'Shared app', 'Complete sensors'],
    detailLead:
      'Every recorded snapshot carries an environment stamp so the kernel knows whether a single round is sufficient (private copy) or whether a second independent round is required (shared or live app).',
    bullets: [
      '<strong>Private copy:</strong> The app and its data, copied for this test alone in Docker or from a VM snapshot; usually confirms Tier 1 in one round.',
      '<strong>Shared app:</strong> The lab of an install with <code>kovo setup</code>, a live app, or one Kovo cannot copy; enforces a second independent confirmation round and strict tainted-state checks.',
      '<strong>Sensor completeness:</strong> If any database or callback sensor dropped mid-round, the stamp marks it incomplete and fails closed.',
    ],
    exampleTitle: 'Example: Environment isolation stamp',
    exampleLang: 'json',
    exampleCode: `{
  "environment": "private_copy",
  "copyId": "copy-acme-03",
  "sensorsComplete": true,
  "sessionCustody": "isolated"
}`,
  },
]

export class KovoFactCards extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true
    this._openIdx = null
    this._liveMints = null
    this.renderView()
    this.loadLiveMints()
    this._onKey = e => {
      if (e.key === 'Escape' && this._openIdx !== null) this.navigateTo(null)
    }
    document.addEventListener('keydown', this._onKey)
  }

  disconnectedCallback() {
    if (this._onKey) document.removeEventListener('keydown', this._onKey)
  }

  async loadLiveMints() {
    try {
      const r = await fetch('./data/generated.json')
      if (!r.ok) return
      const data = await r.json()
      if (Array.isArray(data.sdk?.mints)) {
        this._liveMints = data.sdk.mints
        if (this._openIdx === 5) this.renderView()
      }
    } catch {}
  }

  navigateTo(nextIdx) {
    const prevIdx = this._openIdx
    if (prevIdx === nextIdx) return

    const run = () => {
      this._openIdx = nextIdx
      this.renderView()
    }

    if (typeof document.startViewTransition === 'function') {
      // Tag the outgoing card or hero panel so the browser morphs it seamlessly
      if (prevIdx === null && nextIdx !== null) {
        const srcCard = this.querySelector(`.hf-card-btn[data-idx="${nextIdx}"]`)
        if (srcCard) srcCard.style.viewTransitionName = 'fact-hero'
      }
      const vt = document.startViewTransition(() => {
        run()
        if (nextIdx === null && prevIdx !== null) {
          const dstCard = this.querySelector(`.hf-card-btn[data-idx="${prevIdx}"]`)
          if (dstCard) dstCard.style.viewTransitionName = 'fact-hero'
        }
      })
      vt.finished.finally(() => {
        for (const el of this.querySelectorAll('[style*="view-transition-name"]')) {
          el.style.viewTransitionName = ''
        }
      })
    } else {
      run()
    }
  }

  renderView() {
    if (this._openIdx === null) {
      this.innerHTML = `
        <div class="hf-grid" id="hf-grid" aria-label="Nine categories of facts Kovo records">
          ${FACT_CATEGORIES.map(
            (cat, i) => `
              <button type="button" class="hf-card hf-card-btn" data-idx="${i}">
                <div class="hf-card-top">
                  <span class="hf-num">${cat.num}</span>
                  <span class="hf-card-meta">
                    <span class="cloc">${esc(cat.badge)}</span>
                    <span class="hf-chev" aria-hidden="true">&rarr;</span>
                  </span>
                </div>
                <h3>${esc(cat.title)}</h3>
                <p>${esc(cat.summary)}</p>
                <div class="hf-pills">
                  ${cat.pills.map(p => `<span class="hf-pill">${esc(p)}</span>`).join('')}
                </div>
              </button>
            `,
          ).join('')}
        </div>
      `
      this.querySelectorAll('.hf-card-btn').forEach(btn => {
        btn.addEventListener('click', () => this.navigateTo(Number(btn.dataset.idx)))
      })
      return
    }

    const cat = FACT_CATEGORIES[this._openIdx]
    const prevIdx = (this._openIdx - 1 + FACT_CATEGORIES.length) % FACT_CATEGORIES.length
    const nextIdx = (this._openIdx + 1) % FACT_CATEGORIES.length
    const mintsHtml =
      cat.autoMints && this._liveMints
        ? `<div class="hf-mints-list">
            <div class="hf-sub-head">All ${this._liveMints.length} live <code>kovo.mint()</code> generators (<a href="./sdk.html#mints">full SDK docs &rarr;</a>)</div>
            <div class="hf-pills">
              ${this._liveMints.map(m => `<a class="hf-pill link" href="./sdk.html#mint-${esc(m.kind)}">${esc(m.kind)}</a>`).join('')}
            </div>
          </div>`
        : ''
    const bulletsHtml = cat.bullets
      ? `<ul class="hf-detail-list">${cat.bullets.map(b => `<li>${b}</li>`).join('')}</ul>`
      : ''

    this.innerHTML = `
      <div class="hf-hero-view" style="view-transition-name: fact-hero;">
        <div class="hf-hero-nav">
          <button type="button" class="hf-back-btn" id="hf-back">&larr; All 9 categories</button>
          <div class="hf-step-nav">
            <button type="button" class="fs-btn" id="hf-prev">&larr; ${esc(FACT_CATEGORIES[prevIdx].title)}</button>
            <button type="button" class="fs-btn" id="hf-next">${esc(FACT_CATEGORIES[nextIdx].title)} &rarr;</button>
          </div>
        </div>
        <div class="hf-hero-head">
          <div class="hf-hero-kicker">
            <span class="hf-num">${cat.num}</span>
            <span class="cloc">${esc(cat.badge)}</span>
          </div>
          <h3>${esc(cat.title)}</h3>
          <p class="hf-detail-lead">${esc(cat.detailLead)}</p>
          <div class="hf-pills">
            ${cat.pills.map(p => `<span class="hf-pill">${esc(p)}</span>`).join('')}
          </div>
        </div>
        <div class="hf-hero-body">
          ${bulletsHtml}
          ${mintsHtml}
          <div class="hf-detail-ex">
            <div class="hf-sub-head">${esc(cat.exampleTitle)}</div>
            <pre><code class="language-${cat.exampleLang}">${esc(cat.exampleCode)}</code></pre>
          </div>
        </div>
      </div>
    `

    this.querySelector('#hf-back')?.addEventListener('click', () => this.navigateTo(null))
    this.querySelector('#hf-prev')?.addEventListener('click', () => this.navigateTo(prevIdx))
    this.querySelector('#hf-next')?.addEventListener('click', () => this.navigateTo(nextIdx))
    highlightAllCode(this)
  }
}

customElements.define('kovo-fact-cards', KovoFactCards)
