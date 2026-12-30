// <kovo-coverage-matrix> — Doc 02 Interactive Limitations Coverage Matrix
// Floating smart-positioned Hovercard (no modal/backdrop) + Fullscreen toggle.

import { esc } from './highlight.js'

const ITEMS = {
  postgres: {
    title: 'PostgreSQL',
    tier: 'full',
    status: 'Full Support · Run From Repository',
    effort: 'Supported',
    impact:
      'With Kovo run from its repository and the app in Docker: full catalog reads, row-diff sensors, zero-row write detection, and a private database copy per round. An install with kovo setup neither reads nor copies the database.',
    work: 'Already supported. Remaining edge work is minor dialect parity for unusual extensions or custom triggers.',
  },
  mysql: {
    title: 'MySQL / MariaDB',
    tier: 'full',
    status: 'Full Support · Run From Repository',
    effort: 'Supported',
    impact:
      'With Kovo run from its repository and the app in Docker: full catalog inspection, row-diff sensors, and a private database copy per round. An install with kovo setup neither reads nor copies the database.',
    work: 'Already supported. Only niche storage engines or non-standard SQL modes need incremental fixes.',
  },
  sqlite: {
    title: 'SQLite',
    tier: 'part',
    status: 'Partial / Conditional',
    effort: 'Complexity: M',
    impact:
      'With Kovo run from its repository and the app in Docker: file-backed SQLite works well, but SQLite on tmpfs or owned by root gets no private copy, and live statement-journal taps cannot observe copies. An install with kovo setup neither reads nor copies the database.',
    work: 'Add tmpfs snapshot copy-out, unprivileged UID remapping for root-owned DB files, and per-copy journal forwarding.',
  },
  mongo: {
    title: 'MongoDB / DocumentDB',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: L',
    impact:
      'No database row-diff sensors: write-only mutations without an HTTP readback endpoint cannot prove a change and are dropped.',
    work: 'Add a document-store diff sensor.',
  },
  redis: {
    title: 'Redis / Valkey (Primary State)',
    tier: 'none',
    status: 'Unsupported · Med-High Recall Drop',
    effort: 'Complexity: M–L',
    impact:
      'No database sensor driver. Sessions, rate-limit counters, feature flags, or queues stored solely in Redis are invisible to DB row-diff brackets.',
    work: 'Add a Redis keyspace snapshot/diff sensor.',
  },
  mssql: {
    title: 'MSSQL / Oracle DB',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: L',
    impact:
      'Unsupported wire startup protocol. Enterprise .NET/Java apps on SQL Server or Oracle lose all DB sensors.',
    work: 'Add TDS / Oracle wire codecs, SQL dialect drivers for system catalogs, and container image support.',
  },
  nosql: {
    title: 'DynamoDB / Firestore / NoSQL',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: XL',
    impact:
      'Also includes Convex, Cassandra, ScyllaDB, Elasticsearch, ClickHouse, and Neo4j. No dialect driver or row-diff brackets—blind writes fail closed.',
    work: 'High fragmentation across vendors and local emulators. Best solved with per-engine diff adapters.',
  },
  stripe: {
    title: 'Stripe · GitHub · AWS S3 · Supabase',
    tier: 'full',
    status: 'Full Support (Offline Lab)',
    effort: 'Supported',
    impact:
      'Stripe (60/60 core calls), GitHub REST/OAuth (14/14), AWS S3 (23 calls), and local Supabase run fully offline.',
    work: 'Already supported. Minor long-tail gaps remain (Stripe Connect Express hosted UIs, GitHub GraphQL v4, hosted Edge Functions).',
  },
  clerk: {
    title: 'Clerk',
    tier: 'part',
    status: 'Partial · High Auth Impact',
    effort: 'Complexity: M',
    impact:
      'Backend REST API passes, but Frontend API browser widgets, Svix user.created webhooks, and session token minting fail or are missing.',
    work: 'Extend the Emulate compatibility layer with Clerk Frontend API routes, JWKS session signing, and signed Svix webhooks.',
  },
  slack: {
    title: 'Slack & Resend',
    tier: 'part',
    status: 'Partial · Webhook Gaps',
    effort: 'Complexity: S–M',
    impact:
      'Slack Web API works but signed inbound Events API callbacks are missing. Resend sending works, but management endpoints and unverified-domain errors are missing.',
    work: 'Add signed Slack Events API callbacks and missing Resend management routes to the offline compatibility layer.',
  },
  fakes: {
    title: 'mock-smtp & mock-idp',
    tier: 'part',
    status: 'Partial · Plaintext Only',
    effort: 'Complexity: S–M',
    impact:
      'mock-smtp has no TLS or login; mock-idp is plain HTTP OIDC. Client libraries that enforce STARTTLS or HTTPS-only issuers fail unless relaxed.',
    work: 'Generate a per-lab internal CA injected into app containers, then enable STARTTLS/AUTH on mock-smtp and HTTPS on mock-idp.',
  },
  awsmissing: {
    title: 'AWS SQS / STS / KMS / Cognito',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: L',
    impact:
      'Only S3 works offline today. Async SQS workers, KMS encryption boundaries, STS caller checks, and Cognito auth fail offline.',
    work: 'Add AWS JSON-protocol handlers to the offline compatibility layer behind bogus-credential rejection gates.',
  },
  unemulated: {
    title: 'Auth0 / WorkOS / Plaid / Twilio / AI',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: XL',
    impact:
      'Also includes Firebase Auth, Shopify, Salesforce, SendGrid, Postmark, Cloudflare R2/D1, LaunchDarkly, and SDKs with hardcoded URLs. Gated routes stay untested.',
    work: 'Unbounded vendor long tail. Requires per-vendor emulators plus optional lab DNS/TLS routing for hardcoded SDK hosts.',
  },
  graph10: {
    title: '10 Supported Languages (kovo-graph)',
    tier: 'full',
    status: 'Full Support',
    effort: 'Supported',
    impact:
      'TypeScript, JavaScript, Python, Java, PHP, Go, Ruby, Rust, C#, and C/C++ have full Tree-sitter AST call graphs, symbol resolution, and route extraction.',
    work: 'Already supported.',
  },
  langgap: {
    title: 'Kotlin / Swift / Elixir / Scala / Dart',
    tier: 'part',
    status: 'Partial · Text Search Fallback',
    effort: 'Complexity: S–M / lang',
    impact:
      'Also Clojure, Haskell, Lua, Perl, Groovy, Zig, Solidity. Workers still read files via ripgrep, so scanning works, but losing call graphs lowers route discovery on large repos.',
    work: 'Straightforward per language: bundle the Tree-sitter grammar and map AST field roles.',
  },
  closedsrc: {
    title: 'Closed-Source / No Repo Mount',
    tier: 'none',
    status: 'Unsupported for Tier 2 · High Recall Drop',
    effort: 'Intentional / XL',
    impact:
      'Black-box scans still run Tier 1 proofs, but lose source-guided discovery and 100% of Tier 2 policy review (which requires live executable code citations).',
    work: 'Tier 2 cannot cite policy code it cannot read. Black-box runs stay strictly on Tier 1.',
  },
  extpolicy: {
    title: 'External Policy (Gateway / IaC)',
    tier: 'none',
    status: 'Unsupported · Med Recall Drop',
    effort: 'Complexity: M',
    impact:
      'Tier 2 verifies executable code inside the mounted repo. Authorization enforced solely in external API gateways, WAFs, or separate Terraform/OPA repos cannot be cited.',
    work: 'Support multi-repo / IaC mounts and add parsers for OPA Rego, Envoy/Kong YAML, and Terraform policy blocks.',
  },
  wire: {
    title: 'HTTP/2 · GraphQL · WebSockets · SSE',
    tier: 'full',
    status: 'Full Support',
    effort: 'Supported',
    impact:
      'Full HTTP/1.1 & HTTP/2, JSON/forms/multipart, GraphQL, WebSockets, SSE, and Chromium, however you run Kovo.',
    work: 'Already supported.',
  },
  setupinstall: {
    title: 'Installs With kovo setup',
    tier: 'part',
    status: 'Partial · One Shared Lab',
    effort: 'Built, Turned Off',
    impact:
      'On Linux, macOS and Windows alike, tests run on the one running lab: no VM snapshots and no fresh containers. Kovo confirms a bug in two rounds with new tracker strings. It cannot confirm races over a balance or stock, or changes that only the database shows.',
    work: 'Private copies of these labs exist in the code but are turned off.',
  },
  vmsnapshots: {
    title: 'VM Snapshots (Linux With KVM)',
    tier: 'part',
    status: 'Partial · Prepared Linux Machines',
    effort: 'Complexity: L',
    impact:
      'Only when Kovo runs from its repository on Linux with KVM (x86_64 or ARM64), with the snapshot files and guest image set up by hand. Elsewhere, Kovo run from its repository makes slower private copies in fresh Docker containers.',
    work: 'Support Apple virtualization, and set up the snapshot files without a manual step.',
  },
  flattenants: {
    title: 'Multi-Agency Tenants (B2B2B)',
    tier: 'part',
    status: 'Partial · Flat Tenant Model',
    effort: 'Complexity: M',
    impact:
      'Tenants are modeled as one flat string and roles compare only inside one tenant. Multi-agency hierarchies (Agency A accessing Agency B’s clients) go untested across agencies.',
    work: 'Upgrade account custody and kernel checks from a flat tenant string to hierarchical tenant paths.',
  },
  webauthn: {
    title: 'WebAuthn / Hardware MFA / CAPTCHA',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: M (lab) / Intentional',
    impact:
      'Passkeys, hardware 2FA without a seeded secret, and CAPTCHAs/Turnstile block automated sign-in for isolated test accounts—locking out authenticated routes.',
    work: 'In local labs: Playwright virtual WebAuthn + seeded TOTP support. Live CAPTCHAs and anti-bot gates are intentionally never bypassed.',
  },
  prod: {
    title: 'Production Live Scans',
    tier: 'none',
    status: 'Read-Only Guardrail · High Recall Drop',
    effort: 'Intentional Safety Boundary',
    impact:
      'Production scans run strictly read-only, refuse state-changing proofs, cap at 10 RPS, pause for human approval on risky writes, and have zero DB sensors, private copies, or mocks.',
    work: 'Deliberate safety guardrail ("won’t break prod"). Run an offline local lab or ephemeral staging clone for full recall.',
  },
  grpc: {
    title: 'gRPC / Protobuf / Binary RPCs',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: L',
    impact:
      'Also Thrift, Cap’n Proto, raw TCP/UDP daemons, MQTT, and AMQP. Wire codecs cannot parse or mutate binary RPC frames.',
    work: 'Add HTTP/2 gRPC framing + Protobuf descriptor codecs to the broker, SDK, and lossless wire ledger.',
  },
  wasmcrypto: {
    title: 'Client WASM / E2EE Request Signing',
    tier: 'none',
    status: 'Unsupported · High Recall Drop',
    effort: 'Complexity: M–L',
    impact:
      'Apps that encrypt or sign requests inside obfuscated browser JS/WASM break direct fetch swaps unless every test runs through full Playwright UI flows.',
    work: 'Add Playwright-level request signing hooks or an optional lab-mode client signing helper.',
  },
  asyncjobs: {
    title: 'Delayed Crons / External Batch Jobs',
    tier: 'none',
    status: 'Unsupported · Med Recall Drop',
    effort: 'Complexity: M–L',
    impact:
      'Bugs whose side effects fire only inside nightly cron jobs, external ETL pipelines, or human review queues outside a proof round cannot produce runtime evidence.',
    work: 'Add lab job-flush and clock-advance hooks so proof scripts can trigger queued workers deterministically inside a private copy.',
  },
}

const ROWS = [
  {
    label: 'Databases',
    sub: 'Row diffs & copies',
    full: [
      ['postgres', 'PostgreSQL'],
      ['mysql', 'MySQL / MariaDB'],
    ],
    part: [['sqlite', 'SQLite']],
    none: [
      ['mongo', 'MongoDB'],
      ['redis', 'Redis / Valkey'],
      ['mssql', 'MSSQL / Oracle'],
      ['nosql', 'DynamoDB / NoSQL'],
    ],
  },
  {
    label: 'Third-Party SaaS',
    sub: 'Offline lab mocks',
    full: [['stripe', 'Stripe · GitHub · S3 · Supabase']],
    part: [
      ['clerk', 'Clerk'],
      ['slack', 'Slack & Resend'],
      ['fakes', 'mock-smtp / mock-idp'],
    ],
    none: [
      ['awsmissing', 'AWS SQS / KMS / Cognito'],
      ['unemulated', 'Auth0 / WorkOS / Plaid / Twilio / AI'],
    ],
  },
  {
    label: 'Languages & Repo',
    sub: 'Code graph & Tier 2',
    full: [['graph10', 'TS/JS · Py · Java · Go · PHP · Rb · Rs · C# · C++']],
    part: [['langgap', 'Kotlin / Swift / Elixir / Scala / Dart']],
    none: [
      ['closedsrc', 'Closed-Source (no repo)'],
      ['extpolicy', 'External Policy (IaC / WAF)'],
    ],
  },
  {
    label: 'Runtime & Wire',
    sub: 'Copies, Auth, Protocols',
    full: [['wire', 'HTTP/2 · GQL · WS/SSE']],
    part: [
      ['setupinstall', 'Installs with kovo setup'],
      ['vmsnapshots', 'VM snapshots'],
      ['flattenants', 'Multi-Agency Tenants'],
    ],
    none: [
      ['webauthn', 'WebAuthn / MFA / CAPTCHA'],
      ['prod', 'Production Live Scans'],
      ['grpc', 'gRPC / Binary RPCs'],
      ['wasmcrypto', 'Client WASM / E2EE'],
      ['asyncjobs', 'Async Crons / Batch'],
    ],
  },
]

export class KovoCoverageMatrix extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true

    const renderBtns = (list, cls) =>
      list
        .map(
          ([k, lbl]) =>
            `<button type="button" class="cov-item ${cls}" data-key="${k}">${esc(lbl)}</button>`,
        )
        .join('')

    this.innerHTML = `
      <div class="cov-matrix-wrap" id="cov-matrix" aria-label="Interactive support and limitations matrix">
        <div class="cov-fs-bar">
          <span>Figure 1 — Platform Support &amp; Roadmap Matrix (hover any item for details)</span>
          <button type="button" class="fs-btn" id="cov-fs-btn">Fullscreen</button>
        </div>
        <div class="cov-matrix-hdr">
          <div class="h-surf">Surface</div>
          <div class="h-full">Supported Today</div>
          <div class="h-part">Partial / In Progress</div>
          <div class="h-none">On Roadmap (Not Yet Supported)</div>
        </div>
        ${ROWS.map(
          r => `
            <div class="cov-row">
              <div class="cov-row-label">${esc(r.label)}<span>${esc(r.sub)}</span></div>
              <div class="cov-cell">${renderBtns(r.full, 'full')}</div>
              <div class="cov-cell">${renderBtns(r.part, 'part')}</div>
              <div class="cov-cell">${renderBtns(r.none, 'none')}</div>
            </div>
          `,
        ).join('')}
      </div>
    `

    const wrap = this.querySelector('#cov-matrix')
    const fsBtn = this.querySelector('#cov-fs-btn')
    const buttons = [...this.querySelectorAll('.cov-item')]

    let cardEl = null
    let hideTimer = null
    let currentBtn = null
    let covBackdrop = null

    const clearHide = () => {
      if (hideTimer) {
        clearTimeout(hideTimer)
        hideTimer = null
      }
    }
    const removeCard = () => {
      clearHide()
      if (cardEl) {
        cardEl.remove()
        cardEl = null
      }
      if (currentBtn) {
        currentBtn.classList.remove('selected')
        currentBtn = null
      }
    }
    const scheduleHide = () => {
      clearHide()
      hideTimer = setTimeout(removeCard, 120)
    }

    const showHovercard = btn => {
      const it = ITEMS[btn.dataset.key]
      if (!it) return
      clearHide()
      if (currentBtn && currentBtn !== btn) currentBtn.classList.remove('selected')
      currentBtn = btn
      btn.classList.add('selected')

      if (!cardEl) {
        cardEl = document.createElement('div')
        cardEl.setAttribute('role', 'tooltip')
        cardEl.addEventListener('mouseenter', clearHide)
        cardEl.addEventListener('mouseleave', scheduleHide)
        document.body.appendChild(cardEl)
      }

      cardEl.className = `hovercard ${it.tier}`
      cardEl.innerHTML = `
        <div class="hc-head">
          <div class="hc-top-row">
            <span class="hc-kicker ${it.tier}">${esc(it.status)}</span>
            <span class="hc-effort">${esc(it.effort)}</span>
          </div>
          <h4 class="hc-title">${esc(it.title)}</h4>
        </div>
        <div class="hc-body">
          <div class="hc-sec">
            <h4>Impact of Missing Support</h4>
            <p>${esc(it.impact)}</p>
          </div>
          <div class="hc-sec">
            <h4>Work &amp; Complexity to Support</h4>
            <p>${esc(it.work)}</p>
          </div>
        </div>
      `

      const r = btn.getBoundingClientRect()
      const vw = window.innerWidth
      const vh = window.innerHeight
      const pad = 12
      const gap = 8
      cardEl.style.left = '0px'
      cardEl.style.top = '0px'
      const cw = cardEl.offsetWidth
      const ch = cardEl.offsetHeight

      let left = r.left
      if (left + cw > vw - pad) left = vw - pad - cw
      if (left < pad) left = pad

      let top = r.bottom + gap
      if (top + ch > vh - pad) {
        const above = r.top - ch - gap
        top = above >= pad ? above : Math.max(pad, vh - pad - ch)
      }
      cardEl.style.left = `${Math.round(left)}px`
      cardEl.style.top = `${Math.round(top)}px`
      requestAnimationFrame(() => cardEl && cardEl.classList.add('visible'))
    }

    buttons.forEach(b => {
      b.addEventListener('mouseenter', () => showHovercard(b))
      b.addEventListener('mouseleave', scheduleHide)
      b.addEventListener('focus', () => showHovercard(b))
      b.addEventListener('blur', scheduleHide)
      b.addEventListener('click', () => showHovercard(b))
    })

    const exitFs = () => {
      wrap.classList.remove('is-fullscreen')
      covBackdrop?.remove()
      covBackdrop = null
      fsBtn.textContent = 'Fullscreen'
      document.body.style.overflow = ''
    }

    fsBtn.addEventListener('click', () => {
      if (wrap.classList.contains('is-fullscreen')) {
        exitFs()
        return
      }
      covBackdrop = document.createElement('div')
      covBackdrop.className = 'fs-backdrop'
      covBackdrop.addEventListener('click', exitFs)
      document.body.appendChild(covBackdrop)
      wrap.classList.add('is-fullscreen')
      fsBtn.textContent = 'Exit Fullscreen (Esc)'
      document.body.style.overflow = 'hidden'
    })

    window.addEventListener('scroll', removeCard, { passive: true })
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        if (cardEl) removeCard()
        else if (wrap.classList.contains('is-fullscreen')) exitFs()
      }
    })
  }
}

customElements.define('kovo-coverage-matrix', KovoCoverageMatrix)
