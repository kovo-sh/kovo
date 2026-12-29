---
id: roadmap
title: Kovo Platform Roadmap
subtitle: What Kovo supports today and what is on the roadmap.
prevLabel: Overview
prevHref: ./
nextLabel: Vulnerability Types
nextHref: ./vulnerabilities.html
---

<kovo-coverage-matrix></kovo-coverage-matrix>

## 1. Databases {#databases}

Today, Kovo's database snapshots and row-diff tracking cover three SQL databases:
**PostgreSQL**, **MySQL / MariaDB**, and file-backed **SQLite**.
Other primary datastores can still be tested through HTTP responses, but write-only mutations without a readback endpoint cannot be verified yet.

<kovo-example title-html="Example: Why write-only bugs on MongoDB or Redis are harder to prove today" tag="Non-SQL gap" caption="When an endpoint writes to MongoDB or Redis and returns an empty <code>204 No Content</code> with no GET endpoint exposing the changed field:">
<pre><code class="language-kovo">1. Cloning check:   App uses MongoDB, so Kovo runs against the single container without DB snapshots.
2. Row-diff check:  No database diff sensor exists to confirm a document changed.
3. Result:          Without an HTTP readback showing the change, Kovo drops the lead rather than guessing.</code></pre>
</kovo-example>

- **On the roadmap:** MongoDB, DocumentDB, Redis/Valkey/Memcached (when used as primary storage), SQL Server (MSSQL), Oracle, DynamoDB, Firestore, Convex, Cassandra, ClickHouse, Neo4j, and Elasticsearch.
- **SQLite edge cases:** SQLite files stored on a temporary RAM disk (`tmpfs`) or owned by root cannot be snapshotted cleanly yet.
- **In-memory apps:** Apps that keep all state in process RAM cannot be cloned per test, so tests run sequentially and face more state-interference skips.

## 2. Third-Party Mocks {#saas}

Offline test labs isolate your app from real external APIs using built-in local fakes (SMTP mail, local OIDC sign-in, local Supabase) plus offline mocks for common SaaS vendors (auto-synced from source).

{{EMULATE_COMPAT_TABLE}}

<kovo-example title-html="View the {{EMULATE_GAP_COUNT}} specific API calls still missing from offline mocks" tag="Auto-synced gaps" caption="Extracted automatically from Kovo's offline mock compatibility suite on every build.">
{{EMULATE_GAPS_LIST}}
</kovo-example>

- **Not yet mocked offline:** OpenAI/Anthropic, Twilio, Vercel, Linear, Okta, Auth0 hooks, WorkOS, Firebase Auth, Plaid, Shopify, Salesforce, SendGrid, Postmark, Cloudflare Workers/R2/D1, LaunchDarkly, and DocuSign.
- **Hardcoded vendor URLs:** If a third-party SDK cannot be pointed at a local mock via environment variables, Kovo leaves those routes untested rather than patching your app's code.

## 3. Languages {#languages}

Workers can search any text repository with ripgrep (`rg`), so every language can be scanned. Structured call-graph navigation (`kovo-graph`) currently supports **{{LANG_COUNT}} languages** (auto-extracted from source): {{LANG_LIST}}.

- **Languages using text search only:** Kotlin, Swift, Elixir, Scala, Dart, Clojure, Haskell, Lua, Perl, Groovy, Zig, and Solidity fall back to plain text search, which can reduce route discovery on large codebases.
- **No source access (black-box scans):** Scanning a running app without mounting its repository still runs Tier 1 runtime proofs, but skips source-assisted discovery and all Tier 2 policy reviews.
- **External policy systems:** Tier 2 verifies executable code inside the mounted repository—authorization rules enforced solely in an external API gateway, WAF, or separate infrastructure repo cannot be verified.

## 4. VM Snapshots {#runtimes}

- **Linux `x86_64` virtualization required for fast VM snapshots:** ARM64 Linux, macOS, and Windows/WSL2 currently fall back to slower cold Docker container restarts while ARM64 VM snapshot support rolls out.
- **Single-round vs. two-round checks:** Isolated VM snapshot clones confirm Tier 1 in a single round; shared or live environments without snapshots run two independent rounds for reproducibility.
- **Shared-process sensors:** Out-of-band callback listeners, filesystem drop directories, and multi-origin browser flows pin tests to the live app container, increasing state-interference skips.

<kovo-example title-html="View all {{UNFORKABLE_COUNT}} app setups that skip VM cloning (auto-synced)" tag="Auto-synced" caption="Extracted directly from Kovo's runtime snapshot eligibility rules.">
{{UNFORKABLE_TOPOLOGIES}}
</kovo-example>

## 5. Auth & Protocols {#protocols}

- **Flat tenant model:** Test accounts currently model one tenant level and compare roles within a single tenant. Nested multi-agency hierarchies (such as Agency A staff accessing Agency B's client organizations) are on the roadmap.
- **Interactive login & anti-bot walls:** Passkeys (WebAuthn), hardware MFA without a seeded test secret, and CAPTCHAs/Turnstile block automated sign-in. Kovo never bypasses anti-bot gates.
- **Production live scans:** Live production scans stay strictly read-only, refuse state-changing tests, cap request rates at 10 requests per second, and disable database snapshots and mocks by design.
- **Non-HTTP binary protocols:** gRPC/Protobuf, Thrift, Cap'n Proto, raw TCP/UDP daemons, MQTT/AMQP, obfuscated client-side WASM request signing, WebGL/Canvas UIs, and native desktop/mobile IPC are not supported yet.

## 6. Guardrails {#ceilings}

- **404 never counts as an access refusal:** A `404 Not Found` looks identical for a missing record and a hidden record. When a cross-user test succeeds without a `401` or `403` refusal, Kovo hands it to Tier 2 policy review instead of guessing.
- **Deterministic filter before Tier 2:** Code-only guesses with no live runtime effect, own-account reads, zero-row database writes, and interfering runs are dropped automatically before any reviewer runs.
- **Delayed background jobs:** Bugs whose side effects only happen hours later in a nightly cron or external batch pipeline fall outside a live test window.
- **Multi-hop reasoning depth:** Workers and Tier 2 reviewers run on DeepSeek Flash; deeply nested 5+ step business logic or custom cryptography chains can require better host tooling to uncover reliably.

## 7. Full Matrix {#matrix}

<kovo-table-filter placeholder="Filter roadmap items (e.g. mongo, kotlin, clerk, grpc) — press /">
  <div class="rfd-table-wrap">
    <table class="rfd-table">
      <thead>
        <tr>
          <th>Category</th>
          <th>Roadmap Item / Gap</th>
          <th>Impact Today</th>
        </tr>
      </thead>
      <tbody>
        <tr><td><span class="tag-mono">Database</span></td><td>MongoDB, Redis (primary), MSSQL, Oracle, DynamoDB, Firestore, Convex, Cassandra, Elasticsearch, ClickHouse, Neo4j</td><td><span class="tag-mono err">High</span> — no row-diff sensors or per-test DB clones</td></tr>
        <tr><td><span class="tag-mono">Database</span></td><td>SQLite on temporary RAM disk or owned by root</td><td><span class="tag-mono warn">Med</span> — skips snapshot cloning</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>AWS SQS, STS, KMS, and Cognito offline mocks</td><td><span class="tag-mono err">High</span> — offline queues and auth routes stay untested</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>Clerk browser widgets, session token minting, and Svix webhooks</td><td><span class="tag-mono err">High</span> — onboarding and login flows incomplete offline</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>Slack signed inbound Events API and Resend management endpoints</td><td><span class="tag-mono warn">Med</span> — webhook handlers stay unexercised</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>Unmocked vendors (WorkOS, Auth0, Firebase, Plaid, Shopify, Twilio, AI, hardcoded URLs)</td><td><span class="tag-mono err">High</span> — vendor-gated routes skipped offline</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>TLS / auth support on local fake SMTP and HTTPS on local fake OIDC</td><td><span class="tag-mono warn">Med</span> — strict TLS/HTTPS client SDKs fail locally</td></tr>
        <tr><td><span class="tag-mono">Language</span></td><td>Call-graph indexing for Kotlin, Swift, Elixir, Scala, Dart, Clojure, Haskell, Lua, Perl, Groovy, Zig, Solidity</td><td><span class="tag-mono warn">Med</span> — falls back to plain text search</td></tr>
        <tr><td><span class="tag-mono">Visibility</span></td><td>Black-box scans without mounted source code</td><td><span class="tag-mono err">High</span> — no Tier 2 policy review and weaker discovery</td></tr>
        <tr><td><span class="tag-mono">Runtime</span></td><td>Fast VM snapshots on ARM64 Linux, macOS, and Windows/WSL2</td><td><span class="tag-mono warn">Med</span> — slower cold container restarts today</td></tr>
        <tr><td><span class="tag-mono">Runtime</span></td><td>{{UNFORKABLE_COUNT}} app setups that prevent VM cloning (hardcoded DB URLs, shared folders, RAM-only apps)</td><td><span class="tag-mono err">High</span> — tests serialize and hit more state interference</td></tr>
        <tr><td><span class="tag-mono">Auth</span></td><td>Nested multi-agency tenant hierarchies (B2B2B)</td><td><span class="tag-mono warn">Med</span> — cross-agency boundaries untested</td></tr>
        <tr><td><span class="tag-mono">Auth</span></td><td>Passkeys (WebAuthn), hardware MFA, and anti-bot CAPTCHAs</td><td><span class="tag-mono err">High</span> — automated test sign-in blocked</td></tr>
        <tr><td><span class="tag-mono">Live App</span></td><td>Production live scans (read-only guardrail, 10 RPS cap, no DB clones)</td><td><span class="tag-mono err">High</span> — state-changing tests blocked by design</td></tr>
        <tr><td><span class="tag-mono">Protocol</span></td><td>gRPC/Protobuf, Thrift, TCP/UDP, MQTT/AMQP, obfuscated WASM signing, native IPC</td><td><span class="tag-mono err">High</span> — non-HTTP wire protocols unsupported</td></tr>
        <tr><td><span class="tag-mono">Guardrail</span></td><td>Static code-only guesses and delayed nightly/batch jobs</td><td><span class="tag-mono warn">Intentional</span> — live runtime proof required</td></tr>
        <tr><td><span class="tag-mono">Model</span></td><td>Deep 5+ step business logic or custom crypto chains</td><td><span class="tag-mono warn">Med</span> — bounded by single-model reasoning depth</td></tr>
      </tbody>
    </table>
  </div>
</kovo-table-filter>
