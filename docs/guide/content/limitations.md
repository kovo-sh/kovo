---
id: roadmap
title: Kovo Platform Roadmap
subtitle: What Kovo supports today and what is on the roadmap.
prevLabel: Usage
prevHref: ./usage.html
nextLabel: Vulnerability Types
nextHref: ./vulnerabilities.html
---

<kovo-coverage-matrix></kovo-coverage-matrix>

## 1. Databases {#databases}

Kovo can compare database rows before and after a request only when it runs [from its repository](#runtimes) and your app runs in Docker on the same machine. This covers three SQL databases:
**PostgreSQL**, **MySQL / MariaDB**, and file-backed **SQLite**.
Other primary datastores can still be tested through HTTP responses, but write-only mutations without a readback endpoint cannot be verified yet.

In an install with `kovo setup`, Kovo does not read the lab's database, whichever one it is. A change counts as proved only when the app shows it in its answers.

<kovo-example title-html="Example: Why write-only bugs on MongoDB or Redis are harder to prove today" tag="Non-SQL gap" caption="When an endpoint writes to MongoDB or Redis and returns an empty <code>204 No Content</code> with no GET endpoint exposing the changed field:">
<pre><code class="language-kovo">1. Request:         The endpoint writes to MongoDB and answers 204 with an empty body.
2. Row-diff check:  No database diff sensor exists to confirm a document changed.
3. Result:          Without an HTTP readback showing the change, Kovo drops the lead rather than guessing.</code></pre>
</kovo-example>

- **On the roadmap:** MongoDB, DocumentDB, Redis/Valkey/Memcached (when used as primary storage), SQL Server (MSSQL), Oracle, DynamoDB, Firestore, Convex, Cassandra, ClickHouse, Neo4j, and Elasticsearch.
- **SQLite edge cases:** SQLite files stored on a temporary RAM disk (`tmpfs`) or owned by root cannot be snapshotted cleanly yet.
- **In-memory apps:** A private copy starts without anything the app keeps only in memory, so a test cannot rely on such records there.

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

## 4. Private Copies {#runtimes}

A test is cleanest on its own private copy of your app and its data, because no other test can touch that copy. Whether Kovo can make one depends on how you run Kovo:

<div class="rfd-table-wrap">
  <table class="rfd-table">
    <thead>
      <tr>
        <th>How you run Kovo</th>
        <th>What a test runs on</th>
        <th>What confirms a Tier 1 bug</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Installed with <code>kovo setup</code></strong> (Linux, macOS or Windows)</td>
        <td>The one running lab, which all tests share. No VM snapshots and no fresh containers.</td>
        <td>Two rounds on that lab</td>
      </tr>
      <tr>
        <td><strong>From its repository</strong>, with your app in Docker on the same machine</td>
        <td>A private copy in fresh Docker containers</td>
        <td>One round on the copy</td>
      </tr>
      <tr>
        <td><strong>From its repository on a prepared Linux machine</strong>: KVM, plus the snapshot files and guest image set up by hand (<code>x86_64</code> or ARM64)</td>
        <td>A clone of a VM snapshot, which starts faster than fresh containers</td>
        <td>One round on the clone. A bug about guessable IDs or tokens needs a second round, in fresh containers.</td>
      </tr>
    </tbody>
  </table>
</div>

- **Two rounds:** Kovo runs the whole script again from its first line, with new tracker strings. Both rounds must prove the bug on their own, or Kovo does not confirm it. Both use the same running app; nothing restarts in between.
- **Why an install makes no copies:** The Kovo server runs in a container of its own, without KVM and without the access to Docker that copying a lab takes. Kovo started with Docker Compose runs the same server, so it makes none either. Code for private copies of `kovo setup` labs exists, but it is turned off.
- **Where Kovo itself runs is another matter:** `kovo setup` puts Kovo and your lab in Docker or in a virtual machine of Kovo's own, which can use KVM. That does not give tests VM snapshots.

Without private copies, tests share one app and its data. This is what changes:

- **Waiting and skips:** A test that needs the app to itself waits for its turn. When another test changes the same data in the meantime, Kovo drops the result.
- **Deletes while exploring:** Before a proof, Kovo sends no request that it classes as destructive, such as deleting seeded data or changing a role or password. Proof scripts can still send one.
- **Races over a number:** Spending a balance twice or overselling stock is not confirmed, because that proof compares two private copies.
- **Scripts that ask for a copy:** `kovo.fork` stops with an error.

Some tests stay on the running app even where Kovo can make copies, and then need two rounds: those that wait for a callback from your app, and those that use more than one site address.

<kovo-example title-html="View all {{UNFORKABLE_COUNT}} setups that get no private copy (auto-synced)" tag="Auto-synced" caption="Extracted directly from the rules Kovo uses to decide whether an app can be copied.">
{{UNFORKABLE_TOPOLOGIES}}
</kovo-example>

## 5. Auth & Protocols {#protocols}

- **Flat tenant model:** Test accounts currently model one tenant level and compare roles within a single tenant. Nested multi-agency hierarchies (such as Agency A staff accessing Agency B's client organizations) are on the roadmap.
- **Interactive login & anti-bot walls:** Passkeys (WebAuthn), hardware MFA without a seeded test secret, and CAPTCHAs/Turnstile block automated sign-in. Kovo never bypasses anti-bot gates.
- **Production live scans:** Live production scans stay strictly read-only, refuse state-changing tests, cap request rates at 10 requests per second, and use no database reads, private copies or mocks by design.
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
        <tr><td><span class="tag-mono">Database</span></td><td>MongoDB, Redis (primary), MSSQL, Oracle, DynamoDB, Firestore, Convex, Cassandra, Elasticsearch, ClickHouse, Neo4j</td><td><span class="tag-mono err">High</span> — no row-diff sensors</td></tr>
        <tr><td><span class="tag-mono">Database</span></td><td>SQLite on temporary RAM disk or owned by root</td><td><span class="tag-mono warn">Med</span> — no private copy</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>AWS SQS, STS, KMS, and Cognito offline mocks</td><td><span class="tag-mono err">High</span> — offline queues and auth routes stay untested</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>Clerk browser widgets, session token minting, and Svix webhooks</td><td><span class="tag-mono err">High</span> — onboarding and login flows incomplete offline</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>Slack signed inbound Events API and Resend management endpoints</td><td><span class="tag-mono warn">Med</span> — webhook handlers stay unexercised</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>Unmocked vendors (WorkOS, Auth0, Firebase, Plaid, Shopify, Twilio, AI, hardcoded URLs)</td><td><span class="tag-mono err">High</span> — vendor-gated routes skipped offline</td></tr>
        <tr><td><span class="tag-mono">SaaS</span></td><td>TLS / auth support on local fake SMTP and HTTPS on local fake OIDC</td><td><span class="tag-mono warn">Med</span> — strict TLS/HTTPS client SDKs fail locally</td></tr>
        <tr><td><span class="tag-mono">Language</span></td><td>Call-graph indexing for Kotlin, Swift, Elixir, Scala, Dart, Clojure, Haskell, Lua, Perl, Groovy, Zig, Solidity</td><td><span class="tag-mono warn">Med</span> — falls back to plain text search</td></tr>
        <tr><td><span class="tag-mono">Visibility</span></td><td>Black-box scans without mounted source code</td><td><span class="tag-mono err">High</span> — no Tier 2 policy review and weaker discovery</td></tr>
        <tr><td><span class="tag-mono">Database</span></td><td>Row diffs in an install with <code>kovo setup</code></td><td><span class="tag-mono err">High</span> — a change is proved only when the app shows it</td></tr>
        <tr><td><span class="tag-mono">Runtime</span></td><td>Private copies in an install with <code>kovo setup</code></td><td><span class="tag-mono err">High</span> — tests share one running lab and need two rounds</td></tr>
        <tr><td><span class="tag-mono">Runtime</span></td><td>VM snapshots without a prepared Linux machine with KVM</td><td><span class="tag-mono warn">Med</span> — from the repository, slower copies in fresh Docker containers</td></tr>
        <tr><td><span class="tag-mono">Runtime</span></td><td>{{UNFORKABLE_COUNT}} setups that get no private copy (such as hardcoded DB URLs and shared folders)</td><td><span class="tag-mono err">High</span> — tests share one app, wait for each other and are dropped more often</td></tr>
        <tr><td><span class="tag-mono">Auth</span></td><td>Nested multi-agency tenant hierarchies (B2B2B)</td><td><span class="tag-mono warn">Med</span> — cross-agency boundaries untested</td></tr>
        <tr><td><span class="tag-mono">Auth</span></td><td>Passkeys (WebAuthn), hardware MFA, and anti-bot CAPTCHAs</td><td><span class="tag-mono err">High</span> — automated test sign-in blocked</td></tr>
        <tr><td><span class="tag-mono">Live App</span></td><td>Production live scans (read-only guardrail, 10 RPS cap, no private copies)</td><td><span class="tag-mono err">High</span> — state-changing tests blocked by design</td></tr>
        <tr><td><span class="tag-mono">Protocol</span></td><td>gRPC/Protobuf, Thrift, TCP/UDP, MQTT/AMQP, obfuscated WASM signing, native IPC</td><td><span class="tag-mono err">High</span> — non-HTTP wire protocols unsupported</td></tr>
        <tr><td><span class="tag-mono">Guardrail</span></td><td>Static code-only guesses and delayed nightly/batch jobs</td><td><span class="tag-mono warn">Intentional</span> — live runtime proof required</td></tr>
        <tr><td><span class="tag-mono">Model</span></td><td>Deep 5+ step business logic or custom crypto chains</td><td><span class="tag-mono warn">Med</span> — bounded by single-model reasoning depth</td></tr>
      </tbody>
    </table>
  </div>
</kovo-table-filter>
