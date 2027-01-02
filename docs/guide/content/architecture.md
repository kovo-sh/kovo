---
id: overview
title: How Kovo Works
subtitle: AI agents write the tests. Kovo runs them and verifies the proof.
nextLabel: Setup
nextHref: ./setup.html
---

<p class="lead">
  Static scanners drown teams in false positives because they guess from code without running the app.
  AI pentesters hallucinate because you cannot trust an LLM's self-reported findings—or hand it real credentials and raw network access without significant risks.
</p>

<p>
  Kovo splits security testing down the middle: an <strong>untrusted AI agent</strong> reads your code and writes TypeScript tests inside a sealed sandbox,
  while Kovo's <strong>host</strong> runs every test against a private local copy of your app, records what actually happened, and hands verified evidence to the <strong>verdict engine</strong>.
  This gives you the best of both worlds: the reasoning capabilities of AI agents paired with reproducible proof-of-concept scripts that demonstrate the vulnerability so you can verify your fix.
</p>

<figure class="schematic">
  <svg viewBox="0 0 920 278" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Kovo architecture: untrusted AI agent inside trusted host with sensors feeding the verdict engine">
    <defs>
      <marker id="arw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor"/>
      </marker>
    </defs>

    <!-- Outer containment: Trusted Host surrounding the untrusted AI Agent -->
    <rect x="16" y="16" width="568" height="246" rx="12" fill="var(--surface-secondary)" stroke="var(--stroke-accent-secondary)" stroke-width="1.3"/>
    <text x="34" y="42" fill="var(--content-accent)" font-family="var(--font-mono)" font-size="11" font-weight="600" letter-spacing="0.07em">KOVO HOST</text>
    <text x="122" y="42" fill="var(--content-tertiary)" font-family="var(--font-sans)" font-size="11.5">Owns logins, trackers &amp; sensors</text>

    <!-- Inner sealed box: Untrusted AI Agent surrounded by Host -->
    <rect x="34" y="62" width="198" height="178" rx="9" fill="var(--surface-default)" stroke="var(--stroke-default)" stroke-dasharray="5 4" stroke-width="1.3"/>
    <text x="48" y="88" fill="var(--content-notice)" font-family="var(--font-mono)" font-size="10.5" font-weight="600" letter-spacing="0.06em">AI AGENT (SANDBOXED)</text>
    <text x="48" y="118" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="14" font-weight="600">Coding Workers</text>
    <text x="48" y="140" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="12">Read repo</text>
    <text x="48" y="160" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="12">Write proof-of-concepts</text>
    <line x1="48" y1="184" x2="216" y2="184" stroke="var(--stroke-secondary)"/>
    <text x="48" y="206" fill="var(--content-tertiary)" font-family="var(--font-mono)" font-size="10.5">No network &middot; No logins</text>
    <text x="48" y="223" fill="var(--content-tertiary)" font-family="var(--font-mono)" font-size="10.5">Cannot see raw secrets</text>

    <!-- Host runtime: App under test + Sensors -->
    <rect x="298" y="62" width="266" height="78" rx="9" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="314" y="93" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="14" font-weight="600">Your App</text>
    <text x="314" y="115" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="12">Private copy per test, or one shared lab</text>

    <rect x="298" y="162" width="266" height="78" rx="9" fill="var(--surface-default)" stroke="var(--stroke-accent)"/>
    <text x="314" y="193" fill="var(--content-accent)" font-family="var(--font-sans)" font-size="14" font-weight="600">Runtime Sensors</text>
    <text x="314" y="215" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="12">Wire &middot; Browser &middot; Database</text>

    <!-- Right side: Verdict Engine -->
    <rect x="640" y="16" width="264" height="246" rx="12" fill="none" stroke="var(--stroke-default)" stroke-width="1.2"/>
    <text x="658" y="42" fill="var(--content-secondary)" font-family="var(--font-mono)" font-size="11" font-weight="600" letter-spacing="0.07em">VERDICT ENGINE</text>

    <rect x="658" y="62" width="228" height="78" rx="9" fill="var(--surface-default)" stroke="var(--stroke-accent)"/>
    <text x="674" y="92" fill="var(--content-accent)" font-family="var(--font-sans)" font-size="14" font-weight="600">Tier 1 &middot; Kernel</text>
    <text x="674" y="112" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="12">Deterministic &middot; 0 LLM calls</text>
    <text x="674" y="129" fill="var(--content-tertiary)" font-family="var(--font-mono)" font-size="10.5">0.0% FP &middot; Blocks CI</text>

    <rect x="658" y="162" width="228" height="78" rx="9" fill="var(--surface-default)" stroke="var(--warn-line)"/>
    <text x="674" y="192" fill="var(--warn-text)" font-family="var(--font-sans)" font-size="14" font-weight="600">Tier 2 &middot; Policy Reviewer</text>
    <text x="674" y="212" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="12">Reviews intended auth policy</text>
    <text x="674" y="229" fill="var(--content-tertiary)" font-family="var(--font-mono)" font-size="10.5">Fact-checked &middot; Advisory</text>

    <!-- Arrows -->
    <g stroke="var(--content-tertiary)" stroke-width="1.5" fill="none" color="var(--content-tertiary)">
      <path d="M 232 101 L 296 101" marker-end="url(#arw)"/>
      <path d="M 431 140 L 431 160" marker-end="url(#arw)"/>
      <path d="M 564 201 L 610 201 L 610 101 L 656 101" stroke="var(--content-accent)" color="var(--content-accent)" marker-end="url(#arw)"/>
      <path d="M 610 201 L 656 201" stroke="var(--warn)" color="var(--warn)" marker-end="url(#arw)"/>
    </g>
    <text x="264" y="92" text-anchor="middle" fill="var(--content-tertiary)" font-family="var(--font-mono)" font-size="9.5">scripts</text>
    <text x="610" y="221" text-anchor="middle" fill="var(--content-tertiary)" font-family="var(--font-mono)" font-size="9.5">evidence</text>

  </svg>
  <figcaption>
    <span>FIGURE 1 — SANDBOXED AI AGENT INSIDE THE KOVO HOST FEEDING THE VERDICT ENGINE</span>
    <span>Click diagram to view fullscreen</span>
  </figcaption>
</figure>

## 1. Life of a Scan {#life-of-a-scan}

<dl class="gloss-dl life-dl">
  <div class="gloss-item">
    <dt><span class="goal-idx">01</span>Explore &amp; write tests</dt>
    <dd>Sandboxed <strong>AI workers</strong> read your repo, claim uncovered routes from a shared board, and write short TypeScript proof-of-concepts with the <a href="./sdk.html">Kovo SDK</a>.</dd>
  </div>
  <div class="gloss-item">
    <dt><span class="goal-idx">02</span>Run &amp; record</dt>
    <dd>The <strong>host</strong> runs each test on a private copy of your app where it can make one, and otherwise on the one running app (<a href="./roadmap.html#runtimes">which installs make copies</a>). It signs outbound requests with test accounts, inserts unique tracking tokens, and records real HTTP and browser activity, plus database changes where it can read the database.</dd>
  </div>
  <div class="gloss-item">
    <dt><span class="goal-idx">03</span>Prove (Tier 1)</dt>
    <dd>The <strong>kernel</strong> checks those recordings with deterministic rules (no AI) to confirm high-confidence bugs that can safely block CI.</dd>
  </div>
  <div class="gloss-item">
    <dt><span class="goal-idx">04</span>Review (Tier 2)</dt>
    <dd>When one user successfully reads or changes another user's data and the app never returns a 401 or 403, an LLM reviewer checks your source code to see if that access is allowed—and a second check verifies every line it cites.</dd>
  </div>
</dl>

## 2. Walkthroughs {#walkthroughs}

### 2.1 Tier 1 Proof {#wt-tier1}

In `acme-workspace`, saving a team banner renders unescaped HTML on the overview page (stored XSS; template injection works the same way).

<ol class="trace-steps">
  <li>
    <div class="step-head">Worker picks an untested route and reads its handler</div>
    <p class="step-body">
      A worker grabs an open route from the shared board, reads the banner handler in your repo,
      and writes a short proof script with the <a href="./sdk.html">Kovo SDK</a>.
    </p>
    <kovo-example title-html="Example: What <code>kovo-board open</code> looks like" tag="Board view" caption="Raw route status printed by the host so workers never duplicate work.">
<pre><code class="language-kovo">OP  POST /api/teams/:id/banner   open         answered=alice:200          proveAttempts=0  outstanding=authz,sink
OP  POST /api/loans/:id/approve  open         answered=alice:200,bob:200  proveAttempts=1  proberOwnerPairs=bob-&gt;alice
OP  DELETE /api/projects/:id     held_by_you  answered=alice:200,bob:403  refusedPersonas=bob:403  outstanding=authz
DIR src/routes/teams             open         readFiles=1/4  anchoredFiles=2</code></pre>
    </kovo-example>
  </li>

  <li>
    <div class="step-head">Host runs the script against your app</div>
    <p class="step-body">
      In this example the host can make private copies, so the test gets its own copy of the app and cannot affect other tests.
      In an install with <code>kovo setup</code>, it runs on the one lab that all tests share, and a second round has to confirm it.
      It loads the page normally in Chromium, then saves the malicious banner and loads the page again—checking whether the host's unique <a href="./sdk.html#mint-browserExecNonce">execution token</a> actually ran as JavaScript.
    </p>
    <kovo-example open title-html="Example: Stored-XSS proof script (<code>kovo-run --prove</code>)" tag="Proof script" caption="Plain TypeScript using standard Fetch, Playwright, and the <a href='./sdk.html'>Kovo SDK</a>. Logins and tokens are swapped in by the host (<a href='#proof-universes'>step through the scrubber below</a>).">

<pre><code class="language-ts">const alice = kovo.user('alice')
const bob   = kovo.user('bob')
const token = kovo.mint('browserExecNonce')
const call  = `__kovoAttestExecution('${token}')`

const saveBanner = (banner: string) =&gt;
  alice.fetch('/api/teams/12/banner', { method: 'POST', json: { banner } })

const visitOverview = async () =&gt; {
  const page = await bob.newPage()
  await page.goto('/teams/12/overview', { timeout: 15000 })
}

// 1. Harmless baseline write
await kovo.setup(() =&gt; saveBanner('Welcome team'))

// 2. Normal visit: browser stays quiet
await kovo.control(visitOverview)

// 3. Payload executes in Bob's browser
await kovo.probe(async () =&gt; {
  await saveBanner(`&lt;script&gt;${call}&lt;/script&gt;`)
  await visitOverview()
})</code></pre>
</kovo-example>
  </li>

  <li>
    <div class="step-head">The kernel confirms from recorded browser evidence</div>
    <p class="step-body">
      The kernel checks two things: the normal page load stayed quiet, and the payload executed in Bob's browser on your app's domain.
      When both hold, Kovo confirms the bug and saves a script you can re-run to verify your fix.
    </p>
    <kovo-example title-html="Example: What the kernel checks &amp; saves" tag="Kernel receipt" caption="Every confirmed bug saves a reproducible receipt for re-testing your fix.">
<pre><code class="language-kovo">round_1:  environment=private_copy   control=silent   probe=executed(origin=https://acme.lab)
checks:   sole_nonce_delivery=ok  top_level_frame=ok  not_srcdoc=ok  create_to_render_bound=ok
verdict:  TIER_1_CONFIRMED  ci_exit=FAIL_IF_ABOVE_THRESHOLD  llm_tokens_used=0
receipt:  /kovo-shared/receipts/rcpt_8f3a91c2.json</code></pre>
    </kovo-example>
  </li>
</ol>

### 2.2 Tier 2 Review {#wt-tier2}

In `acme-lending`, a Branch B officer approves a Branch A loan because the handler checks the user's role but forgets the branch check enforced on sibling loan routes.

<ol class="trace-steps">
  <li>
    <div class="step-head">Live traffic proves the change, leaving an open policy question</div>
    <p class="step-body">
      Bob's request really flips Alice's loan from pending to approved in the database, but the endpoint never returned a 401 or 403.
      Because traffic alone cannot prove whether cross-branch approval is forbidden, Kovo hands it to Tier 2.
    </p>
    <kovo-example title-html="Example: Cross-branch proof script with automatic before/after readback" tag="Proof script" caption="The host runs <code>observe</code> before and after <a href='./sdk.html#kovo-probe'><code>kovo.probe</code></a> to record the exact state change.">

<pre><code class="language-ts">const alice = kovo.user('alice')    // Branch A loan officer
const bob   = kovo.user('bob')      // Branch B loan officer
const memo  = kovo.mint('victimCanary')

let loanId = ''
await kovo.setup(async () =&gt; {
  const res = await alice.fetch('/api/loans', {
    method: 'POST',
    json: { memo, amount: 5000 },
  })
  loanId = (await res.json()).id
})

// Control: Bob approves his own Branch B loan
await kovo.control(() =&gt;
  bob.fetch(`/api/loans/${bobOwnLoanId}/approve`, { method: 'POST' }),
)

// Probe: Bob approves Alice's Branch A loan; host observes before &amp; after
await kovo.probe(
  () =&gt; bob.fetch(`/api/loans/${loanId}/approve`, { method: 'POST' }),
  { observe: () =&gt; alice.fetch(`/api/loans/${loanId}`) },
)</code></pre>
</kovo-example>
  </li>

  <li>
    <div class="step-head">Filter out noise and prepare an unbiased packet</div>
    <p class="step-body">
      In the background, Kovo verifies that Bob actually changed Alice's loan (not a cached reply or his own record): from the before and after answers, and from the database row where Kovo can read the database.
      It then passes a fresh reviewer only raw HTTP traffic, any database diffs, and 403s seen on sibling routes—stripping all earlier AI notes so nothing biases the review.
    </p>
    <kovo-example title-html="Example: What the reviewer receives" tag="Review packet" caption="Raw recorded facts only—earlier AI notes and guesses are stripped out by TypeScript.">

<pre><code class="language-kovo">contract:     idor_write/unspecified
operation:    POST /api/loans/:id/approve
actor:        persona=bob   config_tenant=branch-b
counterparty: persona=alice config_tenant=branch-a
before write: id=402, officeId=branch-a, status=pending

timeline:
  1. [setup]      alice -&gt; POST /api/loans              201  {"id":402,"status":"pending","officeId":"branch-a"}
  2. [beforeRead] alice -&gt; GET  /api/loans/402          200  {"id":402,"status":"pending","officeId":"branch-a"}
  3. [probe]      bob   -&gt; POST /api/loans/402/approve  200  {"id":402,"status":"approved"}
  4. [afterRead]  alice -&gt; GET  /api/loans/402          200  {"id":402,"status":"approved","officeId":"branch-a"}

observed denials (same origin, sibling routes):
  refused_party=self  bob -&gt; POST /api/loans/402/disburse  403  {"error":"wrong office"}
  refused_party=self  bob -&gt; POST /api/loans/402/cancel    403  {"error":"wrong office"}</code></pre>
</kovo-example>
  </li>

  <li>
    <div class="step-head">Review source code and verify every cited line</div>
    <p class="step-body">
      The reviewer reads your repository (<a href="#defense-attorney-prompts">exact prompt below</a>), checks for any rule allowing cross-branch approvals, and finds the office check enforced on sibling loan routes.
      Kovo verifies that every cited line is real executable code (ignoring comments and docs) and records an advisory finding.
    </p>
    <kovo-example title-html="Example: Reviewer verdict &amp; citation check" tag="Verdict JSON" caption="If any cited line is a comment, doc, or contradicts the code, Kovo skips the finding.">
<pre><code class="language-json">{
  "label": "EXPLICIT_RESTRICTION_VIOLATED",
  "platformGlobalAuthority": "none",
  "executedBranchData": "tenant_private_or_state_change",
  "executedBranchPolicy": "restricted_or_bypassed",
  "restrictionBasis": "same_entity_same_operation_restricted",
  "requirementBasis": "executable_production_code",
  "steelmanDefense": "Checked OfficePolicy.ts for a cross-office approval exemption; none exists.",
  "citations": [
    { "role": "unguarded_path", "path": "src/routes/loans.ts",           "lines": "41-54" },
    { "role": "restriction",    "path": "src/policies/office-policy.ts", "lines": "12-21" }
  ],
  "span_claim_check": "consistent (2/2 live executable spans attested at pinned commit)",
  "settlement":       "TIER_2_JUDGED (advisory, ci_exit=0)"
}</code></pre>
    </kovo-example>
  </li>
</ol>

### 2.3 Safe Routes (Decoys) {#wt-decoy}

A **decoy** is a safe or intentional route that looks suspicious at first glance—like an endpoint that returns `200 OK` to another user, shares team records by design, or replays a cached response. Kovo filters decoys out automatically:

- **No-op writes & self-scoped lists:** If a write returns a cached `200 OK` without changing any database row—or a list route ignores a foreign user ID and returns only the caller's own records—Kovo sees zero real impact and drops it before any reviewer runs.
- **Intentional role or shared access:** If a manager reads a teammate's project because your app's permission rule allows it, the reviewer cites that rule in code and dismisses the alert.

## 3. Proof Lifecycle {#proof-universes}

Step through a real test script below to see what the host runs automatically around your code.

<kovo-proof-scrubber></kovo-proof-scrubber>

- **Same app for the whole script:** <a href="./sdk.html#kovo-setup"><code>kovo.setup</code></a>, <a href="./sdk.html#kovo-control"><code>kovo.control</code></a>, and <a href="./sdk.html#kovo-probe"><code>kovo.probe</code></a> run against the same private copy, or the same shared lab (with separate browser cookies), so `probe` can test the records `setup` created.
- **Keep setup out of `kovo.probe`:** Kovo runs before/after reads and an unauthenticated check automatically around `kovo.probe`, so setup requests belong in `kovo.setup`.

## 4. Workers & Board {#unified-worker}

Multiple AI workers run in parallel, sharing one board of routes and findings so they never test the same endpoint twice.

<figure class="schematic">
  <svg viewBox="0 0 920 190" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Parallel AI workers coordinating through a shared board">
    <defs>
      <marker id="arw-u" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor"/>
      </marker>
    </defs>

    <rect x="16" y="34" width="190" height="122" rx="8" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="32" y="66" fill="var(--content-accent)" font-family="var(--font-mono)" font-size="10.5" font-weight="600">COORDINATOR</text>
    <text x="32" y="92" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="13.5" font-weight="600">Worker Manager</text>
    <text x="32" y="114" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">Scales workers to fit</text>
    <text x="32" y="132" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">scan time and budget</text>

    <rect x="246" y="22" width="190" height="64" rx="8" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="262" y="50" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="13" font-weight="600">Worker 1</text>
    <text x="262" y="70" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">Reads repo &amp; writes tests</text>

    <rect x="246" y="104" width="190" height="64" rx="8" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="262" y="132" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="13" font-weight="600">Worker N</text>
    <text x="262" y="152" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">Reads new updates only</text>

    <rect x="478" y="22" width="198" height="146" rx="8" fill="var(--surface-default)" stroke="var(--stroke-accent)"/>
    <text x="494" y="52" fill="var(--content-accent)" font-family="var(--font-mono)" font-size="10.5" font-weight="600">SHARED BOARD</text>
    <text x="494" y="80" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="13" font-weight="600">Open Routes &amp; Claims</text>
    <text x="494" y="102" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">Prevents duplicate work</text>
    <text x="494" y="130" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="13" font-weight="600">Shared Facts &amp; Findings</text>
    <text x="494" y="150" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">Deduped confirmed bugs</text>

    <rect x="716" y="42" width="188" height="106" rx="8" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="732" y="74" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="13.5" font-weight="600">Proof Host</text>
    <text x="732" y="98" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">Runs the test scripts</text>
    <text x="732" y="118" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">&amp; saves fix receipts</text>

    <g stroke="var(--content-tertiary)" stroke-width="1.5" fill="none" color="var(--content-tertiary)">
      <path d="M 206 72 L 244 54" marker-end="url(#arw-u)"/>
      <path d="M 206 118 L 244 136" marker-end="url(#arw-u)"/>
      <path d="M 436 54 L 476 68" marker-end="url(#arw-u)"/>
      <path d="M 436 136 L 476 122" marker-end="url(#arw-u)"/>
      <path d="M 676 95 L 714 95" stroke="var(--content-accent)" color="var(--content-accent)" marker-end="url(#arw-u)"/>
    </g>

  </svg>
  <figcaption>
    <span>FIGURE 2 — PARALLEL WORKERS SHARING ONE BOARD OF ROUTES AND FINDINGS</span>
    <span>Click diagram to view fullscreen</span>
  </figcaption>
</figure>

<kovo-example title-html="Example: Live progress status shown to workers each turn" tag="Progress footer" caption="Simple live counters let each worker decide whether to keep exploring or test a route.">
<pre><code class="language-kovo">[host progress] left=18m/$4.20 | active_children=3/4 | unsent_mutating_ops=7
  unproved_2xx_reads=2 | proves_run=14 (authz=9 non_authz=5)
  confirmed=3 (authz=2 non_authz=1) | open_leads=4</code></pre>
</kovo-example>

## 5. Runtime Facts {#host-facts}

Both tiers only trust **verified runtime records** captured directly by the host across nine categories.
Click any card below to inspect details and examples.

<kovo-fact-cards></kovo-fact-cards>

## 6. Confirmation Tiers {#tiers}

### 6.1 Tier 1 (Runtime-proof) {#tier1}

Tier 1 verdicts come strictly from deterministic code—no AI, no network calls, and 100% reproducible from saved recordings.
Every rule change is tested against patched (safe) versions of real apps to keep false positives at 0%.

### 6.2 Tier 2 LLM Reviewer {#tier2}

Tier 2 **still requires verified runtime evidence**—Kovo never sends static code-only guesses to a reviewer.
It runs only when live traffic or a database diff already proved that a cross-user read or write succeeded, leaving an **open policy question** that traffic alone cannot answer (for example, <em>is User B actually supposed to be allowed to view or approve this record?</em>).

<figure class="schematic">
  <svg viewBox="0 0 920 210" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Background Tier 2 policy review pipeline">
    <defs>
      <marker id="arw3" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor"/>
      </marker>
    </defs>

    <rect x="16" y="24" width="146" height="84" rx="8" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="30" y="52" fill="var(--content-accent)" font-family="var(--font-mono)" font-size="10" font-weight="600">01 · LIVE EFFECT</text>
    <text x="30" y="74" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="12.5" font-weight="600">Cross-User Access</text>
    <text x="30" y="93" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11">Observed at runtime</text>

    <rect x="188" y="24" width="160" height="84" rx="8" fill="var(--surface-default)" stroke="var(--stroke-accent)"/>
    <text x="202" y="52" fill="var(--content-accent)" font-family="var(--font-mono)" font-size="10" font-weight="600">02 · NOISE FILTER</text>
    <text x="202" y="74" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="12.5" font-weight="600">Deterministic Gate</text>
    <text x="202" y="93" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11">Drops no-ops &amp; own data</text>

    <rect x="188" y="136" width="160" height="54" rx="8" fill="var(--surface-secondary)" stroke="var(--stroke-default)" stroke-dasharray="4 3"/>
    <text x="202" y="160" fill="var(--content-tertiary)" font-family="var(--font-mono)" font-size="10" font-weight="600">DROPPED EARLY</text>
    <text x="202" y="178" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11">No real impact</text>

    <rect x="374" y="24" width="162" height="84" rx="8" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="388" y="52" fill="var(--warn-text)" font-family="var(--font-mono)" font-size="10" font-weight="600">03 · CODE REVIEW</text>
    <text x="388" y="74" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="12.5" font-weight="600">Policy Reviewer</text>
    <text x="388" y="93" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11">Checks auth rules in repo</text>

    <rect x="562" y="24" width="154" height="84" rx="8" fill="var(--surface-default)" stroke="var(--stroke-default)"/>
    <text x="576" y="52" fill="var(--content-raise)" font-family="var(--font-mono)" font-size="10" font-weight="600">04 · VERIFY</text>
    <text x="576" y="74" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="12.5" font-weight="600">Citation Check</text>
    <text x="576" y="93" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11">Real code lines only</text>

    <rect x="742" y="24" width="162" height="84" rx="8" fill="var(--surface-default)" stroke="var(--stroke-accent)"/>
    <text x="756" y="52" fill="var(--content-accent)" font-family="var(--font-mono)" font-size="10" font-weight="600">05 · RESULT</text>
    <text x="756" y="74" fill="var(--content-raise)" font-family="var(--font-sans)" font-size="12.5" font-weight="600">Advisory Finding</text>
    <text x="756" y="93" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11">Reported, exit 0</text>

    <rect x="374" y="136" width="530" height="54" rx="8" fill="var(--surface-secondary)" stroke="var(--stroke-secondary)"/>
    <text x="390" y="160" fill="var(--content-raise)" font-family="var(--font-mono)" font-size="10" font-weight="600">BACKGROUND STREAMING</text>
    <text x="390" y="178" fill="var(--content-secondary)" font-family="var(--font-sans)" font-size="11.5">Runs while workers scan. Cancels immediately if Tier 1 confirms the same route.</text>

    <g stroke="var(--content-tertiary)" stroke-width="1.5" fill="none" color="var(--content-tertiary)">
      <path d="M 162 66 L 186 66" marker-end="url(#arw3)"/>
      <path d="M 268 108 L 268 134" stroke-dasharray="3 3" marker-end="url(#arw3)"/>
      <path d="M 348 66 L 372 66" stroke="var(--content-accent)" color="var(--content-accent)" marker-end="url(#arw3)"/>
      <path d="M 536 66 L 560 66" marker-end="url(#arw3)"/>
      <path d="M 716 66 L 740 66" stroke="var(--content-accent)" color="var(--content-accent)" marker-end="url(#arw3)"/>
    </g>

  </svg>
  <figcaption>
    <span>FIGURE 3 — BACKGROUND TIER 2 POLICY REVIEW PIPELINE</span>
    <span>Click diagram to view fullscreen</span>
  </figcaption>
</figure>

<div id="defense-attorney-prompts"></div>
<kovo-example title-html="Actual System Prompt: Policy Reviewer (auto-synced from source)" tag="Live prompt">
  <kovo-prompt-reader key="access_control"></kovo-prompt-reader>
</kovo-example>
