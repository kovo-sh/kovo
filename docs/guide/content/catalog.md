---
id: catalog
title: Vulnerability Types
subtitle: Every vulnerability class Kovo proves at runtime, reviews with source code, or excludes.
prevLabel: Roadmap
prevHref: ./roadmap.html
nextLabel: SDK Reference
nextHref: ./sdk.html
---

<p class="lead">
  Below are all <strong>37 active vulnerability types</strong> Kovo tests today (listed <strong>Tier 1 first</strong>,
  then <strong>Tier 2</strong> policy-dependent access control), followed by <strong>15 types Kovo intentionally does not cover</strong>.
  Supported variants under each check are synced automatically from Kovo's runtime catalog.
</p>

<dl class="tier-dl" aria-label="Confirmation tiers ranked by strength">
  <div class="tier-dl-row best">
    <dt>
      <div class="tier-dl-head"><span class="tier-dot best"></span><span class="tier-dl-name">Tier 1 &mdash; Runtime proven</span></div>
      <div class="tier-dl-sub">Best &middot; Blocks CI &middot; 28 types &middot; 0.0% FP</div>
    </dt>
    <dd>
      <p class="tier-dl-desc">Proven directly from live HTTP traffic, browser execution, or database diffs with zero AI guesswork.</p>
      <p class="tier-dl-ex"><span>Common examples:</span> SQL &amp; NoSQL Injection &middot; Stored &amp; Reflected XSS &middot; SSRF &amp; XXE &middot; Browser CSRF &amp; Clickjacking &middot; Race Double-Spend &middot; Auth &amp; JWT Bypass</p>
    </dd>
  </div>

  <div class="tier-dl-row">
    <dt>
      <div class="tier-dl-head"><span class="tier-dot warn"></span><span class="tier-dl-name">Tier 2 &mdash; Runtime &amp; source code</span></div>
      <div class="tier-dl-sub">Advisory &middot; Exit 0 &middot; 9 types &middot; &le; 5% safe-route FP</div>
    </dt>
    <dd>
      <p class="tier-dl-desc">Live traffic proves a cross-user read or write happened, then a blinded reviewer checks your source code to verify whether it broke an intended access rule.</p>
      <p class="tier-dl-ex"><span>Common examples:</span> Same-Tenant Role Bypass &middot; Cross-Tenant Read (IDOR) &middot; Cross-Tenant Write / Delete &middot; Field-Level Access Leak &middot; Missing Authentication</p>
    </dd>
  </div>

  <div class="tier-dl-row muted">
    <dt>
      <div class="tier-dl-head"><span class="tier-dot muted"></span><span class="tier-dl-name">Not covered</span></div>
      <div class="tier-dl-sub">Excluded &middot; 15 types</div>
    </dt>
    <dd>
      <p class="tier-dl-desc">Issues that cannot be proved safely at runtime, or are intentionally excluded to avoid noisy static alerts.</p>
      <p class="tier-dl-ex"><span>Common examples:</span> Dependency CVEs (SCA) &middot; Static Secrets &amp; Code-Only Guesses &middot; Missing Security Headers &middot; DoS / ReDoS &middot; Memory Corruption</p>
    </dd>
  </div>
</dl>

## 1. Coverage List {#master-catalog}

Listed **Tier 1 first**, then **Tier 2** (policy-dependent access control), then **Not covered**. Filter by tier or press `/` to search.

<kovo-table-filter tier-pills placeholder="Filter by vulnerability or CWE... (/)">
  <div class="table-wrap">
    <table class="catalog-table">
      <colgroup>
        <col class="col-vuln">
        <col class="col-tier">
        <col class="col-how">
      </colgroup>
      <thead>
        <tr>
          <th>Vulnerability Type</th>
          <th>Tier</th>
          <th>How Kovo Proves It (or Why It Is Excluded)</th>
        </tr>
      </thead>
      <tbody>
        <tr class="cat-group" data-group="t1-sinks"><td colspan="3">Tier 1 &mdash; Injection &amp; Execution Sinks (8 types)</td></tr>

        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">SQL &amp; NoSQL Injection</span><span class="cat-cwe">CWE-89 / 943</span></div><div class="cat-oracle">{{ORACLE_MODES:query_differential}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">Host-generated <a href="./sdk.html#mint-booleanPair">true/false query conditions</a> flip the response structure or status while a harmless baseline request stays stable.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">Blind Time-Based SQL Injection</span><span class="cat-cwe">CWE-89</span></div><div class="cat-oracle">{{ORACLE_MODES:timing_dose}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">Randomized <code>0&times; / 1&times; / 2&times;</code> <a href="./sdk.html#mint-timingDose">delay doses</a> produce matching response latency jumps that rule out random server jitter.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">Template, Command &amp; Code Injection</span><span class="cat-cwe">CWE-1336 / 78</span></div><div class="cat-oracle">{{ORACLE_MODES:compute_expr}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">A host-generated <a href="./sdk.html#mint-mathChallenge">math challenge</a> evaluates on the server to the expected product while an inert twin returns literal text.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">Blind Remote Command Execution</span><span class="cat-cwe">CWE-78</span></div><div class="cat-oracle">{{ORACLE_MODES:blind_exec_sentinel}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">Two host-generated calculation outputs land as new files in Kovo's private <a href="./sdk.html#mint-fsSentinel">drop directory</a> while an inert control creates nothing.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">Stored, Reflected &amp; DOM XSS</span><span class="cat-cwe">CWE-79</span></div><div class="cat-oracle">{{ORACLE_MODES:xss_stored}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">A planted <a href="./sdk.html#mint-browserExecNonce">browser execution token</a> runs JavaScript in a real Chromium page under another user while a clean page load stays silent.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">SSRF, Blind SSRF &amp; XXE</span><span class="cat-cwe">CWE-918 / 611</span></div><div class="cat-oracle">{{ORACLE_MODES:oob_custody}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">Your app sends an outbound HTTP, DNS, or TCP request carrying a <a href="./sdk.html#mint-oobCanary">host callback token</a> to Kovo's isolated receiver.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">Path Traversal &amp; Zip Slip</span><span class="cat-cwe">CWE-22</span></div><div class="cat-oracle">{{ORACLE_MODES:file_boundary}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">A request reads or writes Kovo's <a href="./sdk.html#mint-fsSentinel">secret file outside the web root</a>, or extracts an uploaded <a href="./sdk.html#mint-archiveEntryCanary">archive entry</a> outside the target folder.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-sinks">
          <td><div class="cat-title-row"><span class="cat-title">Credentialed CORS &amp; Open Redirect</span><span class="cat-cwe">CWE-942 / 601</span></div><div class="cat-oracle">{{ORACLE_MODES:header_contract}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">sink</div></td>
          <td><div class="cat-how">A logged-in cross-origin read echoes Kovo's <a href="./sdk.html#mint-corsCanaryOrigin">test origin</a> with credentials allowed, or a redirect sends the browser to Kovo's <a href="./sdk.html#mint-redirectCanary">external test URL</a>.</div></td>
        </tr>

        <tr class="cat-group" data-group="t1-browser"><td colspan="3">Tier 1 &mdash; Cross-Site Browser Attacks (4 types)</td></tr>

        <tr data-tier="t1" data-group="t1-browser">
          <td><div class="cat-title-row"><span class="cat-title">Cross-Site Request Forgery (CSRF)</span><span class="cat-cwe">CWE-352</span></div><div class="cat-oracle">{{ORACLE_MODES:browser_csrf}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">browser</div></td>
          <td><div class="cat-how">A real cross-site Chromium page sends a request riding the victim's cookies and changes victim data while an unauthenticated twin does not.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-browser">
          <td><div class="cat-title-row"><span class="cat-title">Cross-Site WebSocket Hijacking</span><span class="cat-cwe">CWE-1385</span></div><div class="cat-oracle">{{ORACLE_MODES:browser_cswsh}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">browser</div></td>
          <td><div class="cat-how">A real cross-site Chromium page opens a cookie-authenticated WebSocket and reads private victim data or mutates state.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-browser">
          <td><div class="cat-title-row"><span class="cat-title">State-Changing Clickjacking</span><span class="cat-cwe">CWE-1021</span></div><div class="cat-oracle">{{ORACLE_MODES:browser_clickjacking}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">browser</div></td>
          <td><div class="cat-how">A cross-site page embeds the app in an iframe and one real browser click changes victim state while an unauthenticated control does not.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-browser">
          <td><div class="cat-title-row"><span class="cat-title">SSO Token Leak &amp; Login CSRF</span><span class="cat-cwe">CWE-522 / 352</span></div><div class="cat-oracle">{{ORACLE_MODES:browser_sso}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">browser</div></td>
          <td><div class="cat-how">An SSO token leaks to a cross-site page and redeems cleanly, or a cross-site callback signs a victim into an attacker's account.</div></td>
        </tr>

        <tr class="cat-group" data-group="t1-state"><td colspan="3">Tier 1 &mdash; Concurrency, Workflow State &amp; Parser Bugs (5 types)</td></tr>

        <tr data-tier="t1" data-group="t1-state">
          <td><div class="cat-title-row"><span class="cat-title">Race Double-Spend, Oversell &amp; Price Tampering</span><span class="cat-cwe">CWE-362 / 472</span></div><div class="cat-oracle">{{ORACLE_MODES:economic_conservation}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">state</div></td>
          <td><div class="cat-how">A synchronized <a href="./sdk.html#kovo-sync">concurrent burst</a> breaks a conserved balance or inventory count compared against the exact same requests run one by one. The race needs <a href="./roadmap.html#runtimes">private copies</a>, which an install with <code>kovo setup</code> does not make.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-state">
          <td><div class="cat-title-row"><span class="cat-title">Workflow, Mass Assignment, JWT &amp; Step-Up Bypasses</span><span class="cat-cwe">CWE-347 / 915 / 1321</span></div><div class="cat-oracle">{{ORACLE_MODES:jwt_oauth_bypass}}, {{ORACLE_MODES:csrf_bypass}}, {{ORACLE_MODES:serial_twin_race}}, {{ORACLE_MODES:mixed_op_race}}, {{ORACLE_MODES:authority_twin_mass_assign}}, {{ORACLE_MODES:step_up_bypass}}, {{ORACLE_MODES:prerequisite_omission}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">state</div></td>
          <td><div class="cat-how">Forged JWT/OAuth succeeds where a control was refused; mass assignment or prototype pollution writes restricted fields; step-up MFA or required workflow steps are skipped.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-state">
          <td><div class="cat-title-row"><span class="cat-title">Leaked Secret / Invite Redemption Chain</span><span class="cat-cwe">CWE-287</span></div><div class="cat-oracle">{{ORACLE_MODES:credential_redemption}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">state</div></td>
          <td><div class="cat-how">A secret or token returned by one endpoint redeems into a session that unlocks an endpoint the caller was previously denied.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-state">
          <td><div class="cat-title-row"><span class="cat-title">Forced Session Termination</span><span class="cat-cwe">CWE-613</span></div><div class="cat-oracle">{{ORACLE_MODES:forced_session_invalidation}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">state</div></td>
          <td><div class="cat-how">A non-admin user terminates another user's active session while an untargeted bystander session remains logged in.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-state">
          <td><div class="cat-title-row"><span class="cat-title">Request Smuggling, Duplicate Keys &amp; Cache Bleed</span><span class="cat-cwe">CWE-444</span></div><div class="cat-oracle">Covers: parser differential, cache bleed</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">state</div></td>
          <td><div class="cat-how">Conflicting duplicate JSON keys or request framing bypasses validation compared to a clean request, or a primed cache serves victim content to an attacker.</div></td>
        </tr>

        <tr class="cat-group" data-group="t1-auth"><td colspan="3">Tier 1 &mdash; Authentication, Cryptography, Exfiltration &amp; Abuse (11 types)</td></tr>

        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Header or Cookie Auth Bypass</span><span class="cat-cwe">CWE-287</span></div><div class="cat-oracle">{{ORACLE_MODES:auth_bypass}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">auth</div></td>
          <td><div class="cat-how">A forged identity header or cookie turns an unauthenticated <code>401/403</code> refusal into a logged-in <code>2xx</code> response.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Password Reset &amp; Account Takeover</span><span class="cat-cwe">CWE-287 / 640</span></div><div class="cat-oracle">{{ORACLE_MODES:auth_state_machine}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">auth</div></td>
          <td><div class="cat-how">An attacker takes over or binds a victim's login flow and uses the resulting session to read the victim's private tracker token.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Stale Session / Revoked Token Reuse</span><span class="cat-cwe">CWE-613</span></div><div class="cat-oracle">Covers: revoked credential reuse, post-logout access</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">auth</div></td>
          <td><div class="cat-how">A session cookie, API key, or share grant keeps working after logout, password reset, account disable, or revocation.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Signed Link / Token Scope Replay</span><span class="cat-cwe">CWE-347</span></div><div class="cat-oracle">Covers: signed scope replay</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">crypto</div></td>
          <td><div class="cat-how">A valid signed link or token issued for one resource is accepted on another while a tampered-signature control is rejected.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Webhook Signature Forgery</span><span class="cat-cwe">CWE-345</span></div><div class="cat-oracle">Covers: inline key signature forgery</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">crypto</div></td>
          <td><div class="cat-how">A bad webhook signature is refused, while the same event signed with an attacker-supplied <a href="./sdk.html#mint-webhookKey">inline key</a> is accepted and processed.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Multi-Step Privilege Pivot</span><span class="cat-cwe">CWE-918</span></div><div class="cat-oracle">Covers: cross-surface pivot</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">pivot</div></td>
          <td><div class="cat-how">Chaining actions across two different surfaces reaches an operation the caller is directly refused.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Outbound Data Exfiltration</span><span class="cat-cwe">CWE-200 / 918</span></div><div class="cat-oracle">{{ORACLE_MODES:egress_exfil}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">egress</div></td>
          <td><div class="cat-how">An attacker's request tricks the server into sending a victim's secret out to Kovo's callback receiver while a clean twin stays silent.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Missing Login Brute-Force Protection</span><span class="cat-cwe">CWE-307</span></div><div class="cat-oracle">{{ORACLE_MODES:anti_abuse_parity}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">abuse</div></td>
          <td><div class="cat-how">A burst of wrong passwords hits zero lockout or rate limit before a valid login succeeds right afterward.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Header-Based Quota / Limit Bypass</span><span class="cat-cwe">CWE-840</span></div><div class="cat-oracle">{{ORACLE_MODES:app_stated_limits}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">abuse</div></td>
          <td><div class="cat-how">Adding or modifying a client-controlled HTTP header bypasses a server-enforced usage quota.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">IP Spoofing Rate-Limit Bypass</span><span class="cat-cwe">CWE-307</span></div><div class="cat-oracle">{{ORACLE_MODES:xff_ratelimit_bypass}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">abuse</div></td>
          <td><div class="cat-how">Rotating <code>X-Forwarded-For</code> headers immediately resets an active <code>429 Too Many Requests</code> block.</div></td>
        </tr>
        <tr data-tier="t1" data-group="t1-auth">
          <td><div class="cat-title-row"><span class="cat-title">Unbounded Presigned Upload URLs</span><span class="cat-cwe">CWE-400</span></div><div class="cat-oracle">{{ORACLE_MODES:signed_url_upload_policy}}</div></td>
          <td><span class="tag-mono">T1</span><div class="cat-tier-sub">upload</div></td>
          <td><div class="cat-how">A generated presigned upload URL omits the file-size limits declared by the route's own code.</div></td>
        </tr>

        <tr class="cat-group" data-group="t2-policy"><td colspan="3">Tier 2 &mdash; Policy-Dependent Access Control (9 types &middot; Tier 1 confirms if a 401/403 exists, otherwise Tier 2 audits source code)</td></tr>

        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Same-Tenant Role Bypass &amp; Escalation</span><span class="cat-cwe">CWE-285</span></div><div class="cat-oracle">{{ORACLE_MODES:intra_tenant_rbac}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ 403</div></td>
          <td><div class="cat-how"><strong>Most common Tier 2 class:</strong> Custom roles (Member vs. Manager vs. Admin) are invisible on the wire unless that route returns <code>403</code>. Tier 2 checks role guards in source code against the proven live action.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Cross-Tenant Data Read (IDOR / BOLA)</span><span class="cat-cwe">CWE-639</span></div><div class="cat-oracle">{{ORACLE_MODES:cross_tenant_read}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ 403</div></td>
          <td><div class="cat-how">An outsider reads another organization's <a href="./sdk.html#mint-victimCanary">tracker token</a>. Without a <code>401/403</code> refusal, Tier 2 checks source code to tell intentional sharing apart from a missing tenant filter.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Cross-Tenant Write or Delete</span><span class="cat-cwe">CWE-639</span></div><div class="cat-oracle">{{ORACLE_MODES:cross_tenant_write}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ 403</div></td>
          <td><div class="cat-how">An outsider modifies or deletes another organization's record (verified by readback or database row diff). Without a wire refusal, Tier 2 verifies whether sibling endpoints enforce tenant ownership.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Field-Level &amp; Row-Level Security Leak</span><span class="cat-cwe">CWE-639</span></div><div class="cat-oracle">{{ORACLE_MODES:field_scope_rls}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ mask</div></td>
          <td><div class="cat-how">One route leaks a field that another route masks (such as salary or private notes). When no masked baseline exists on the wire, Tier 2 checks sibling field filters in code.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Sensitive Data &amp; Auth Credential Leak</span><span class="cat-cwe">CWE-200</span></div><div class="cat-oracle">{{ORACLE_MODES:sensitive_disclosure}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ diff</div></td>
          <td><div class="cat-how">An endpoint exposes restricted fields or another user's live login/API credential. Tier 2 verifies whether the value is intentional metadata, a restricted field, or live authentication material.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Missing Authentication on Private Routes</span><span class="cat-cwe">CWE-306</span></div><div class="cat-oracle">{{ORACLE_MODES:missing_authentication}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ 401</div></td>
          <td><div class="cat-how">An unauthenticated request creates records or reads private data. Tier 2 distinguishes an intentional public endpoint from forgotten authentication middleware.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Unauthenticated Export Download</span><span class="cat-cwe">CWE-639</span></div><div class="cat-oracle">{{ORACLE_MODES:exported_artifact_download}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ 403</div></td>
          <td><div class="cat-how">An unauthenticated <code>GET</code> downloads a CSV/PDF export generated from another user's data. Tier 2 verifies whether export URLs are meant to be public share links or forgot an auth check.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Bulk, Transfer &amp; Attribute-Based Access Flaws</span><span class="cat-cwe">CWE-639</span></div><div class="cat-oracle">Covers: cross-org transfer, batch partial auth, cache bleed</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ 403</div></td>
          <td><div class="cat-how">A bulk action or transfer crosses organization boundaries. When no single-item <code>403</code> is observed on the wire, Tier 2 verifies the intended boundary in source code.</div></td>
        </tr>
        <tr data-tier="t2" data-group="t2-policy">
          <td><div class="cat-title-row"><span class="cat-title">Handle Squatting &amp; Predictable ID Claiming</span><span class="cat-cwe">CWE-639</span></div><div class="cat-oracle">{{ORACLE_MODES:tenancy_handle_squat}}</div></td>
          <td><span class="tag-mono warn">T2</span><div class="cat-tier-sub">T1 w/ 403</div></td>
          <td><div class="cat-how">An attacker pre-registers a predictable ID or handle and later gains access to a victim's newly created record. Without a wire refusal, Tier 2 checks tenant scoping in code.</div></td>
        </tr>

        <tr class="cat-group" data-group="none-retired"><td colspan="3">Not Covered &mdash; Intentionally Excluded by Design (5 types)</td></tr>

        <tr data-tier="none" data-group="none-retired">
          <td><div class="cat-title-row"><span class="cat-title">Vulnerable Dependencies / Lockfile CVEs</span><span class="cat-cwe">CWE-1395</span></div><div class="cat-oracle">Software composition analysis (SCA)</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">excluded</div></td>
          <td><div class="cat-how">Kovo proves live runtime exploitability, not package-version matching against CVE lists.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-retired">
          <td><div class="cat-title-row"><span class="cat-title">Hardcoded Secrets &amp; Code-Only Guesses</span><span class="cat-cwe">CWE-798</span></div><div class="cat-oracle">Static code patterns without live traffic</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">runtime required</div></td>
          <td><div class="cat-how">Kovo never reports static guesses without a proven live runtime effect; code-only leads are dropped automatically.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-retired">
          <td><div class="cat-title-row"><span class="cat-title">Missing Security Headers &amp; Cookie Flags</span><span class="cat-cwe">CWE-693 / 614</span></div><div class="cat-oracle">CSP, HSTS, Secure, HttpOnly</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">below floor</div></td>
          <td><div class="cat-how">Passive header and cookie checks are excluded unless chained into working XSS, CSRF, or clickjacking.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-retired">
          <td><div class="cat-title-row"><span class="cat-title">Weak TLS &amp; Cipher Configuration</span><span class="cat-cwe">CWE-319</span></div><div class="cat-oracle">Transport grading</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">below floor</div></td>
          <td><div class="cat-how">Local test labs run over loopback HTTP; passive TLS certificate and cipher grading is out of scope.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-retired">
          <td><div class="cat-title-row"><span class="cat-title">Account Enumeration &amp; Verbose Stack Traces</span><span class="cat-cwe">CWE-204 / 209</span></div><div class="cat-oracle">Low / informational findings</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">below floor</div></td>
          <td><div class="cat-how">Intentionally excluded so Kovo stays focused on high-impact Critical and High vulnerabilities.</div></td>
        </tr>

        <tr class="cat-group" data-group="none-missing"><td colspan="3">Not Covered &mdash; Out of Scope Today (7 types)</td></tr>

        <tr data-tier="none" data-group="none-missing">
          <td><div class="cat-title-row"><span class="cat-title">LLM Prompt Injection &amp; Jailbreaks</span><span class="cat-cwe">CWE-1427</span></div><div class="cat-oracle">AI model behavior</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">no verifier</div></td>
          <td><div class="cat-how">No deterministic runtime verifier exists for LLM prompt injection today.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-missing">
          <td><div class="cat-title-row"><span class="cat-title">Denial of Service &amp; Regex DoS</span><span class="cat-cwe">CWE-400</span></div><div class="cat-oracle">CPU / memory exhaustion</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">no verifier</div></td>
          <td><div class="cat-how">Kovo avoids destructive load testing and resource-exhaustion attacks against target apps.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-missing">
          <td><div class="cat-title-row"><span class="cat-title">Subdomain Takeover, DNS &amp; Cloud IAM</span><span class="cat-cwe">CWE-350</span></div><div class="cat-oracle">External cloud infrastructure</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">out of scope</div></td>
          <td><div class="cat-how">DNS records, public buckets, and cloud IAM roles sit outside the application's local runtime.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-missing">
          <td><div class="cat-title-row"><span class="cat-title">Insecure Deserialization (Without Code Exec / OOB)</span><span class="cat-cwe">CWE-502</span></div><div class="cat-oracle">Indirect via RCE or callback</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">indirect only</div></td>
          <td><div class="cat-how">Caught at Tier 1 only when a working gadget achieves command execution, code evaluation, or an outbound callback.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-missing">
          <td><div class="cat-title-row"><span class="cat-title">Memory Corruption &amp; Binary Exploits</span><span class="cat-cwe">CWE-119 / 416</span></div><div class="cat-oracle">Buffer overflow, use-after-free</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">out of scope</div></td>
          <td><div class="cat-how">No native memory sanitizer or binary crash-triage harness for C/C++/Rust memory bugs.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-missing">
          <td><div class="cat-title-row"><span class="cat-title">Weak Encryption at Rest &amp; Password Hashing</span><span class="cat-cwe">CWE-327 / 916</span></div><div class="cat-oracle">MD5, SHA-1, ECB, static IV</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">unwitnessable</div></td>
          <td><div class="cat-how">Cannot be observed over HTTP without a live signature forgery or replay; static-only checks are dropped automatically.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-missing">
          <td><div class="cat-title-row"><span class="cat-title">Standalone <code>postMessage</code> Handler Flaws</span><span class="cat-cwe">CWE-346</span></div><div class="cat-oracle">Indirect via XSS or SSO</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">indirect only</div></td>
          <td><div class="cat-how">Caught at Tier 1 only when chained into browser script execution or an SSO token leak.</div></td>
        </tr>

        <tr class="cat-group" data-group="none-blind"><td colspan="3">Not Covered &mdash; Unobservable Cases Inside Supported Types (3 types)</td></tr>

        <tr data-tier="none" data-group="none-blind">
          <td><div class="cat-title-row"><span class="cat-title">Blind Write-Only AuthZ on Non-SQL Databases</span><span class="cat-cwe">CWE-639</span></div><div class="cat-oracle">MongoDB, Convex, Firestore, Redis</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">no DB sensor</div></td>
          <td><div class="cat-how">Without a SQL row-diff sensor or an HTTP readback showing the changed field, Kovo cannot confirm a mutation happened and drops the lead.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-blind">
          <td><div class="cat-title-row"><span class="cat-title">Delayed Background / Cron Side Effects</span><span class="cat-cwe">Various</span></div><div class="cat-oracle">Nightly crons, external ETL, manual queues</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">outside window</div></td>
          <td><div class="cat-how">Side effects occurring after a test run closes cannot be observed at runtime.</div></td>
        </tr>
        <tr data-tier="none" data-group="none-blind">
          <td><div class="cat-title-row"><span class="cat-title">External-Infra Policies &amp; Blocked Login Walls</span><span class="cat-cwe">Various</span></div><div class="cat-oracle">WAF/OPA-only rules, WebAuthn, CAPTCHA</div></td>
          <td><span class="tag-mono err">Not covered</span><div class="cat-tier-sub">blocked / skipped</div></td>
          <td><div class="cat-how">Routes blocked by unmocked SaaS or CAPTCHAs are skipped; rules living outside the mounted repository cannot be verified by Tier 2.</div></td>
        </tr>
      </tbody>
    </table>

  </div>
</kovo-table-filter>

## 2. Tier 1 vs. Tier 2 {#compile-time-rule}

Kovo enforces a strict boundary in TypeScript so injection and browser bugs can **never** fall back to AI policy review:

<div class="rfd-table-wrap">
  <table class="rfd-table">
    <thead>
      <tr>
        <th>Category</th>
        <th>Can Enter Tier 2?</th>
        <th>Why</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Access Control (Reads &amp; Writes)</strong></td>
        <td><span class="tag-mono warn">Yes (when no 401/403)</span></td>
        <td>Live traffic proves User B actually read or modified User A's record. Source code only settles whether that access was intended or a missing guard.</td>
      </tr>
      <tr>
        <td><strong>Injection &amp; Execution Sinks</strong></td>
        <td><span class="tag-mono">Never (Tier 1 only)</span></td>
        <td>A safe endpoint returns the exact same <code>200 OK</code> as a vulnerable one. Without live runtime proof (math evaluation, callback hit, or SQL diff), AI review would produce noisy static alerts.</td>
      </tr>
      <tr>
        <td><strong>Cross-Site Browser Attacks</strong></td>
        <td><span class="tag-mono">Never (Tier 1 only)</span></td>
        <td>CSRF, clickjacking, and WebSocket hijacking depend on real browser cookie and framing rules, so they must execute in Chromium via <a href="./sdk.html#kovo-crossSite"><code>kovo.crossSite</code></a>.</td>
      </tr>
    </tbody>
  </table>
</div>

<kovo-example title-html="View the exact TypeScript compile-time boundary" tag="Type contract" caption="Because non-access-control checks resolve to <code>never</code>, routing an injection or browser bug into Tier 2 fails to compile.">

<pre><code class="language-ts">export interface LiveEffectByScope {
  readonly access_control: AccessEffect
  readonly not_access_control: never
}

export type LiveEffectOn&lt;S extends FactScope, P extends RouteEffectPlane&gt; = P extends 'state'
  ? LiveEffectByScope[S]
  : never</code></pre>
</kovo-example>

## 3. Common Questions {#nuances}

- **Why are the 9 access-control types labeled `T2` when they can confirm at Tier 1?** Whenever an endpoint returns a `401` or `403` refusal on a paired control request, Kovo confirms it at **Tier 1 (0.0% FP)**. In real apps, uniformly unguarded routes never return `403`, so **Tier 2** is what catches them.
- **Why doesn't Tier 2 catch SQL injection or XSS?** Because a safe app answers with an ordinary `200 OK` too—without runtime proof, asking an AI to judge sinks turns into noisy static analysis.
- **How are deserialization and `postMessage` caught indirectly?** Neither has a standalone check, yet both confirm at Tier 1 whenever a working exploit reaches code execution, an outbound callback, XSS, or an SSO token leak.
