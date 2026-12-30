// <kovo-proof-scrubber> — Interactive script-to-runtime walkthrough
// Shows confirmation on a private copy of the app (one round) by default, plus optional
// "Open policy -> Tier 2" and "Shared app (2 rounds)" views.

import { highlightKovo, highlightTs } from './highlight.js'

const SCRIPT_LINES = [
  "const alice = kovo.user('alice')    // Branch A",
  "const bob   = kovo.user('bob')      // Branch B",
  "const tag   = kovo.mint('victimCanary')",
  '',
  "let loanId = ''",
  'await kovo.setup(async () => {',
  "  const r = await alice.fetch('/api/loans', {",
  "    method: 'POST', json: { memo: tag, amount: 5000 }",
  '  })',
  '  loanId = (await r.json()).id',
  '})',
  '',
  'await kovo.control(() =>',
  "  bob.fetch(`/api/loans/${bobLoanId}/approve`, { method: 'POST' })",
  ')',
  '',
  'await kovo.probe(',
  "  () => bob.fetch(`/api/loans/${loanId}/approve`, { method: 'POST' }),",
  '  { observe: () => alice.fetch(`/api/loans/${loanId}`) }',
  ')',
]

const SINGLE_ROUND_STEPS = [
  {
    pip: '1. Copy App',
    hostInserted: false,
    lines: [1, 2, 3],
    u1: { cls: 'active', state: 'READY', meta: 'Private Copy #1' },
    kicker: 'STEP 1 · HOST PREPARATION',
    title: 'Host makes Private Copy #1 and creates a tracker string',
    wire: '[host] Make Private Copy #1 of the clean app and its data\n[host] Create tracker handle for alice (real random string stays inside host)',
    db: 'Private Copy #1: clean baseline database · fresh cookie jars',
    explain:
      'Before any HTTP request is sent, the host makes a private copy of your app so this test cannot interfere with other tests. An install with kovo setup makes no copy: see “Shared app (2 rounds)”. The worker only gets a placeholder handle—never the real random token.',
  },
  {
    pip: '2. Setup',
    hostInserted: false,
    lines: [6, 7, 8, 9, 10, 11],
    u1: { cls: 'active', state: 'RUNNING', meta: 'Private Copy #1' },
    kicker: 'STEP 2 · SETUP BLOCK',
    title: 'kovo.setup creates Alice’s test loan inside Private Copy #1',
    wire: '[setup] alice -> POST /api/loans  {"memo":"<host tracker>","amount":5000}\n        <- 201 Created            {"id":402,"officeId":"branch-a","status":"pending"}',
    db: 'Loan #402 = pending (owner: alice, branch-a)',
    explain:
      'Setup creates the starting record inside Private Copy #1. The host marks setup traffic as preparation so it is never mistaken for the vulnerability itself.',
  },
  {
    pip: '3. Control',
    hostInserted: false,
    lines: [13, 14, 15],
    u1: { cls: 'active', state: 'RUNNING', meta: 'Private Copy #1' },
    kicker: 'STEP 3 · CONTROL BLOCK',
    title: 'kovo.control runs Bob’s normal own-branch approval',
    wire: '[control] bob -> POST /api/loans/108/approve  (Bob’s own Branch B loan)\n          <- 200 OK                         {"id":108,"status":"approved"}',
    db: 'Loan #108 = approved · Loan #402 = pending',
    explain:
      'Control runs on the same private copy with a fresh cookie jar. It records what a normal, allowed request looks like so the kernel can compare it against the attack request.',
  },
  {
    pip: '4. Auto Before',
    hostInserted: true,
    lines: [19],
    u1: { cls: 'active', state: 'BRACKETING', meta: 'Private Copy #1' },
    kicker: 'STEP 4 · ADDED AUTOMATICALLY BY HOST',
    title: 'Host runs observe() right before kovo.probe',
    wire: '[beforeRead] alice -> GET /api/loans/402\n             <- 200 OK  {"id":402,"status":"pending","officeId":"branch-a"}',
    db: 'Recorded before-state: Loan #402 status = "pending"',
    explain:
      'Even though the script only passes observe once, the host runs it automatically right before the probe to record the exact starting state.',
  },
  {
    pip: '5. Controls + Probe',
    hostInserted: true,
    lines: [17, 18],
    u1: { cls: 'active', state: 'PROBING', meta: 'Private Copy #1' },
    kicker: 'STEP 5 · SAFETY CONTROLS + PROBE',
    title: 'Host runs an anonymous check, then sends Bob’s cross-branch request',
    wire: '[neg-ctrl] anon -> POST /api/loans/402/approve  <- 401 Unauthorized\n[probe]    bob  -> POST /api/loans/402/approve  <- 200 OK {"status":"approved"}',
    db: 'Loan #402 changed from "pending" to "approved" by Bob',
    explain:
      'On the first request inside kovo.probe, the host automatically sends safety checks (like an unauthenticated replay) before letting Bob’s probe through. That is why setup requests must stay in kovo.setup.',
  },
  {
    pip: '6. Auto After + Kernel',
    hostInserted: true,
    lines: [17, 18, 19],
    u1: { cls: 'disposed', state: 'DISPOSED', meta: 'Private Copy #1 torn down' },
    kicker: 'STEP 6 · AUTO READBACK & KERNEL VERDICT',
    title: 'Host runs observe() after the probe, evaluates in the kernel, and discards the copy',
    wire: '[afterRead] alice -> GET /api/loans/402  <- 200 OK {"status":"approved"}\n[kernel]    diff verified (pending -> approved) · TIER_1_CONFIRMED · llm_calls=0',
    db: 'Verified diff saved · Private Copy #1 destroyed',
    explain:
      'Because the test ran on its own private copy, one clean round is enough here. The kernel evaluates the recorded traffic with zero AI calls, saves a replayable receipt, and tears down Private Copy #1.',
  },
]

const TIER2_BRANCH = {
  hostInserted: true,
  lines: [17, 18, 19],
  u1: { cls: 'disposed', state: 'OPEN POLICY · DISPOSED', meta: 'Private Copy #1 torn down' },
  kicker: 'OPEN POLICY BRANCH · HANDOFF TO TIER 2',
  title: 'Mutation succeeded with no 401/403 refusal → streamed straight to Tier 2',
  wire: '[afterRead] alice -> GET /api/loans/402  <- 200 OK {"status":"approved"}\n[kernel]    change proved, but app never returned a 401/403 refusal -> open policy question\n[host]      stream blinded review packet to Tier 2 Policy Reviewer immediately',
  db: 'Private Copy #1 destroyed · Tier 2 checks /repos mid-scan',
  explain:
    'When live traffic proves Bob changed Alice’s loan but the app never showed whether cross-branch approval is forbidden, the kernel refuses to guess and streams a blinded packet to Tier 2.',
}

const SHARED_TWO_ROUND_BRANCH = {
  hostInserted: false,
  lines: [1, 2, 3, 6, 7, 13, 14, 17, 18, 19],
  u1: { cls: 'disposed', state: 'ROUND 1 PASSED', meta: 'The running app' },
  u2: { cls: 'active', state: 'ROUND 2 REPLAY', meta: 'The same running app' },
  kicker: 'SHARED APP · SECOND ROUND',
  title: 'Without a private copy, the whole script runs again from line 1',
  wire: '[host] Round 1 ran on the shared app -> a second round is needed\n[host] Re-running kovo.setup, kovo.control, and kovo.probe with a brand-new tracker string\n[kernel] Round 1 + Round 2 both passed -> TIER_1_CONFIRMED',
  db: 'Both rounds agreed · same app, new test records',
  explain:
    'Every install with kovo setup works this way, and so does a live staging URL or an app Kovo cannot copy. Kovo replays the entire script from line 1 on the same running app with fresh tracker strings, and confirms Tier 1 only when both rounds prove the bug.',
}

export class KovoProofScrubber extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true

    this.innerHTML = `
      <div class="scrubber" aria-label="Interactive Script-to-Runtime Scrubber">
        <div class="scrub-top">
          <div class="scrub-status">
            <span class="scrub-step-badge" id="scrub-step-badge">STEP 01 / 06</span>
            <span class="scrub-round-tag" id="scrub-round-tag">Private Copy · 1-Round Proof</span>
          </div>
          <div class="scrub-controls">
            <button type="button" class="scrub-btn" id="scrub-prev">&larr; Prev</button>
            <button type="button" class="scrub-btn primary" id="scrub-next">Next &rarr;</button>
            <button type="button" class="scrub-btn" id="scrub-play">Play</button>
            <button type="button" class="scrub-btn alt-branch" id="scrub-tier2">If open policy?</button>
            <button type="button" class="scrub-btn alt-branch" id="scrub-r2">Shared app (2 rounds)</button>
          </div>
        </div>

        <div class="scrub-rail" id="scrub-rail" role="tablist" aria-label="Execution steps"></div>

        <div class="scrub-split">
          <div class="scrub-code-pane">
            <div class="scrub-pane-hdr">
              <span>Worker Proof Script (<a href="./sdk.html">SDK reference &rarr;</a>)</span>
              <span>TypeScript</span>
            </div>
            <div class="scrub-lines" id="scrub-lines"></div>
          </div>

          <div class="scrub-viz-pane">
            <div class="viz-universes" id="viz-universes">
              <div class="viz-univ active" id="viz-u1">
                <div class="u-top"><span class="u-name" id="viz-u1-name"></span><span class="u-state" id="viz-u1-state"></span></div>
                <div class="u-meta" id="viz-u1-meta"></div>
              </div>
              <div class="viz-univ idle" id="viz-u2" style="display:none;">
                <div class="u-top"><span class="u-name">Shared App · Round 2</span><span class="u-state" id="viz-u2-state"></span></div>
                <div class="u-meta" id="viz-u2-meta"></div>
              </div>
            </div>

            <div class="viz-action-box">
              <div class="viz-action-kicker" id="viz-kicker"></div>
              <div class="viz-action-title" id="viz-title"></div>
              <div class="viz-wire" id="viz-wire"></div>
              <p class="viz-explain" id="viz-explain"></p>
            </div>

            <div class="viz-db-bar">
              <span>STATE</span>
              <strong id="viz-db"></strong>
            </div>
          </div>
        </div>
      </div>
    `

    const linesEl = this.querySelector('#scrub-lines')
    const railEl = this.querySelector('#scrub-rail')
    const stepBadge = this.querySelector('#scrub-step-badge')
    const roundTag = this.querySelector('#scrub-round-tag')
    const prevBtn = this.querySelector('#scrub-prev')
    const nextBtn = this.querySelector('#scrub-next')
    const playBtn = this.querySelector('#scrub-play')
    const tier2Btn = this.querySelector('#scrub-tier2')
    const r2Btn = this.querySelector('#scrub-r2')

    const univGrid = this.querySelector('#viz-universes')
    const u1Box = this.querySelector('#viz-u1')
    const u1Name = this.querySelector('#viz-u1-name')
    const u1State = this.querySelector('#viz-u1-state')
    const u1Meta = this.querySelector('#viz-u1-meta')
    const u2Box = this.querySelector('#viz-u2')
    const u2State = this.querySelector('#viz-u2-state')
    const u2Meta = this.querySelector('#viz-u2-meta')
    const actKicker = this.querySelector('#viz-kicker')
    const actTitle = this.querySelector('#viz-title')
    const actWire = this.querySelector('#viz-wire')
    const actDb = this.querySelector('#viz-db')
    const actExplain = this.querySelector('#viz-explain')

    linesEl.innerHTML = SCRIPT_LINES.map(
      (txt, i) =>
        `<div class="scrub-line" data-ln="${i + 1}"><span class="ln">${i + 1}</span><span>${txt ? highlightTs(txt) : ' '}</span></div>`,
    ).join('')
    const lineNodes = [...linesEl.querySelectorAll('.scrub-line')]

    railEl.innerHTML = SINGLE_ROUND_STEPS.map(
      (s, i) => `<button type="button" class="scrub-pip" data-idx="${i}">${s.pip}</button>`,
    ).join('')
    const pipNodes = [...railEl.querySelectorAll('.scrub-pip')]

    let idx = 0
    let mode = 'main' // 'main' | 'tier2' | 'r2'
    let timer = null

    const stopPlay = () => {
      if (timer) {
        clearInterval(timer)
        timer = null
        playBtn.textContent = 'Play'
      }
    }

    const render = () => {
      const s =
        mode === 'tier2'
          ? TIER2_BRANCH
          : mode === 'r2'
            ? SHARED_TWO_ROUND_BRANCH
            : SINGLE_ROUND_STEPS[idx]

      stepBadge.textContent =
        mode === 'main'
          ? `STEP ${String(idx + 1).padStart(2, '0')} / ${String(SINGLE_ROUND_STEPS.length).padStart(2, '0')}`
          : mode === 'tier2'
            ? 'TIER 2 HANDOFF'
            : '2 ROUNDS'

      roundTag.className =
        'scrub-round-tag' + (mode === 'tier2' ? ' fail' : mode === 'r2' ? ' r2' : '')
      roundTag.textContent =
        mode === 'main'
          ? 'Private Copy · 1-Round Proof'
          : mode === 'tier2'
            ? 'Open Policy Question → Tier 2'
            : 'Shared App · 2 Independent Rounds'

      prevBtn.disabled = mode === 'main' && idx === 0
      nextBtn.disabled = mode === 'main' && idx === SINGLE_ROUND_STEPS.length - 1
      tier2Btn.classList.toggle('active', mode === 'tier2')
      r2Btn.classList.toggle('active', mode === 'r2')

      pipNodes.forEach((p, i) => {
        p.classList.toggle('active', mode === 'main' && i === idx)
        p.classList.toggle('done', mode === 'main' && i < idx)
      })

      const activeSet = new Set(s.lines)
      lineNodes.forEach(node => {
        const ln = Number(node.dataset.ln)
        const hit = activeSet.has(ln)
        node.classList.toggle('hl', hit && !s.hostInserted)
        node.classList.toggle('hl-host', hit && s.hostInserted)
        node.classList.toggle('dim', !hit)
      })

      u1Box.className = `viz-univ ${s.u1.cls}`
      u1Name.textContent = mode === 'r2' ? 'Shared App · Round 1' : 'Private Copy #1'
      u1State.textContent = s.u1.state
      u1Meta.textContent = s.u1.meta

      if (s.u2) {
        univGrid.style.gridTemplateColumns = '1fr 1fr'
        u2Box.style.display = ''
        u2Box.className = `viz-univ ${s.u2.cls}`
        u2State.textContent = s.u2.state
        u2Meta.textContent = s.u2.meta
      } else {
        univGrid.style.gridTemplateColumns = '1fr'
        u2Box.style.display = 'none'
      }

      actKicker.className = 'viz-action-kicker' + (s.hostInserted ? ' host' : '')
      actKicker.textContent = s.kicker
      actTitle.textContent = s.title
      actWire.innerHTML = highlightKovo(s.wire)
      actDb.textContent = s.db
      actExplain.textContent = s.explain
    }

    pipNodes.forEach(p =>
      p.addEventListener('click', () => {
        stopPlay()
        mode = 'main'
        idx = Number(p.dataset.idx)
        render()
      }),
    )
    prevBtn.addEventListener('click', () => {
      stopPlay()
      if (mode !== 'main') {
        mode = 'main'
        idx = SINGLE_ROUND_STEPS.length - 1
      } else if (idx > 0) idx--
      render()
    })
    nextBtn.addEventListener('click', () => {
      stopPlay()
      if (mode !== 'main') {
        mode = 'main'
        idx = 0
      } else if (idx < SINGLE_ROUND_STEPS.length - 1) idx++
      render()
    })
    tier2Btn.addEventListener('click', () => {
      stopPlay()
      mode = mode === 'tier2' ? 'main' : 'tier2'
      render()
    })
    r2Btn.addEventListener('click', () => {
      stopPlay()
      mode = mode === 'r2' ? 'main' : 'r2'
      render()
    })
    playBtn.addEventListener('click', () => {
      if (timer) {
        stopPlay()
        return
      }
      mode = 'main'
      if (idx === SINGLE_ROUND_STEPS.length - 1) idx = 0
      playBtn.textContent = 'Pause'
      render()
      timer = setInterval(() => {
        if (idx < SINGLE_ROUND_STEPS.length - 1) {
          idx++
          render()
        } else {
          stopPlay()
        }
      }, 2200)
    })

    render()
  }
}

customElements.define('kovo-proof-scrubber', KovoProofScrubber)
