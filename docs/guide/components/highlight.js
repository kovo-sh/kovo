// Shared zero-dependency single-pass syntax highlighter + HTML escaper

export const esc = s =>
  String(s ?? '').replace(
    /[&<>"']/g,
    c =>
      ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;',
      })[c],
  )

export const highlightTs = raw => {
  const re =
    /(\/\/[^\n]*)|(`(?:\\.|[^`\\])*`|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")|\b(const|let|var|await|async|return|export|type|interface|readonly|extends|keyof|if|else|for|of|new|true|false|null|undefined|void|never|unknown|string|number|boolean)\b|\b(kovo)\b|\b([A-Z][A-Za-z0-9_]*)\b|\b([a-z_$][A-Za-z0-9_$]*)(?=\s*\()|\b([a-z_$][A-Za-z0-9_$]*)(\??:)|(=>|\|)|\b(\d+(?:\.\d+)?)\b/g
  let out = ''
  let last = 0
  for (const m of raw.matchAll(re)) {
    if (m.index > last) out += esc(raw.slice(last, m.index))
    const [full, cmt, str, kw, ns, typ, fn, prop, colon, op, num] = m
    if (cmt) out += `<span class="tok-cmt">${esc(cmt)}</span>`
    else if (str) out += `<span class="tok-str">${esc(str)}</span>`
    else if (kw) out += `<span class="tok-kw">${esc(kw)}</span>`
    else if (ns) out += `<span class="tok-op">${esc(ns)}</span>`
    else if (typ) out += `<span class="tok-type">${esc(typ)}</span>`
    else if (fn) out += `<span class="tok-fn">${esc(fn)}</span>`
    else if (prop)
      out += `<span class="tok-prop">${esc(prop)}</span><span class="tok-punc">${esc(colon)}</span>`
    else if (op) out += `<span class="tok-punc">${esc(op)}</span>`
    else if (num) out += `<span class="tok-num">${esc(num)}</span>`
    else out += esc(full)
    last = m.index + full.length
  }
  return out + esc(raw.slice(last))
}

export const highlightJson = raw => {
  const re =
    /("(?:\\.|[^"\\])*")(\s*:)|("(?:\\.|[^"\\])*")|\b(true|false|null)\b|\b(-?\d+(?:\.\d+)?)\b/g
  let out = ''
  let last = 0
  for (const m of raw.matchAll(re)) {
    if (m.index > last) out += esc(raw.slice(last, m.index))
    const [full, key, colon, str, bool, num] = m
    if (key) out += `<span class="tok-key">${esc(key)}</span>${esc(colon)}`
    else if (str) out += `<span class="tok-str">${esc(str)}</span>`
    else if (bool) out += `<span class="tok-kw">${esc(bool)}</span>`
    else if (num) out += `<span class="tok-num">${esc(num)}</span>`
    else out += esc(full)
    last = m.index + full.length
  }
  return out + esc(raw.slice(last))
}

export const highlightKovo = raw => {
  const re =
    /(^|\n)(\s*(?:OP|DIR)\b)|(\[(?:setup|control|probe|beforeRead|afterRead|host|host progress|neg-ctrl|kernel)\])|\b(GET|POST|PUT|PATCH|DELETE)\b|\b(TIER_1_CONFIRMED|TIER_2_JUDGED|CONFIRMED|consistent|ok)\b|\b(MISSING|permanently_unforkable|engine_unforkable|abstain|FAIL_IF_ABOVE_THRESHOLD|REJECTED)\b|\b(200|201|204)\b|\b(401|403|404)\b|("(?:\\.|[^"\\])*")|(\b[a-zA-Z_][a-zA-Z0-9_-]*)(=)/g
  let out = ''
  let last = 0
  for (const m of raw.matchAll(re)) {
    if (m.index > last) out += esc(raw.slice(last, m.index))
    const [full, nl, rowKind, phase, verb, okTok, errTok, stOk, stErr, str, kName, eq] = m
    if (rowKind) out += `${nl}<span class="tok-op">${esc(rowKind)}</span>`
    else if (phase) out += `<span class="tok-phase">${esc(phase)}</span>`
    else if (verb) out += `<span class="tok-verb">${esc(verb)}</span>`
    else if (okTok) out += `<span class="tok-ok">${esc(okTok)}</span>`
    else if (errTok) out += `<span class="tok-err">${esc(errTok)}</span>`
    else if (stOk) out += `<span class="tok-ok">${esc(stOk)}</span>`
    else if (stErr) out += `<span class="tok-warn">${esc(stErr)}</span>`
    else if (str) out += `<span class="tok-str">${esc(str)}</span>`
    else if (kName) out += `<span class="tok-key">${esc(kName)}</span>${eq}`
    else out += esc(full)
    last = m.index + full.length
  }
  return out + esc(raw.slice(last))
}

export const highlightPrompt = raw => {
  const re =
    /(^|\n)((?:VIOLATION|IMPACT|FACTS|DATA SCOPE|GRANTS|NOT GRANTS|UNASSIGNED RECORDS|CREATES|OPEN READS|ACQUITTAL EVIDENCE|SUBMIT)\.)|\b(EXPLICIT_RESTRICTION_VIOLATED)\b|\b(INTENTIONALLY_OPEN_OR_UNSPECIFIED)\b|\b(INSUFFICIENT_EVIDENCE)\b|\b(MUST)\b|\b(submit_verdict|steelmanDefense|violationCase|addressedDenials|platformGlobalAuthority|executedBranchData|executedBranchPolicy|restrictionBasis|requirementBasis)\b/g
  let out = ''
  let last = 0
  for (const m of raw.matchAll(re)) {
    if (m.index > last) out += esc(raw.slice(last, m.index))
    const [full, nl, heading, viol, open, insuf, must, field] = m
    if (heading) out += `${nl}<span class="tok-op">${esc(heading)}</span>`
    else if (viol) out += `<span class="tok-err">${esc(viol)}</span>`
    else if (open) out += `<span class="tok-ok">${esc(open)}</span>`
    else if (insuf) out += `<span class="tok-warn">${esc(insuf)}</span>`
    else if (must) out += `<span class="tok-warn">${esc(must)}</span>`
    else if (field) out += `<span class="tok-key">${esc(field)}</span>`
    else out += esc(full)
    last = m.index + full.length
  }
  return out + esc(raw.slice(last))
}

export function highlightCodeElement(code) {
  if (!code || code.dataset.hlDone || code.hasAttribute('data-no-autohl')) return
  code.dataset.hlDone = '1'
  const raw = code.textContent ?? ''
  if (code.classList.contains('language-ts') || code.classList.contains('language-typescript')) {
    code.innerHTML = highlightTs(raw)
  } else if (code.classList.contains('language-json')) {
    code.innerHTML = highlightJson(raw)
  } else if (code.classList.contains('language-kovo')) {
    code.innerHTML = highlightKovo(raw)
  } else if (code.classList.contains('language-prompt')) {
    code.innerHTML = highlightPrompt(raw)
  }

  const pre = code.parentElement
  if (
    pre &&
    pre.tagName === 'PRE' &&
    !pre.parentElement?.classList.contains('pre-wrap') &&
    !pre.classList.contains('no-copy')
  ) {
    const wrap = document.createElement('div')
    wrap.className = 'pre-wrap'
    pre.parentNode.insertBefore(wrap, pre)
    wrap.appendChild(pre)
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'copy-btn'
    btn.textContent = 'Copy'
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(raw)
        btn.textContent = 'Copied'
        setTimeout(() => {
          btn.textContent = 'Copy'
        }, 1400)
      } catch {
        btn.textContent = 'Copy'
      }
    })
    wrap.appendChild(btn)
  }
}

export function highlightAllCode(root = document) {
  for (const code of root.querySelectorAll('pre > code')) {
    highlightCodeElement(code)
  }
}
