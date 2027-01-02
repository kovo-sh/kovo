/**
 * Heavy-process census for pool-scheduler (local `probeLocal` + remote `REMOTE_PROBE_SCRIPT` awk, kept in parity).
 *
 * Input: `ps -eo pid=,ppid=,pgid=,stat=,etimes=,args=` (HEAVY_PS_ARGS). Legacy `<pgid> <stat> [etimes] args` lines
 * (no ancestry) are still read. The `etimes` column is optional, and a line without a leading `<pgid> <stat>` is
 * read as bare args in its own group (legacy fixtures). A missing age reads as settled.
 *
 * Rules (phantom-burst fix: idle daemons and wrapper bodies once reserved 2 cores each):
 *  - Classify by the executable only: the basename of argv[0] with any .sh/.mjs/.cjs/.js/.ts suffix removed.
 *    Flags and inline bodies are never substring-matched. `--packaging=docker` is not docker, and a
 *    `tailscaled be-child ssh --cmd=... worker-gate` wrapper is not a gate.
 *  - Launchers (node, nodejs, npx, env, bash, sh, dash, zsh) are classified by their script operand
 *    (`bash scripts/worker-gate.sh` -> gate, `npx tsx x.ts` -> tooling). `node --test` -> nodeTest. Inline
 *    inline bodies (`sh -c ...`, `node -e ...`) are opaque: they are never classified.
 *  - Idle infrastructure daemons never count (dockerd, docker-proxy, containerd, containerd-shim*, tailscaled,
 *    sshd, buildkitd, and `esbuild --service`). Chromium `--type=` helpers do not count either.
 *  - Zombie and stopped processes (stat Z / T) do not count.
 *  - One per process TREE, not per process group: worker-gate forks every phase under `set -m`, so one gate owns
 *    several pgids. Each heavy process joins the tree of its topmost heavy-classified ancestor (ppid walk through
 *    any non-heavy intermediates), and tree roots sharing a pgid merge (siblings under a non-heavy launcher).
 *    A line without ancestry columns is its own tree root. A tree reserves the ramped weight of its heaviest
 *    member, attributed to that member's kind (first in ps order on ties), so a fresh gate launched by an old
 *    `claude` room keeps the gate burst. load1 already captures real CPU, and the caller's in-flight jobs are
 *    already reserved.
 *
 * Active-CPU weights (phantom 0% lockout fix: a flat 2 cores per group made 5 idle `claude` rooms + 1 chromium read
 * as a saturated desktop at load1 < 3): every group reserves HEAVY_KIND_CORES[kind].fresh at launch, fading
 * linearly over HEAVY_RAMP_MS to its `settled` residual burst reserve. `kindCores` carries the per-kind sum;
 * pool-headroom.mjs folds it into headroom as max(load1, reserve).
 *
 * Pool-headroom pessimism fix (4 I/O-waiting Playwright `node --test` groups + 10 idle `claude` rooms once charged
 * 18 phantom cores at load1 2.3 on 32 cores): the synthetic reserve only bridges the load1 lag window, so
 * HEAVY_RAMP_MS equals the lease launch decay (pool-headroom LAUNCH_CPU_DECAY_MS, 45s). After it load1 + CPU PSI
 * govern steady state; `settled` keeps a full floor only for kinds whose bursts are genuinely CPU-bound and phasic
 * (tsc, gates, docker builds), while I/O-bound kinds (`claude` API waits, `node --test` suites) settle near zero. A docker
 * CLI that only waits for a container (`dockerClient`) settles at zero: the container's own CPU is in the measured load
 * (28 idle `docker container start --attach` once read as 28 busy cores and closed an idle 32-core worker).
 */

/** `ps -eo` column list both heavy probes use (pid/ppid carry the tree ancestry). */
export const HEAVY_PS_ARGS = Object.freeze(['-eo', 'pid=,ppid=,pgid=,stat=,etimes=,args='])
/** Ancestry-free `ps -eo` column list of the pgid-deduplicated benchmark census (pool-placement-spread.mts). */
export const PGID_PS_ARGS = Object.freeze(['-eo', 'pgid=,stat=,etimes=,args='])

export const HEAVY_KINDS = Object.freeze([
  'tsc',
  'nodeTest',
  'docker',
  'chromium',
  'claude',
  'tooling',
  'gate',
  'dockerClient',
])

const PROGRAM_KIND = Object.freeze({
  tsc: 'tsc',
  docker: 'docker',
  'docker-compose': 'docker',
  chromium: 'chromium',
  chrome: 'chromium',
  headless_shell: 'chromium',
  claude: 'claude',
  tsx: 'tooling',
  oxfmt: 'tooling',
  esbuild: 'tooling',
  'worker-gate': 'gate',
  'run-fast-tests': 'gate',
  'run-static-checks': 'gate',
})
const IDLE_DAEMON_RE =
  /^(?:dockerd|docker-proxy|containerd|containerd-shim.*|tailscaled|sshd.*|buildkitd)$/
/** A docker CLI that builds; every other one (`start --attach`, `run`, `logs`) only waits for a container. */
const DOCKER_BUILD_RE = /^(?:build|buildx|compose)$/
const LAUNCHER_RE = /^(?:node|nodejs|npx|env|bash|sh|dash|zsh)$/
const SHELL_RE = /^(?:bash|sh|dash|zsh)$/
const SHELL_INLINE_RE = /^-[A-Za-z]*c[A-Za-z]*$/
const NODE_INLINE_RE = /^(?:-e|-p|--eval|--print)$/
const VALUE_FLAG_RE =
  /^(?:-r|--require|--import|--loader|--experimental-loader|--test-concurrency|--test-reporter|--test-reporter-destination|--test-name-pattern)$/
const STRUCTURED_LINE_RE = /^(\d+)\s+([A-Za-z<+]+)\s+(?:(\d+)\s+)?(\S.*)$/
const TREE_LINE_RE = /^(\d+)\s+(\d+)\s+(\d+)\s+([A-Za-z<+]+)\s+(?:(\d+)\s+)?(\S.*)$/
const MAX_LAUNCHER_HOPS = 4

/** Per-kind active-CPU reserve (cores) of one untracked group: `fresh` at launch, `settled` after the ramp. */
export const HEAVY_KIND_CORES = Object.freeze({
  tsc: Object.freeze({ settled: 2, fresh: 4 }),
  nodeTest: Object.freeze({ settled: 0.5, fresh: 4 }),
  docker: Object.freeze({ settled: 1, fresh: 2 }),
  chromium: Object.freeze({ settled: 1, fresh: 2 }),
  claude: Object.freeze({ settled: 0.1, fresh: 2 }),
  tooling: Object.freeze({ settled: 1, fresh: 2 }),
  gate: Object.freeze({ settled: 2, fresh: 8 }),
  dockerClient: Object.freeze({ settled: 0, fresh: 2 }),
})
/** Launch-burst window: the load1 lag bridge (pool-headroom re-exports it as LAUNCH_CPU_DECAY_MS). */
export const HEAVY_RAMP_MS = 45_000
const round2 = v => Math.round(v * 100) / 100

/** Reserve (cores) of one group of `kind` aged `ageSec` (unknown / negative age -> settled). */
export function heavyGroupCores(kind, ageSec) {
  const w = HEAVY_KIND_CORES[kind]
  if (!w) return 0
  if (!(Number.isFinite(ageSec) && ageSec >= 0)) return w.settled
  const t = (ageSec * 1000) / HEAVY_RAMP_MS
  return t >= 1 ? w.settled : w.fresh - (w.fresh - w.settled) * t
}

const programName = tok =>
  String(tok)
    .replace(/.*\//, '')
    .replace(/\.(?:sh|mjs|cjs|js|ts)$/, '')

/** Heavy kind of one args vector (whitespace-split `ps` args), or null. */
export function classifyHeavyArgs(tokens) {
  let i = 0
  for (let hop = 0; hop < MAX_LAUNCHER_HOPS && i < tokens.length; hop++) {
    const name = programName(tokens[i])
    if (IDLE_DAEMON_RE.test(name)) return null
    if (!LAUNCHER_RE.test(name)) {
      const kind = PROGRAM_KIND[name] ?? null
      if (kind === 'chromium' && tokens.some(t => t.startsWith('--type='))) return null
      if (name === 'docker' && !tokens.some(t => DOCKER_BUILD_RE.test(t))) return 'dockerClient'
      if (name === 'esbuild' && tokens.some(t => t === '--service' || t.startsWith('--service=')))
        return null
      return kind
    }
    const shell = SHELL_RE.test(name)
    const nodeish = name.startsWith('node')
    for (i++; i < tokens.length; i++) {
      const t = tokens[i]
      if (shell && SHELL_INLINE_RE.test(t)) return null
      if (nodeish && NODE_INLINE_RE.test(t)) return null
      if (nodeish && t === '--test') return 'nodeTest'
      if (VALUE_FLAG_RE.test(t)) i++
      else if (name === 'env' && t.includes('=')) continue
      else if (!t.startsWith('-')) break
    }
  }
  return null
}

/** One parsed `ps` line: tree (`pid ppid pgid stat [age] args`), legacy (`pgid stat [age] args`) or bare args. */
function parsePsLine(line, idx) {
  const t = TREE_LINE_RE.exec(line)
  if (t) return { pid: t[1], ppid: t[2], pgid: t[3], stat: t[4], age: t[5], args: t[6] }
  const m = STRUCTURED_LINE_RE.exec(line)
  if (m) return { pid: null, ppid: null, pgid: m[1], stat: m[2], age: m[3], args: m[4] }
  return { pid: null, ppid: null, pgid: `line:${idx}`, stat: '', age: undefined, args: line }
}

/** Count heavy process trees from `ps -eo pid=,ppid=,pgid=,stat=,etimes=,args=` output (+ per-kind ramped `kindCores`). */
export function countHeavyProcesses(psText) {
  const counts = Object.fromEntries(HEAVY_KINDS.map(k => [k, 0]))
  const kindCores = Object.fromEntries(HEAVY_KINDS.map(k => [k, 0]))
  const parent = new Map()
  const heavy = []
  const heavyByPid = new Map()
  let treeLines = 0
  String(psText)
    .split('\n')
    .forEach((raw, idx) => {
      const line = raw.trim()
      if (!line || line.includes('KOVO_POOL_PROBE')) return
      const p = parsePsLine(line, idx)
      if (p.pid !== null) {
        parent.set(p.pid, p.ppid)
        treeLines++
      }
      if (/^[ZT]/.test(p.stat)) return
      const kind = classifyHeavyArgs(p.args.split(/\s+/))
      if (!kind) return
      const cores = heavyGroupCores(kind, p.age === undefined ? NaN : Number(p.age))
      const entry = { ...p, kind, cores }
      heavy.push(entry)
      if (p.pid !== null) heavyByPid.set(p.pid, entry)
    })
  // Ancestry walk bounded by the listing size (a malformed ppid cycle cannot spin).
  const trees = new Map()
  for (const h of heavy) {
    let root = h
    let p = h.pid === null ? undefined : h.ppid
    for (let steps = 0; p !== undefined && steps < treeLines; steps++) {
      root = heavyByPid.get(p) ?? root
      p = parent.get(p)
    }
    const tree = trees.get(root.pgid)
    if (!tree) trees.set(root.pgid, { kind: h.kind, cores: h.cores })
    else if (h.cores > tree.cores) Object.assign(tree, { kind: h.kind, cores: h.cores })
  }
  for (const { kind, cores } of trees.values()) {
    counts[kind]++
    kindCores[kind] += cores
  }
  for (const k of HEAVY_KINDS) kindCores[k] = round2(kindCores[k])
  return { ...counts, total: trees.size, kindCores }
}

const awkStr = v => `"${v}"`
const AWK_KIND_MAP = Object.entries(PROGRAM_KIND)
  .filter(([prog]) => prog !== 'esbuild')
  .map(([prog, kind]) => `M[${awkStr(prog)}]=${awkStr(kind)}`)
  .join(';')
const AWK_KIND_CORES = HEAVY_KINDS.map(
  (k, i) =>
    `K[${i}]=${awkStr(k)};F[${awkStr(k)}]=${HEAVY_KIND_CORES[k].fresh};S[${awkStr(k)}]=${HEAVY_KIND_CORES[k].settled}`,
).join(';')

/**
 * POSIX awk port of countHeavyProcesses (two-pass: ancestry is resolved in END). Prints the tree total; with
 * `-v by=1` (REMOTE_PROBE_SCRIPT) it prints the per-kind breakdown token `total:c1,..,c7:w1,..,w7` (HEAVY_KINDS
 * order; see parseHeavyField). Exported for hermetic parity tests.
 */
export const REMOTE_HEAVY_PROC_AWK = [
  `BEGIN{${AWK_KIND_MAP};${AWK_KIND_CORES};R=${HEAVY_RAMP_MS / 1000}}`,
  'function pn(s){sub(/.*\\//,"",s);sub(/\\.(sh|mjs|cjs|js|ts)$/,"",s);return s}',
  'function has(re,  j){for(j=s;j<=NF;j++)if($j~re)return 1;return 0}',
  'function kind(  i,h,b,sh,nd){i=s;for(h=0;h<4&&i<=NF;h++){b=pn($i)',
  'if(b~/^(dockerd|docker-proxy|containerd|containerd-shim.*|tailscaled|sshd.*|buildkitd)$/)return ""',
  'if(b!~/^(node|nodejs|npx|env|bash|sh|dash|zsh)$/){',
  'if(M[b]=="chromium")return has("^--type=")?"":"chromium"',
  `if(b=="docker"&&!has("${DOCKER_BUILD_RE.source.replace('?:', '')}"))return "dockerClient"`,
  'if(b=="esbuild")return has("^--service(=|$)")?"":"tooling"',
  'return M[b]}',
  'sh=(b~/^(bash|sh|dash|zsh)$/);nd=(b~/^node/)',
  'for(i++;i<=NF;i++){if(sh&&$i~/^-[A-Za-z]*c[A-Za-z]*$/)return ""',
  'if(nd&&$i~/^(-e|-p|--eval|--print)$/)return ""',
  'if(nd&&$i=="--test")return "nodeTest"',
  'if($i~/^(-r|--require|--import|--loader|--experimental-loader|--test-concurrency|--test-reporter|--test-reporter-destination|--test-name-pattern)$/)i++',
  'else if(b=="env"&&$i~/=/)continue',
  'else if($i!~/^-/)break}}',
  'return ""}',
  'function w(k,a){if(a<0)return S[k];if(a>=R)return S[k];return F[k]-(F[k]-S[k])*a/R}',
  '/KOVO_POOL_PROBE/{next}',
  '{a=-1;d="";if($1~/^[0-9]+$/&&$2~/^[0-9]+$/&&$3~/^[0-9]+$/&&$4~/^[A-Za-z<+]+$/&&NF>4){',
  'd=$1;P[d]=$2;np++;g=$3;s=5;st=$4;if($5~/^[0-9]+$/&&NF>5){a=$5+0;s=6}}',
  'else if($1~/^[0-9]+$/&&$2~/^[A-Za-z<+]+$/&&NF>2){g=$1;s=3;st=$2',
  'if($3~/^[0-9]+$/&&NF>3){a=$3+0;s=4}}else{g="line:" NR;s=1;st=""}',
  'if(st~/^[ZT]/)next;k=kind();if(k=="")next',
  'hn++;HD[hn]=d;HG[hn]=g;HK[hn]=k;HW[hn]=w(k,a);if(d!="")HP[d]=hn}',
  'END{for(i=1;i<=hn;i++){r=i;p=(HD[i]!=""&&HD[i] in P)?P[HD[i]]:""',
  'for(j=0;p!=""&&j<np;j++){if(p in HP)r=HP[p];p=(p in P)?P[p]:""}',
  'q=HG[r];if(!(q in TK)){TK[q]=HK[i];TW[q]=HW[i];T[++tn]=q}else if(HW[i]>TW[q]){TK[q]=HK[i];TW[q]=HW[i]}}',
  'for(i=1;i<=tn;i++){q=T[i];n++;C[TK[q]]++;W[TK[q]]+=TW[q]}',
  'if(by!=1){print n+0;exit}c="";v="";for(i=0;i<' +
    String(HEAVY_KINDS.length) +
    ';i++){k=K[i];c=c (i?",":"") (C[k]+0)',
  'v=v (i?",":"") sprintf("%.2f",W[k]+0)}print (n+0) ":" c ":" v}',
].join('\n')

const HEAVY_FIELD_RE = /^(\d+):(\d+(?:,\d+)*):(\d+(?:\.\d+)?(?:,\d+(?:\.\d+)?)*)$/

/**
 * Parse the remote heavy field: a bare total (`3`, legacy probes) -> `{ total }` (flat-burst fallback downstream);
 * the `-v by=1` breakdown token -> countHeavyProcesses' shape. Anything else -> null (unknown, never guessed).
 */
export function parseHeavyField(token) {
  const t = String(token ?? '')
  if (/^\d+$/.test(t)) return { total: Number(t) }
  const m = HEAVY_FIELD_RE.exec(t)
  if (!m) return null
  const counts = m[2].split(',').map(Number)
  const cores = m[3].split(',').map(Number)
  if (counts.length !== HEAVY_KINDS.length || cores.length !== HEAVY_KINDS.length) return null
  const kindCores = Object.fromEntries(HEAVY_KINDS.map((k, i) => [k, cores[i]]))
  return {
    ...Object.fromEntries(HEAVY_KINDS.map((k, i) => [k, counts[i]])),
    total: Number(m[1]),
    kindCores,
  }
}
