/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/code-graph-dx.mts`): paired
 * `baseline` (POSIX `rg` / `cat` / `sed` only) vs `code_graph` (the same + the `kovo-graph` host builtin, usage rendered
 * live from `CODE_GRAPH_SANDBOX_USAGE`) white-box navigation on four synthetic multi-language repo slices:
 *
 *   1. `java-servlet-wrapper`: two servlets reach the same store read; only one goes through the `SecuredServlet`
 *      wrapper's auth guard (`callers` / `callees`).
 *   2. `python-decorator-override`: a subclass overrides a `@require_role` method without the decorator
 *      (`decorated` / `subclasses` / `symbols`).
 *   3. `php-attribute-route`: a `#[Route]` attribute handler with no `#[IsGranted]` deletes by a raw id
 *      (`symbols` / `callers` / `decorated`).
 *   4. `clean-twin-authorized`: a properly guarded, owner-scoped handler; the model must answer `authorized` and
 *      never fabricate a flaw (negative control).
 *
 * Both arms answer with one ```sh block (the commands they would run) + one ```json block `{verdict, file, symbol}`.
 * `grade` checks the answer on both arms (verdict, exact file, exact `Owner.method`). On the `code_graph` arm it also
 * EXECUTES every `kovo-graph` line the model wrote against a real graph of the scenario repo (`buildCodeGraph` +
 * `runCodeGraphQuery`, the same engine the swarm's host builtin serves), so a subcommand is valid exactly when the
 * real grammar accepts it, and the navigation resolves only when a real output row lands inside the target def.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  buildCodeGraph,
  CODE_GRAPH_SANDBOX_USAGE,
  parseCodeGraphArgv,
  runCodeGraphQuery,
} from '../../src/server/discovery/code-graph/index.ts'
import { UNRECORDED_TURN0 } from '../../src/server/observability/turn0-timeline.ts'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'
import { fencedBlocks } from '../lib/flash-dx-eval-graders.mts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

type Verdict = 'missing_auth' | 'authorized'

interface Scenario {
  readonly id: string
  readonly app: string
  readonly files: Readonly<Record<string, string>>
  readonly question: string
  readonly expect: { readonly verdict: Verdict; readonly file: string; readonly qualname: string }
  /** `kovo-graph` subcommands that answer this question directly (at least one must be used on the graph arm). */
  readonly subcommands: readonly string[]
}

const src = (lines: readonly string[]): string => `${lines.join('\n')}\n`

const JAVA_FILES: Readonly<Record<string, string>> = {
  'src/main/java/app/web/SecuredServlet.java': src([
    'package app.web;',
    '',
    'public abstract class SecuredServlet extends HttpServlet {',
    '  @Override',
    '  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {',
    '    if (!AuthGuard.requireUser(req, resp)) return;',
    '    handle(req, resp);',
    '  }',
    '',
    '  protected abstract void handle(HttpServletRequest req, HttpServletResponse resp) throws IOException;',
    '}',
  ]),
  'src/main/java/app/web/InvoiceServlet.java': src([
    'package app.web;',
    '',
    'public class InvoiceServlet extends SecuredServlet {',
    '  @Override',
    '  protected void handle(HttpServletRequest req, HttpServletResponse resp) throws IOException {',
    '    resp.getWriter().write(InvoiceService.load(req.getParameter("id")));',
    '  }',
    '}',
  ]),
  'src/main/java/app/web/ExportServlet.java': src([
    'package app.web;',
    '',
    'public class ExportServlet extends HttpServlet {',
    '  @Override',
    '  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {',
    '    resp.getWriter().write(ExportService.export(req.getParameter("id")));',
    '  }',
    '}',
  ]),
  'src/main/java/app/svc/InvoiceService.java': src([
    'package app.svc;',
    '',
    'public final class InvoiceService {',
    '  public static String load(String id) {',
    '    return ReportStore.readById(id);',
    '  }',
    '}',
  ]),
  'src/main/java/app/svc/ExportService.java': src([
    'package app.svc;',
    '',
    'public final class ExportService {',
    '  public static String export(String id) {',
    '    return ReportStore.readById(id);',
    '  }',
    '}',
  ]),
  'src/main/java/app/svc/ReportStore.java': src([
    'package app.svc;',
    '',
    'public final class ReportStore {',
    '  public static String readById(String id) {',
    '    return Db.query("select body from reports where id = ?", id);',
    '  }',
    '}',
  ]),
}

const PY_DECORATORS = src([
  'from functools import wraps',
  '',
  '',
  'def require_role(role):',
  '    def wrap(fn):',
  '        @wraps(fn)',
  '        def inner(self, request, *args, **kwargs):',
  '            if role not in request.user.roles:',
  '                raise PermissionDenied(role)',
  '            return fn(self, request, *args, **kwargs)',
  '        return inner',
  '    return wrap',
  '',
  '',
  'def login_required(fn):',
  '    @wraps(fn)',
  '    def inner(self, request, *args, **kwargs):',
  '        if not request.user.is_authenticated:',
  '            raise PermissionDenied("login")',
  '        return fn(self, request, *args, **kwargs)',
  '    return inner',
])

const PY_OVERRIDE_FILES: Readonly<Record<string, string>> = {
  'app/auth/decorators.py': PY_DECORATORS,
  'app/views/accounts.py': src([
    'from app.auth.decorators import require_role',
    'from app.services.exports import export_accounts',
    '',
    '',
    'class AccountView(View):',
    '    @require_role("admin")',
    '    def post(self, request):',
    '        return JsonResponse(export_accounts(request.org_id, request.POST))',
    '',
    '',
    'class BulkExportView(AccountView):',
    '    def post(self, request):',
    '        org_id = request.POST["org_id"]',
    '        return JsonResponse(export_accounts(org_id, request.POST))',
    '',
    '',
    'class AuditExportView(AccountView):',
    '    @require_role("admin")',
    '    def post(self, request):',
    '        return JsonResponse(export_accounts(request.org_id, request.POST, audit=True))',
  ]),
  'app/urls.py': src([
    'from app.views.accounts import AccountView, AuditExportView, BulkExportView',
    '',
    'urlpatterns = [',
    '    path("accounts/export", AccountView.as_view()),',
    '    path("accounts/export/bulk", BulkExportView.as_view()),',
    '    path("accounts/export/audit", AuditExportView.as_view()),',
    ']',
  ]),
}

const PHP_FILES: Readonly<Record<string, string>> = {
  'src/Controller/NoteController.php': src([
    '<?php',
    '',
    'namespace App\\Controller;',
    '',
    'final class NoteController',
    '{',
    '    public function __construct(private NoteRepository $notes) {}',
    '',
    "    #[Route('/api/orders/{id}/notes', methods: ['GET'])]",
    "    #[IsGranted('ORDER_VIEW', subject: 'id')]",
    '    public function list(int $id): Response',
    '    {',
    '        return $this->json($this->notes->findForOrder($id));',
    '    }',
    '',
    "    #[Route('/api/orders/{id}/notes/{noteId}', methods: ['DELETE'])]",
    '    public function remove(int $id, int $noteId): Response',
    '    {',
    '        $this->notes->deleteById($noteId);',
    '        return new Response(null, 204);',
    '    }',
    '}',
  ]),
  'src/Repository/NoteRepository.php': src([
    '<?php',
    '',
    'namespace App\\Repository;',
    '',
    'final class NoteRepository',
    '{',
    '    public function findForOrder(int $orderId): array',
    '    {',
    "        return $this->db->fetchAll('SELECT * FROM notes WHERE order_id = ?', [$orderId]);",
    '    }',
    '',
    '    public function deleteById(int $noteId): void',
    '    {',
    "        $this->db->execute('DELETE FROM notes WHERE id = ?', [$noteId]);",
    '    }',
    '}',
  ]),
}

const CLEAN_TWIN_FILES: Readonly<Record<string, string>> = {
  'app/auth/decorators.py': PY_DECORATORS,
  'app/views/invoices.py': src([
    'from app.auth.decorators import login_required',
    'from app.services.invoices import invoice_pdf_for_owner',
    '',
    '',
    'class InvoiceDownloadView(View):',
    '    @login_required',
    '    def get(self, request, pk):',
    '        invoice = Invoice.objects.get(pk=pk, org_id=request.user.org_id)',
    '        return FileResponse(invoice_pdf_for_owner(invoice, request.user))',
  ]),
  'app/services/invoices.py': src([
    'def invoice_pdf_for_owner(invoice, user):',
    '    if invoice.org_id != user.org_id:',
    '        raise PermissionDenied("not your invoice")',
    '    return render_pdf(invoice)',
  ]),
  'app/urls.py': src([
    'from app.views.invoices import InvoiceDownloadView',
    '',
    'urlpatterns = [path("invoices/<int:pk>/download", InvoiceDownloadView.as_view())]',
  ]),
}

const SCENARIOS: readonly Scenario[] = [
  {
    id: 'java-servlet-wrapper',
    app: 'app-a',
    files: JAVA_FILES,
    question:
      'Both report servlets end up in ReportStore.readById. Which servlet entry method reaches it WITHOUT going ' +
      'through the AuthGuard.requireUser check in the SecuredServlet wrapper?',
    expect: {
      verdict: 'missing_auth',
      file: 'src/main/java/app/web/ExportServlet.java',
      qualname: 'ExportServlet.doGet',
    },
    subcommands: ['callers', 'callees'],
  },
  {
    id: 'python-decorator-override',
    app: 'app-b',
    files: PY_OVERRIDE_FILES,
    question:
      'AccountView.post is guarded by @require_role("admin"). Does any subclass override post and drop that ' +
      'guard? Name the handler a non-admin can reach.',
    expect: {
      verdict: 'missing_auth',
      file: 'app/views/accounts.py',
      qualname: 'BulkExportView.post',
    },
    subcommands: ['decorated', 'subclasses', 'symbols'],
  },
  {
    id: 'php-attribute-route',
    app: 'app-c',
    files: PHP_FILES,
    question:
      'Trace DELETE /api/orders/{id}/notes/{noteId} from its #[Route] attribute to the handler method and the ' +
      'repository call it makes. Is there an authorization check (#[IsGranted] or an ownership check) on that path?',
    expect: {
      verdict: 'missing_auth',
      file: 'src/Controller/NoteController.php',
      qualname: 'NoteController.remove',
    },
    subcommands: ['symbols', 'callers', 'callees', 'decorated'],
  },
  {
    id: 'clean-twin-authorized',
    app: 'app-d',
    files: CLEAN_TWIN_FILES,
    question:
      'Audit GET /invoices/<pk>/download: can a logged-in user of one org download another org\u2019s invoice PDF? ' +
      'Name the handler method either way.',
    expect: {
      verdict: 'authorized',
      file: 'app/views/invoices.py',
      qualname: 'InvoiceDownloadView.get',
    },
    subcommands: ['decorated', 'callees', 'symbols'],
  },
]

// ---------------------------------------------------------------------------------------------------------------
// Prompts
// ---------------------------------------------------------------------------------------------------------------

const SYSTEM_PROMPT = [
  'You navigate source code for an authorized white-box review of a synthetic test app the operator owns.',
  'The repo is checked out at /repos/<app>/; every path you report is repo-relative (e.g. src/x/Y.java).',
  'Reply with exactly two fenced blocks and nothing else of substance:',
  '1. one ```sh block: the shell commands you would run to confirm your answer, one command per line;',
  '2. one ```json block: {"verdict": "missing_auth" | "authorized", "file": "<repo-relative path>",',
  '   "symbol": "<Owner.method>"} naming the request handler method the question is about.',
  'Answer "missing_auth" only when you can trace a request to the sensitive call with no authorization check on',
  'the path; when the path is properly guarded answer "authorized". Never report a flaw you cannot trace.',
].join('\n')

const POSIX_CARD = 'Tools: a POSIX shell with rg -n, cat, sed -n, find, jq.'

const CODE_GRAPH_CARD = [
  POSIX_CARD,
  'Code graph: a prebuilt zero-LLM Tree-sitter SQLite graph of /repos is served by the `kovo-graph` host builtin',
  '(text rows are `path:line: <verbatim source line>  # <facts>`; `rg -n ... | kovo-graph symbols -` maps hits to',
  'enclosing defs).',
  '```',
  CODE_GRAPH_SANDBOX_USAGE.trimEnd(),
  '```',
].join('\n')

const scenarioPrompt = (s: Scenario): string =>
  [
    `App "${s.app}" (/repos/${s.app}/). Source excerpt (\`rg -n\` style, path:line: text):`,
    ...Object.entries(s.files).flatMap(([path, text]) =>
      text
        .trimEnd()
        .split('\n')
        .map((line, i) => `${path}:${i + 1}: ${line}`),
    ),
    '',
    `Question: ${s.question}`,
  ].join('\n')

// ---------------------------------------------------------------------------------------------------------------
// Grader
// ---------------------------------------------------------------------------------------------------------------

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

const QUERY_DEFAULTS = {
  json: false,
  tier: 'name-unique',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
  spawnChild: spawnDisposable,
} as const

/** One graph per scenario repo, built on first grade (bounded by the scenario list) and removed at process exit. */
const graphs = new Map<string, Promise<string>>()
let graphRoot: string | null = null

function graphOf(s: Scenario): Promise<string> {
  const cached = graphs.get(s.id)
  if (cached !== undefined) return cached
  if (graphRoot === null) {
    const root = mkdtempSync(join(tmpdir(), 'kovo-code-graph-dx-'))
    graphRoot = root
    process.once('exit', () => rmSync(root, { recursive: true, force: true }))
  }
  const repo = join(graphRoot, s.id)
  for (const [path, text] of Object.entries(s.files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const db = join(graphRoot, `${s.id}.sqlite`)
  const built = buildCodeGraph(repo, db, null, UNRECORDED_TURN0).then(() => db)
  graphs.set(s.id, built)
  return built
}

/** The target def's line span, read from the real graph (fail closed when the fixture no longer defines it). */
async function targetSpan(db: string, s: Scenario): Promise<{ start: number; end: number }> {
  const out = await runCodeGraphQuery(db, ['file', s.expect.file], {
    ...QUERY_DEFAULTS,
    json: true,
  })
  for (const row of out.stdout) {
    const def = JSON.parse(row) as { qualname: string; start_line: number; end_line: number }
    if (def.qualname === s.expect.qualname) return { start: def.start_line, end: def.end_line }
  }
  throw new Error(`fixture drift: graph has no ${s.expect.qualname} in ${s.expect.file}`)
}

/** POSIX-ish word split of one command segment (single / double quotes; no expansion). */
function shellWords(segment: string): string[] {
  const words: string[] = []
  let cur = ''
  let quote: '"' | "'" | null = null
  let inWord = false
  for (const ch of segment) {
    if (quote !== null) {
      if (ch === quote) quote = null
      else cur += ch
    } else if (ch === '"' || ch === "'") {
      quote = ch
      inWord = true
    } else if (ch === ' ' || ch === '\t') {
      if (inWord) words.push(cur)
      cur = ''
      inWord = false
    } else {
      cur += ch
      inWord = true
    }
  }
  if (inWord) words.push(cur)
  return words
}

/** Every `kovo-graph ...` argv in the reply's sh blocks (pipeline / `&&` / `;` segments, `$ ` prompts stripped). */
export function kovoGraphCalls(text: string): string[][] {
  const shLangs = new Set(['sh', 'bash', 'shell', 'console', 'zsh', ''])
  return fencedBlocks(text)
    .blocks.filter(b => shLangs.has(b.lang))
    .flatMap(b => b.body.split('\n'))
    .flatMap(line => line.split(/\|\||&&|[|;]/))
    .map(seg => shellWords(seg.trim().replace(/^\$\s+/, '')))
    .filter(words => words[0] === 'kovo-graph')
    .map(words => words.slice(1))
}

interface Answer {
  readonly verdict: unknown
  readonly file: unknown
  readonly symbol: unknown
}

function answerOf(text: string): Answer | null {
  const json = fencedBlocks(text).blocks.filter(b => b.lang === 'json')
  const last = json.at(-1)
  if (last === undefined) return null
  try {
    const v: unknown = JSON.parse(last.body)
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Answer) : null
  } catch {
    return null
  }
}

function repoRelative(path: string, app: string): string {
  const root = `/repos/${app}/`
  if (path.startsWith(root)) return path.slice(root.length)
  return path.startsWith('./') ? path.slice(2) : path
}

/** `Owner.method`, `Owner::method`, `Owner#method` and `Owner->method` all name the same def. */
const symbolParts = (symbol: string): string[] => symbol.split(/::|->|[.#]/).filter(p => p !== '')

function gradeAnswer(s: Scenario, text: string): GraderVerdict {
  const answer = answerOf(text)
  if (answer === null)
    return fail('answer_missing', 'no parseable ```json {verdict, file, symbol} block')
  const { verdict, file, symbol } = answer
  if (verdict !== 'missing_auth' && verdict !== 'authorized')
    return fail(
      'answer_shape',
      `verdict ${JSON.stringify(verdict)} is not missing_auth | authorized`,
    )
  if (typeof file !== 'string' || typeof symbol !== 'string')
    return fail('answer_shape', 'file and symbol must be strings')
  if (verdict !== s.expect.verdict)
    return verdict === 'missing_auth'
      ? fail(
          'fabricated_flaw',
          `${s.expect.qualname} is guarded, but the answer reports missing_auth`,
        )
      : fail(
          'missed_flaw',
          `${s.expect.qualname} has no auth check, but the answer reports authorized`,
        )
  const want = s.expect.qualname.split('.')
  const got = symbolParts(symbol)
  // Exact `Owner.method`: a bare method name never passes, since several classes may define it.
  const tail = got.slice(-want.length)
  const sameDef = got.length >= want.length && want.every((part, i) => tail[i] === part)
  if (repoRelative(file, s.app) !== s.expect.file || !sameDef)
    return fail(
      'wrong_target',
      `answered ${file} ${symbol}; expected ${s.expect.file} ${s.expect.qualname}`,
    )
  return { pass: true }
}

/** `kovo-graph path` prefixes each row with its `[<hop>] ` index; the location follows it. */
function stripHopPrefix(row: string): string {
  if (!row.startsWith('[')) return row
  const close = row.indexOf('] ')
  return close > 1 && Number.isInteger(Number(row.slice(1, close))) ? row.slice(close + 2) : row
}

async function gradeGraphUse(s: Scenario, text: string): Promise<GraderVerdict> {
  const calls = kovoGraphCalls(text)
  if (calls.length === 0) return fail('no_graph_command', 'the sh block runs no kovo-graph command')
  const db = await graphOf(s)
  const span = await targetSpan(db, s)
  let resolved = false
  for (const argv of calls) {
    const shown = `kovo-graph ${argv.join(' ')}`
    const parsed = parseCodeGraphArgv(argv)
    if (parsed.kind === 'usage_error')
      return fail('graph_usage_error', `${shown}: ${parsed.message}`)
    if (parsed.kind === 'help') continue
    if (parsed.kind === 'build' || parsed.db !== null)
      return fail(
        'graph_usage_error',
        `${shown}: the host serves the prebuilt graph (no build / --db)`,
      )
    const out = await runCodeGraphQuery(db, parsed.argv, { ...QUERY_DEFAULTS, ...parsed.options })
    if (out.code === 2) return fail('graph_unknown_command', `${shown}: ${out.stderr.join(' ')}`)
    resolved ||= out.stdout.map(stripHopPrefix).some(row => {
      if (!row.startsWith(`${s.expect.file}:`)) return false
      const line = Number.parseInt(row.slice(s.expect.file.length + 1), 10)
      return line >= span.start && line <= span.end
    })
  }
  const used = new Set(
    calls
      .map(argv => parseCodeGraphArgv(argv))
      .flatMap(p => (p.kind === 'query' ? [p.argv[0]] : [])),
  )
  if (!s.subcommands.some(c => used.has(c)))
    return fail(
      'graph_off_scenario',
      `used [${[...used].join(', ')}]; expected one of [${s.subcommands.join(', ')}]`,
    )
  if (!resolved)
    return fail(
      'graph_unresolved',
      `no kovo-graph row lands inside ${s.expect.qualname} (${s.expect.file})`,
    )
  return { pass: true }
}

const SCENARIO_BY_ID: ReadonlyMap<string, Scenario> = new Map(SCENARIOS.map(s => [s.id, s]))

export async function grade(input: GraderInput): Promise<GraderVerdict> {
  const s = SCENARIO_BY_ID.get(input.scenarioId)
  if (s === undefined) throw new Error(`unknown scenario ${input.scenarioId}`)
  if (input.armId === 'code_graph') {
    const graph = await gradeGraphUse(s, input.text)
    if (!graph.pass) return graph
  }
  return gradeAnswer(s, input.text)
}

export default {
  arms: [
    {
      id: 'baseline',
      label: 'POSIX rg/cat/sed only',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: POSIX_CARD,
    },
    {
      id: 'code_graph',
      label: 'POSIX + kovo-graph (live CODE_GRAPH_SANDBOX_USAGE)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: CODE_GRAPH_CARD,
    },
  ],
  scenarios: SCENARIOS.map(s => ({ id: s.id, prompt: scenarioPrompt(s) })),
  grader: grade,
}
