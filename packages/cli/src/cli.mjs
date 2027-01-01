// `kovo` command-line entry: argument parsing, help/version, dispatch, and exit-code policy.
//   0 = success; 1 = error / timeout / auth failure / failed checks; 2 = scan found verified findings >= --fail-on.
import { parseArgs } from 'node:util'
import { agentExitCode } from './agent-envelope.mjs'
import { LAB_BOOT_LOG_TAIL_LINES } from './lab-network.mjs'
import { takeLabNews } from './lab-news.mjs'
import { SIGN_IN_VIA } from './lab-persona-labels.mjs'
import { helpFor, kovoCommand } from './user-command.mjs'
import { CliError, createContext, redactSecrets } from './util.mjs'
import {
  CLI_VERSION, DEFAULT_IMAGE_TAG, DEFAULT_KOVO_IMAGE, DEFAULT_WORKER_IMAGE, installSource, isNpxRun, nodeRuntimeLabel, versionLabel,
} from './version.mjs'
import { namesKovoHere } from './which-kovo.mjs'

const str = { type: 'string' }
const bool = { type: 'boolean' }
const DIR = { dir: str }
const CONN = { url: str, token: str }
const HELP = { help: { type: 'boolean', short: 'h' } }

const MAIN_HELP = `kovo ${CLI_VERSION} — launch Kovo and run headless security scans

Usage: kovo <command> [options]

Setup:
  setup     Install the sandbox, connect OpenRouter, and choose an app
  status    Show setup progress (pass --url for stack health)
  wait      Wait until setup, the lab, a scan or a step of yours is over
  lab       Boot the selected app in its sandbox (boot | stop | down | logs | mail | vendor | address)
  uninstall Remove Kovo (pass --purge to remove its data)

Stack (Docker Compose: kovo + docker-proxy with EXEC=0):
  up        Start Kovo (pins ${DEFAULT_KOVO_IMAGE})
  upgrade   Upgrade Kovo to this CLI's release, or take an update back (refuses while scans are running)
  down      Stop Kovo (data volumes are kept unless --volumes)
  logs      Show or follow container logs
  login     Mint a one-time browser sign-in link and save the CLI session
  doctor    Diagnose Node, Docker, compose, stack files, health, and isolation

Scanning (Web-RPC against the running server):
  scan      Create a project + run for --origin URLs and wait for results
  runs      list | inspect | export | approvals | approve | deny | stop | pause | resume | budget <run-id>
  persona   add | list | remove | test | subscribe: the test accounts Kovo signs in as (pass them to scan --persona)
  target    confirm <url> | show | clear: record the user's permission to scan a live staging/production app

Coding agents:
  guide     Print the guide for setup, lab and first scan, or one of its pages
  mcp       Serve Kovo findings to Claude Code, Cursor, Windsurf, … as an MCP server (stdio)

Options:
  -h, --help       Show help (also: kovo <command> --help)
  -v, --version    Print the CLI version

Upgrade:     kovo upgrade --help   (npx @kovo-sh/cli@latest upgrade, only when you run Kovo with npx)
             Compose only: KOVO_VERSION=<vX.Y.Z> docker compose up -d
Environment: KOVO_HOME (default ~/.kovo), KOVO_URL, KOVO_TOKEN, KOVO_DISABLE_UPDATE_CHECK=1
Exit codes:  0 ok · 1 error/timeout/auth · 2 scan found verified findings >= --fail-on · 3 scan waits for the user
             Every other command that only waits for your next step ends with 0: with --json, read "status".`

/**
 * The module of a command, with the vendors' service files, which it asks for while it works.
 * @template M @param {Promise<M>} module @returns {Promise<M>}
 */
const withVendors = async module => {
  const [loaded] = await Promise.all([module, import('./lab-vendor-catalog.mjs').then(catalog => catalog.loadVendorServices())])
  return loaded
}
const [persona, runControl, runs, target] = [
  () => import('./persona.mjs'), () => import('./run-control.mjs'), () => import('./runs.mjs'), () => import('./live-target.mjs'),
]

/** Only where this Kovo makes private copies of labs. */
const NO_COPIES = 'With KOVO_LAB_COPIES=0 in the environment, Kovo starts without private copies of labs and removes those there are.'

/**
 * `load` imports all the code of a command, and `run` gets it first. An upgrade can replace the installed files while the command
 * works, so nothing is imported later (`tests/kovo-cli.test.ts`). `offline`: it never asks the Kovo server. `helpHere`: what its help says
 * only on some computers.
 */
const COMMANDS = {
  guide: {
    options: { json: bool },
    offline: true,
    load: () => import('./guide.mjs'),
    run: ({ cmdGuide }, ctx, flags, _overrides, _argv, positionals) => cmdGuide(ctx, flags, positionals),
    positionals: 1,
    help: `Usage: kovo guide [<page>] [--json]

Print the guide that a coding agent follows after the install, or one of the pages it names (kovo guide lab-file). Both come
with this Kovo: no network and no setup are needed. The first line says where the file is.`,
  },
  up: {
    options: { ...DIR, port: str, bind: str, tag: str, pull: bool, 'no-wait': bool, timeout: str, json: bool },
    load: () => import('./stack-up.mjs'),
    run: ({ cmdUp }, ctx, flags, overrides) => cmdUp(ctx, flags, overrides),
    help: `Usage: kovo up [options]

Materialize docker-compose.yml + docker/chromium-seccomp.json into the Kovo home, pull the pinned
server and worker images, start the stack, wait for /health, and print a one-time sign-in link.

Options:
  --port <n>        Host port (default 8000; or KOVO_PORT)
  --bind <ip>       Host bind address (default 127.0.0.1; or KOVO_BIND_HOST)
  --tag <vX.Y.Z>    Image tag (default ${DEFAULT_IMAGE_TAG}, pins ${DEFAULT_WORKER_IMAGE})
  --dir <path>      Kovo home (default ~/.kovo; or KOVO_HOME)
  --pull            Re-pull images even if present locally
  --no-wait         Return right after \`docker compose up -d\`
  --timeout <sec>   Health wait timeout (default 180)
  --json            Machine-readable output`,
    helpHere: async (ctx, flags) => {
      const [{ hasCopyGate }, { resolveHome }] = await Promise.all([import('./lab-copy-gate.mjs'), import('./rpc.mjs')])
      return hasCopyGate(resolveHome(ctx, flags.dir)) ? `\n\n${NO_COPIES}` : ''
    },
  },
  upgrade: {
    options: { ...DIR, port: str, bind: str, tag: str, url: str, force: bool, back: bool, yes: bool, 'no-wait': bool, timeout: str, json: bool },
    load: () => import('./stack-upgrade.mjs'),
    run: ({ cmdUpgrade }, ctx, flags, overrides) => cmdUpgrade(ctx, flags, overrides),
    help: `Usage: kovo upgrade [options]

Move the server of an existing stack to the version of this CLI. When it has that version already,
the answer names the command that gets a newer Kovo for the way this one was installed. Only when you
run Kovo with npx, that is \`npx @kovo-sh/cli@latest upgrade\`.

Refuses while a scan is running or queued, refreshes docker-compose.yml +
docker/chromium-seccomp.json (your .env, compose.override.yml, and data volumes are kept), pulls
the pinned server + worker images if they are missing, recreates the containers, and waits for
/health.

A newer server can change the form of Kovo's database, which an older one then cannot open. It
saves a copy first, and --back takes the update back: it stops the server, puts the copy in place of
the database, and names the line that installs the version before. What was done in Kovo since the
update is not in the copy.

Options:
  --tag <vX.Y.Z>    Image tag (default ${DEFAULT_IMAGE_TAG}; an image of another version is refused)
  --back            Go back to the database from before the last update that changed it (asks first)
  --yes             With --back: the user has said yes
  --force           Upgrade or go back even if scans are running (they are interrupted)
  --url <url>       Server to check for active scans (default: the local stack)
  --port <n>        Host port (default: saved / 8000)
  --bind <ip>       Host bind address (default: saved / 127.0.0.1)
  --dir <path>      Kovo home (default ~/.kovo; or KOVO_HOME)
  --no-wait         Return right after \`docker compose up -d\`
  --timeout <sec>   Health wait timeout (default 180)
  --json            Machine-readable output

Docker Compose without the CLI: \`KOVO_VERSION=<vX.Y.Z> docker compose up -d\` in your compose directory.`,
  },
  down: {
    options: { ...DIR, volumes: bool, json: bool },
    load: () => Promise.all([runs(), import('./stack.mjs')]),
    run: ([{ agentCommand }, { cmdDown }], ctx, flags) => agentCommand(ctx, flags, 'down', emit => cmdDown(ctx, flags, emit)),
    help: `Usage: kovo down [--dir <path>] [--volumes] [--json]

Stop the stack, every running lab, and the virtual machine or WSL distro that Kovo made for itself, so
its memory is free. Data volumes (projects, runs, findings) are kept unless --volumes is passed. The next
\`kovo setup\` or \`kovo up\` starts the machine again.`,
  },
  setup: {
    options: {
      json: bool, resume: bool, reset: bool, 'restart-now': bool, 'restart-later': bool, 'key-stdin': bool,
      'browser-signin': bool, 'signin-code': str, 'key-prompt': bool,
      'skip-model-key': bool, 'model-key': bool, 'found-key': str, 'model-provider': str, 'model-region': str,
      'app-current': bool, 'app-folder': str, 'app-github': str, 'app-url': str,
      runtime: str, full: bool,
    },
    // `npx @kovo-sh/cli setup` has to install Kovo first.
    load: () => (isNpxRun() ? import('./self-install.mjs') : import('./setup.mjs')),
    run: (code, ctx, flags, overrides, argv) =>
      'installThenSetup' in code ? code.installThenSetup(ctx, flags, argv) : code.cmdSetup(ctx, flags, overrides.setup),
    help: `Usage: kovo setup [--json] [--full] [--resume]

Install or resume the sandbox and Kovo stack, connect OpenRouter, and choose an app.
\`npx @kovo-sh/cli setup\` first installs Kovo into ~/.kovo and puts \`kovo\` on the PATH.
Use --app-current, --app-folder <path>, --app-github <url>, or --app-url <url> to select the app.
With --json, setup never waits for the OpenRouter browser sign-in: it continues in the background (15 minutes);
\`kovo wait --json\` ends when it is over. In your own terminal, setup waits for the sign-in and goes on by itself.
Use --key-stdin to read an existing OpenRouter key from stdin.
Use --key-prompt in your own terminal to type or paste a key at a hidden prompt (needs a TTY; agents never run it).
Over SSH the sign-in link opens on any device, and its page shows a code: bring it back with --signin-code <code>, or paste
it where setup asks for it. Use --signin-code without a value for such a link anywhere else, such as in a container. Use
--browser-signin over SSH for the link that returns to localhost, when you forward the sign-in port yourself.
Setup uses an OpenRouter key that is there already: from OPENROUTER_API_KEY, or kept from an earlier install. Before it
uses one that another tool saved (OpenCode), it asks: --found-key yes uses it. Use --found-key no to sign in for another key.
Use --model-provider deepinfra, fireworks or together for the AI model of another provider than OpenRouter (openrouter goes
back). There is no browser sign-in for these: add --key-prompt or --key-stdin. The provider of before stays in Kovo, switched
off. --model-region us (Fireworks and Together) uses only computers in the United States; any takes that back.
Use --skip-model-key to continue without a key (add it later in the dashboard, or with --model-key).
On Windows, use --restart-now or --restart-later when Kovo asks about restarting.
On Linux, Kovo runs in its own small VM (no password needed). Use --runtime native to use Docker on this
machine instead (Kovo also falls back to it when this user cannot use KVM), or --runtime vm to switch back.
Use --reset to clear setup progress and start the steps again.
Kovo stays in the Docker it was set up in, whatever other Docker runs later. To move it to another one, run
\`kovo down\`, start that Docker (or, for Kovo's own sandbox, quit the others), then \`kovo setup --reset\`. On Linux:
  to the Docker of this computer: \`kovo down\`, \`sudo systemctl start docker\`, \`kovo setup --reset --runtime native\`
  to Kovo's own Docker: \`kovo down\`, \`sudo systemctl stop docker.socket docker.service\`,
    \`kovo setup --reset --runtime native\`
  to Kovo's own small VM: \`kovo down\`, \`kovo setup --reset --runtime vm\`
Projects, runs and findings do not move along: they stay in the old one, and the same way leads back.
With --json, the envelope holds only what comes next; add --full for every step's record and details.`,
  },
  status: {
    options: { ...DIR, url: str, json: bool, full: bool, watch: bool },
    // `full`: the stack report is all there is, so nothing of it is left out.
    load: flags => (flags.url && !flags.watch ? Promise.all([runs(), import('./stack.mjs')]) : import('./setup-status.mjs')),
    run: (code, ctx, flags, overrides) => {
      if (!Array.isArray(code)) return code.cmdSetupStatus(ctx, flags, overrides.setup)
      const [{ agentCommand }, { cmdStatus }] = code
      return agentCommand(ctx, { ...flags, full: true }, 'status', emit => cmdStatus(ctx, flags, emit))
    },
    help: `Usage: kovo status [--watch | --json] [--full] [--dir <path>]

Show setup progress and the next command. Pass --url <url> for the stack health report.
With --watch, your terminal shows the steps live while setup runs somewhere else, such as in your coding agent. It ends when
setup is complete or needs you, or with Ctrl+C, and changes nothing.
With --json, the envelope holds only what comes next; add --full for every step's record and details.`,
  },
  wait: {
    options: { ...DIR, ...CONN, json: bool },
    load: () => import('./wait.mjs'),
    run: ({ cmdWait }, ctx, flags, overrides, _argv, positionals) => cmdWait(ctx, flags, overrides.setup, positionals),
    positionals: 1,
    help: `Usage: kovo wait [<run-id>] [--json]

Wait for what is going on now: a step of setup at work, the start of a lab, a scan with the judging after it, and what only you can
do (sign in to OpenRouter or type the key, the Windows permission, a restart, the admin script, a vendor's key in your own terminal).
It ends at the first of them that is over, failed or asks something, and names what still goes on; with nothing to wait for, at
once. With a run id it waits for that scan only.
It has no time limit, and starts and changes nothing: you can stop it at any time, and several can wait at once. When Kovo's server
goes away while a scan runs, it ends and says so.
With --json, the envelope is that of \`kovo status --json\`, or after a scan that of \`kovo scan --json\`. It prints nothing before.

Options: --url <url>, --token <hex>, --dir <path>`,
  },
  lab: {
    subcommands: {
      boot: {
        options: {
          json: bool, repo: str, 'compose-file': str, service: str, port: str, plan: bool, 'learn-build-hosts': bool, force: bool,
          'same-app': bool,
        },
        // In a terminal it asks about the vendors itself; else its background job does.
        load: flags => (flags.json ? import('./setup-lab-commands.mjs') : withVendors(import('./setup-lab-commands.mjs'))),
        run: ({ cmdLabBoot }, ctx, flags, _positionals, overrides) => cmdLabBoot(ctx, flags, overrides.setup),
      },
      stop: {
        options: { json: bool, 'app-folder': str },
        load: () => import('./setup-lab-commands.mjs'),
        run: ({ cmdLabStop }, ctx, flags, _positionals, overrides) => cmdLabStop(ctx, flags, overrides.setup),
      },
      down: {
        options: { json: bool, repo: str, purge: bool },
        load: () => import('./setup-lab-commands.mjs'),
        run: ({ cmdLabDown }, ctx, flags, _positionals, overrides) => cmdLabDown(ctx, flags, overrides.setup),
      },
      logs: {
        options: { json: bool, repo: str, tail: str, since: str },
        load: () => import('./lab-logs.mjs'),
        run: ({ cmdLabLogs }, ctx, flags, positionals, overrides) => cmdLabLogs(ctx, flags, overrides.setup, positionals),
      },
      mail: {
        options: { json: bool, repo: str, to: str, latest: bool },
        load: () => import('./lab-mail.mjs'),
        run: ({ cmdLabMail }, ctx, flags, _positionals, overrides) => cmdLabMail(ctx, flags, overrides.setup),
      },
      vendor: {
        options: { json: bool, repo: str, use: str },
        load: () => withVendors(import('./lab-vendors.mjs')),
        run: ({ cmdLabVendor }, ctx, flags, positionals, overrides) => cmdLabVendor(ctx, flags, overrides.setup, positionals),
      },
      address: {
        options: { json: bool, repo: str },
        load: () => import('./lab-address.mjs'),
        run: ({ cmdLabAddress }, ctx, flags, positionals, overrides) => cmdLabAddress(ctx, flags, overrides.setup, positionals),
        positionals: Infinity,
      },
    },
    help: `Usage:
  kovo lab boot [--json] [--repo <path>] [--compose-file <path>] [--service <name> --port <n>]
      [--learn-build-hosts] [--force] [--same-app]
  kovo lab boot --plan --service <name> --port <n> [--json] [--repo <path>]
  kovo lab stop [--app-folder <path>] [--json]
  kovo lab down [--purge] [--json] [--repo <path>]
  kovo lab logs [<service>] [--tail <n>] [--since <10m|time>] [--json] [--repo <path>]
  kovo lab mail [--to <address>] [--latest] [--json] [--repo <path>]
  kovo lab vendor <name> --use fake|test|off [--json] [--repo <path>]
  kovo lab address <url>... [--json] [--repo <path>]

boot: validate the selected app's (or the current git repository's) .kovo/lab.compose.yml, refusing
privileged/host-namespace services, added capabilities, devices, the Docker socket, bind mounts outside
the repo and ports published beyond 127.0.0.1; then start it in Kovo's sandbox, connect Kovo to it and
copy the code to Kovo. --service/--port choose the entry when several services publish ports.
Reports which line to change, or lab health and log tails when a service fails. What a failed boot started goes on
running, so that its logs can be read; a lab that must not run, such as one whose stand-in for a vendor accepts made-up
credentials, is stopped. The message says which.
--plan starts nothing: it prints the address Kovo will open the app at (data.origin), known before the first boot and
before the lab file exists, so the app's own public URL variables can be set in one pass. Later boots keep the choice.
--learn-build-hosts: let this boot's image build reach any public host again and add the hosts it uses to
.kovo/lab.json buildHosts. The first build does this by itself; later builds reach only the recorded hosts.
--force: start the lab again although it is healthy and nothing it is made of changed (its seeds then run again).
Without it, such a boot only answers that the lab is healthy.
--same-app: the folder there now is the app this lab was started with. Only for a lab of an older Kovo, when a boot asks.
stop: stop the lab and keep its containers and data, except data in memory only: the lab's Firestore is empty after it.
Nothing starts it by itself after that; boot starts it again.
Kovo runs one lab at a time of two whose app folders lie one inside the other.
down: stop the lab and remove its containers, network and volumes. --purge also deletes the lab's image build cache
and the keys of the Clerk development app Kovo created for it (a plain down keeps both for the next boot).
logs: print each lab service's newest log lines (default 40), stopped services included, with every .kovo/.env value
replaced. Use it when a boot, a sign-in or a page fails with an error of the app's own. "kovo lab logs kovo-ext" prints
the requests that Kovo's Auth0 stand-in refused.
mail: list the email the lab's app sent (Kovo's mail catcher holds it, nobody receives it), newest first: sender,
recipients, subject, time and the links in each body. --to keeps one recipient's; --latest shows only the newest one,
with its text.
vendor: record the user's choice for a vendor in .kovo/lab.json vendors: Kovo's fake, the vendor's test mode
(the user types a test key at a hidden prompt; live keys are refused), or off. Clerk test mode needs no key
typed: the lab uses the app's own development keys from its local env files, else a Clerk app Kovo creates.
address: add a second address of the app (an API or a sign-in service in another container of the lab, such as
http://api:3001) to the lab's project without a scan. Only the lab's own containers are taken. boot adds by itself what the
lab file's settings name as a URL and the app's own code serves.`,
  },
  uninstall: {
    options: { json: bool, purge: bool },
    load: () => import('./setup-uninstall.mjs'),
    run: ({ cmdUninstall }, ctx, flags) => cmdUninstall(ctx, flags),
    help: `Usage: kovo uninstall [--purge] [--json]

Stop Kovo and remove its CLI and PATH entries. Use --purge to also delete the managed sandbox, Kovo data, and images.`,
  },
  logs: {
    options: { ...DIR, service: str, follow: { type: 'boolean', short: 'f' }, tail: str, json: bool },
    load: () => Promise.all([runs(), import('./stack.mjs')]),
    run: ([{ agentCommand }, { cmdLogs }], ctx, flags) => agentCommand(ctx, flags, 'logs', emit => cmdLogs(ctx, flags, emit)),
    help: `Usage: kovo logs [--dir <path>] [--service kovo|docker-proxy] [--follow] [--tail <n>] [--json]

With --json: the newest lines (default ${LAB_BOOT_LOG_TAIL_LINES} per container) in one envelope, secrets left out; not with --follow.`,
  },
  login: {
    options: { ...DIR, ...CONN, run: str, json: bool, 'no-save': bool },
    load: () => import('./stack.mjs'),
    run: ({ cmdLogin }, ctx, flags) => cmdLogin(ctx, flags),
    help: `Usage: kovo login [--run <run-id>] [--dir <path>] [--url <url>] [--token <hex>] [--json] [--no-save]

Mint a fresh one-time (5-minute) browser sign-in link from the running stack and save the CLI
session to <home>/session.json (mode 0600) for \`kovo scan\` / \`kovo runs\`. For a remote server,
pass --url and --token (or KOVO_TOKEN).
With --run, the link opens that run, like the one at the end of its scan.`,
  },
  doctor: {
    options: { ...DIR, url: str, json: bool },
    load: () => import('./doctor.mjs'),
    run: ({ runDoctor }, ctx, flags) => runDoctor(ctx, flags),
    help: `Usage: kovo doctor [--dir <path>] [--url <url>] [--json]

Checks: Node.js >= 20.11, Docker daemon, docker compose v2, stack files, /health, isolation
(docker-proxy EXEC=0 and no /var/run/docker.sock in kovo), and the pinned kovo-worker image.
Exits 1 if any required check fails.`,
  },
  scan: {
    options: {
      ...DIR, ...CONN,
      origin: { type: 'string', multiple: true },
      project: str, name: str, repo: str, goal: str, tier: str, persona: { type: 'string', multiple: true },
      budget: str, 'budget-usd': str, 'max-rps': str, wait: bool, 'no-wait': bool, timeout: str,
      sarif: str, markdown: str, json: bool, 'fail-on': str,
    },
    load: runs,
    run: ({ cmdScan }, ctx, flags) => cmdScan(ctx, flags),
    help: `Usage: kovo scan --origin <url> [--origin <url> ...] [options]

Create a project and run on the running Kovo server, approve the requested origins, wait for the
run to finish, and gate on verified findings. A scan of one app runs for up to 25 minutes and then checks what it
found, which can take as long again; it never spends more than its budget. Run in the repo of a lab Kovo booted, it scans that lab's
project; the envelope lists the project's test accounts in data.personas. When the run's app is a
local repo Kovo booted, the readable results (report.md, findings.json, findings.sarif, run.json) go to
<repo>/.kovo/runs/<run-id>/.

A live app (any origin that is not a lab Kovo booted) needs the user's permission first: the first scan stops with
needs_human (exit 3) and a question to relay, answered with \`kovo target confirm\`. Live scans default to
--max-rps 10 and --budget quick; production scans run read-only and refuse --tier 3.

While waiting, the scan also stops with needs_human (exit 3) when the run waits for the user: a step to approve
(answered with \`kovo runs approve|deny\`), a spent budget (\`kovo runs budget --resume\`) or a pause
(\`kovo runs resume\`). The envelope names the exact command for each answer; the run keeps waiting meanwhile.

Options:
  --origin <url>        Origin to scan (repeatable; at most one live app). In a lab it says which lab: a scan covers
                        every address of its project
  --project <id>        Reuse an existing project (new --origin values are added to it)
  --name <text>         Project name for a new project
  --repo <url>          Source repository URL recorded as run context
  --goal <text>         Run goal (default: find and verify exploitable vulnerabilities)
  --tier <0-3>          Capability tier (default 2 with --persona, else the server default)
  --persona <handle|id> Sign in as this test account of the project (repeatable; see \`kovo persona list\`)
  --budget <preset>     Spend cap: quick ($10), standard ($25, default) or deep ($50)
  --budget-usd <n>      Custom spend cap in USD (0.1-500; not with --budget)
  --max-rps <n>         Max requests per second per origin (live apps: default 10)
  --no-wait             Print the run id and return immediately
  --timeout <sec>       Overall timeout (default 3600); the run is stopped on timeout
  --sarif <path>        Write a SARIF report
  --markdown <path>     Write a Markdown report
  --fail-on <level>     critical|high|medium|low (default high)
  --json                Machine-readable summary
  --url, --token        Server and session (default: saved session / KOVO_URL / KOVO_TOKEN)

Exit codes: 0 complete with no verified findings >= --fail-on · 2 verified findings >= --fail-on ·
            1 error, timeout, auth failure, or incomplete run · 3 live app not confirmed yet, or the run
            waits for the user (approval, budget, pause) ·
            8 unknown --budget, or --budget with --budget-usd`,
  },
  runs: {
    subcommands: {
      list: {
        options: { ...DIR, ...CONN, project: str, limit: str, json: bool },
        load: runs,
        run: ({ cmdRunsList }, ...given) => cmdRunsList(...given),
      },
      inspect: {
        options: { ...DIR, ...CONN, json: bool },
        load: runs,
        run: ({ cmdRunsInspect }, ...given) => cmdRunsInspect(...given),
      },
      export: {
        options: { ...DIR, ...CONN, repo: str, format: str, out: str, json: bool },
        load: runs,
        run: ({ cmdRunsExport }, ...given) => cmdRunsExport(...given),
      },
      approvals: {
        options: { ...DIR, ...CONN, json: bool },
        load: runControl,
        run: ({ cmdRunsApprovals }, ...given) => cmdRunsApprovals(...given),
      },
      approve: {
        options: { ...DIR, ...CONN, all: bool, scope: str, json: bool },
        load: runControl,
        run: ({ cmdRunsApprove }, ...given) => cmdRunsApprove(...given),
        positionals: Infinity,
      },
      deny: {
        options: { ...DIR, ...CONN, all: bool, json: bool },
        load: runControl,
        run: ({ cmdRunsDeny }, ...given) => cmdRunsDeny(...given),
        positionals: Infinity,
      },
      stop: {
        options: { ...DIR, ...CONN, json: bool },
        load: runControl,
        run: ({ cmdRunsStop }, ...given) => cmdRunsStop(...given),
      },
      pause: {
        options: { ...DIR, ...CONN, json: bool },
        load: runControl,
        run: ({ cmdRunsPause }, ...given) => cmdRunsPause(...given),
      },
      resume: {
        options: { ...DIR, ...CONN, json: bool },
        load: runControl,
        run: ({ cmdRunsResume }, ...given) => cmdRunsResume(...given),
      },
      budget: {
        options: { ...DIR, ...CONN, 'budget-usd': str, resume: bool, json: bool },
        load: runControl,
        run: ({ cmdRunsBudget }, ...given) => cmdRunsBudget(...given),
      },
    },
    help: `Usage:
  kovo runs list [--project <id>] [--limit <n>] [--json]
  kovo runs inspect <run-id> [--json]
  kovo runs export <run-id> [--repo <path>] [--json]
  kovo runs export <run-id> --format sarif|markdown|json [--out <path>] [--json]
  kovo runs approvals <run-id> [--json]
  kovo runs approve <run-id> <approval-id>... [--json]   (each step once)
  kovo runs approve <run-id> <approval-id> --scope once|route|prefix [--json]
  kovo runs deny <run-id> <approval-id>... [--json]
  kovo runs approve|deny <run-id> --all       (in your own terminal: shows the steps and asks)
  kovo runs stop|pause|resume <run-id> [--json]
  kovo runs budget <run-id> --budget-usd <n> [--resume] [--json]

inspect: status, findings, what holds the run (hold: awaiting_approval | budget_paused | paused | none), its
pending approvals, the requests Kovo approved itself (autoApproved, with decidedBy and risk), and nextCommands (the
exact commands that move it on).
export: (re)write the readable results into <repo>/.kovo/runs/<run-id>/: report.md, findings.json,
findings.sarif (SARIF 2.1.0) and run.json, secrets redacted; <repo>/.kovo/.gitignore keeps runs/ out of git.
Without --repo, Kovo writes to the local repo it booted for the run's project and skips URL apps.
--format/--out print one report instead (SARIF by default), or write it to --out (needed with --json).
approvals/approve/deny: the steps a run waits on before sending them to the app. Approve or deny only with the
user's own answer, and name the steps they saw: with --json, --all decides nothing and names the steps.
--scope route|prefix also allows similar requests for a while (default once).
budget: raise the run's spend cap (USD, up to 500); --resume continues a budget-paused run.

Common options: --url <url>, --token <hex>, --dir <path>`,
  },
  persona: {
    subcommands: {
      list: {
        options: { ...DIR, ...CONN, project: str, json: bool },
        load: persona,
        run: ({ cmdPersonaList }, ...given) => cmdPersonaList(...given),
      },
      add: {
        options: {
          ...DIR, ...CONN, project: str, handle: str, role: str, tenant: str, privilege: str, kind: str, email: str, username: str,
          'login-url': str, 'email-field': str, 'password-field': str, 'sign-in-via': str, adapter: str, 'header-name': str, origin: { type: 'string', multiple: true },
          'verify-path': str, 'storage-state': str, 'secret-stdin': bool, 'secret-prompt': bool, json: bool,
          'create-in-clerk': bool, 'clerk-role': str, 'all-lab-accounts': bool,
        },
        load: persona,
        run: ({ cmdPersonaAdd }, ctx, flags, positionals, overrides) => cmdPersonaAdd(ctx, flags, positionals, overrides.personaIo),
      },
      remove: {
        options: { ...DIR, ...CONN, project: str, json: bool },
        load: persona,
        run: ({ cmdPersonaRemove }, ...given) => cmdPersonaRemove(...given),
      },
      test: {
        options: {
          ...DIR, ...CONN, project: str, origin: str, 'verify-path': str, verify: str, 'verify-body': str,
          'verify-read-only': bool, fresh: bool, json: bool,
        },
        load: persona,
        run: ({ cmdPersonaTest }, ctx, flags, positionals, overrides) => cmdPersonaTest(ctx, flags, positionals, overrides.personaIo),
        positionals: Infinity,
      },
      subscribe: {
        options: {
          ...DIR, ...CONN, project: str, price: str, 'checkout-path': str, 'trial-days': str, email: str, json: bool,
          'customer-metadata': { type: 'string', multiple: true }, 'subscription-metadata': { type: 'string', multiple: true },
        },
        load: () => withVendors(import('./persona-subscribe.mjs')),
        run: ({ cmdPersonaSubscribe }, ...given) => cmdPersonaSubscribe(...given),
      },
    },
    help: `Usage:
  kovo persona list [--json]
  kovo persona add --all-lab-accounts [--login-url <url>] [--email-field <name>] [--password-field <name>]
      [--verify-path <path>] [--origin <url>] [--json]
  kovo persona add --handle <h> --kind login (--email <email> | --username <name>) (--secret-prompt | --secret-stdin) [options]
  kovo persona add --handle <h> --kind login --email <email> --create-in-clerk [options]
  kovo persona add --handle <h> --kind login --email <email> --sign-in-via mail-link|mail-code [options]
  kovo persona add --handle <h> --kind cookie|bearer (--secret-prompt | --secret-stdin) [options]
  kovo persona add --handle <h> --kind header --header-name <name> (--secret-prompt | --secret-stdin) [options]
  kovo persona add --handle <h> --storage-state <file> [options]
  kovo persona test <handle|id>... [--verify-path <path>] [--origin <url>] [--fresh] [--json]
  kovo persona test <handle|id>... --verify 'POST /<path>' [--verify-body <json>] --verify-read-only [--fresh] [--json]
  kovo persona remove <handle|id> [--json]
  kovo persona subscribe <handle|id> --price <price id> [--customer-metadata k=v] [--subscription-metadata k=v]
      [--trial-days <n>] [--json]
  kovo persona subscribe <handle|id> --price <price id> --checkout-path /<path> [--json]

Test accounts ("personas") Kovo signs in as, so a scan can check that one user cannot reach another's data.
Add at least two accounts in different tenants, then scan with \`kovo scan --persona <a> --persona <b>\`.
The secret (password, cookie header, token, header value) is never an argument: --secret-prompt asks for it
at a hidden prompt (needs a terminal: the user runs it), --secret-stdin reads it from a pipe or file.
For SSO, OAuth or MFA sign-in, sign in once in your own browser, export Playwright's storageState.json, and
pass it with --storage-state.

subscribe: give an account a paid plan in the lab's fake Stripe (never a real Stripe account), wait for the webhooks
and report what the app answered. Without --checkout-path Kovo creates the Stripe customer and subscription, with
the metadata the app links them to its user by; with it, Kovo signs in as the account and pays in the app's own
checkout. Running it again creates nothing twice and sends the webhooks the app refused again.

Options:
  --project <id>        Project (default: the lab Kovo booted for the repo holding the current directory)
  --handle <h>          Short name: lowercase letters, digits, _ and - (add)
  --kind <kind>         login (email or username + password), cookie (Cookie header), bearer (token), header (add)
  --email <email>       Account to sign in as, when the app signs in by email (--kind login; subscribe: the email of
                        a username, cookie or token account)
  --username <name>     Account to sign in as, when the app signs in by username (--kind login, instead of --email)
  --login-url <url>     Sign-in page or login API URL (--kind login; optional)
  --email-field <name>, --password-field <name>
                        The \`name\` of the email or username field and of the password field of the app's sign-in form,
                        when its page shows several forms and Kovo fills in the wrong one (--kind login)
  --sign-in-via <v>     ${SIGN_IN_VIA.join(' | ')} (--kind login)
                        sso: the lab's sign-in provider; form: the app's own form; mail-*: the app mails the account
                        a link or a code, so it has no password (lab only, needs --email and no secret).
                        Default: what signIn.accounts or signIn.mail in .kovo/lab.json lists for the email, else form
  --adapter <a>         browser_session (fill the sign-in form, default) or json (POST a JSON login API)
  --header-name <name>  Header that carries the secret (--kind header)
  --tenant <ref>        Tenant, organization or workspace the account belongs to
  --role <label>        Role label (default: the --privilege value, else empty)
  --privilege <p>       viewer|member|editor|admin|owner
  --origin <url>        Origins the account may sign in to (add: repeatable, default every project origin; test: one)
  --verify-path <path>  A page only signed-in users can open (checked by every later test; test saves it when it passes)
  --verify <request>    Method and path to check with instead, for an API that takes only POST (test; saved when it passes)
  --verify-body <json>  JSON body of that POST (default {}; - reads it from stdin; never put a secret in it)
  --verify-read-only    You read the app's code and that POST changes nothing: Kovo sends no POST check without it
  --fresh               Sign in again instead of reusing the session Kovo holds (test)
  --storage-state <f>   Playwright storageState.json of a signed-in browser session
  --secret-prompt       Type the secret at a hidden prompt (terminal only)
  --secret-stdin        Read the secret from stdin
  --all-lab-accounts    Add every account of signIn.accounts, signIn.mail, supabase.accounts, firebase.accounts,
                        neon.auth.accounts and workos.accounts in .kovo/lab.json, with the passwords given there; one
                        the project already has stays as it is.
                        Handle, tenant, privilege and role come from the account's "persona" there; --login-url,
                        --email-field, --password-field, --verify-path and --origin go for all
  --create-in-clerk     Lab running Clerk in test mode: create the user in its Clerk app with a password Kovo
                        makes up and keeps (no secret needed)
  --clerk-role <role>   The account's role in the Clerk organization of its --tenant, such as org:manager, when the
                        app's code compares it with a word of its own (--create-in-clerk; default: org:admin for
                        --privilege owner and admin, else org:member)
  --price <id>          Stripe price of the plan (subscribe)
  --customer-metadata, --subscription-metadata <k=v>
                        Fields the app links the Stripe customer or subscription to its user by (subscribe; repeatable)
  --trial-days <n>      Start the subscription with a free trial (subscribe)
  --checkout-path <p>   The app's path that redirects to Stripe Checkout (subscribe)
  --json                One kovo.agent/v1 envelope
  --url, --token, --dir Server, session and Kovo home (default: saved session / KOVO_URL / KOVO_TOKEN)`,
  },
  target: {
    subcommands: {
      confirm: {
        options: { ...DIR, environment: str, 'owner-confirmed': bool, approvals: str, 'staging-unavailable': str, json: bool },
        load: target,
        run: ({ cmdTargetConfirm }, ...given) => cmdTargetConfirm(...given),
      },
      show: {
        options: { ...DIR, json: bool },
        load: target,
        run: ({ cmdTargetShow }, ...given) => cmdTargetShow(...given),
      },
      clear: {
        options: { ...DIR, json: bool },
        load: target,
        run: ({ cmdTargetClear }, ...given) => cmdTargetClear(...given),
      },
    },
    help: `Usage:
  kovo target confirm <url> --environment staging|production --owner-confirmed --approvals review|auto
      [--staging-unavailable <reason>] [--json]
  kovo target show [--json]
  kovo target clear [--json]

Record the user's own answer before Kovo scans a live app (not a lab Kovo booted). Only run confirm after the user
said, in their own words, that the app is staging or production and that they own it or have written permission
to test it. Production also needs their reason why staging is not available (--staging-unavailable).
--approvals records the user's own choice: review (they approve every risky request) or auto (Kovo approves
low-risk requests itself and asks about the rest; it always asks before deleting data, sending email or text
messages, payments, and account, role or permission changes).
One app is confirmed at a time: confirming another URL replaces it. Scans then default to 10 requests per second
and the quick spend preset; production scans run read-only.`,
  },
  mcp: {
    options: { ...DIR, ...CONN },
    load: () => import('./mcp.mjs'),
    run: ({ cmdMcp }, ctx, flags) => cmdMcp(ctx, flags),
    help: `Usage: kovo mcp [--url <url>] [--token <hex>] [--dir <path>]

Run a Model Context Protocol server on stdio (JSON-RPC 2.0, newline-delimited) so coding agents can
read and act on Kovo findings over the running server's Web-RPC. stdout carries protocol messages
only; diagnostics go to stderr. Every tool result is secret-redacted (cookies, Authorization, API keys,
signed-URL signatures).

Tools:
  kovo_list_findings    List confirmed findings (runId | projectId | latest run; severity, status, limit)
  kovo_get_finding      Finding detail, code locations, proof, redacted cURL repro, Markdown fix brief
  kovo_verify_fix       Re-run the finding's replay spec server-side and report fixed / still vulnerable
  kovo_triage_finding   Set triage status (open|confirmed_by_operator|accepted_risk|false_positive|fixed) + note

Session: --url/--token, KOVO_URL/KOVO_TOKEN, or <home>/session.json from \`kovo login\` (mode 0600).

Example (Claude Code):  claude mcp add kovo -- npx -y @kovo-sh/cli mcp`,
  },
}

/** The commands a sentence can name; one with subcommands only together with one of them ("the kovo runs" is none). */
const COMMAND_NAMES = Object.entries(COMMANDS).map(([name, { subcommands }]) =>
  subcommands ? `${name} (?:${Object.keys(subcommands).join('|')}|--help)` : name)

function normalizeFlags(values) {
  const flags = { ...values }
  if (flags['no-wait']) flags.wait = false
  if (flags['no-save']) flags.save = false
  delete flags['no-wait']
  delete flags['no-save']
  return flags
}

function parse(argv, options, allowPositionals) {
  try {
    return parseArgs({ args: argv, options: { ...options, ...HELP }, strict: true, allowPositionals })
  } catch (error) {
    throw new CliError(String(error?.message ?? error).replace(/\s*To specify a positional argument.*$/s, ''), { hint: 'See `--help`.' })
  }
}

/** Not an option, and not missing. A code may start with a dash. @param {string | undefined} arg */
const isCode = arg => arg !== undefined && !arg.startsWith('--') && arg !== '-h'

/**
 * `kovo setup --signin-code` takes a code or none, which `parseArgs` cannot say: without one the value becomes empty.
 * @param {string[]} argv
 */
function withSignInCodeValue(argv) {
  const at = argv.indexOf('--signin-code')
  if (at === -1) return argv
  const code = argv[at + 1]
  return [...argv.slice(0, at), `--signin-code=${isCode(code) ? code : ''}`, ...argv.slice(isCode(code) ? at + 2 : at + 1)]
}

/** Run the CLI with `argv` (without node/script). Returns the process exit code. */
export async function runCli(argv, overrides = {}) {
  const plain = createContext(overrides)
  // Test seam for the passive "newer release" hint (doctor/status/upgrade); see maybePrintUpdateHint.
  if (typeof overrides.latestRelease === 'function') plain.latestRelease = overrides.latestRelease
  const [command, ...rest] = argv
  // `npx @kovo-sh/cli setup` passes on the answer of the Kovo it installed, which names itself.
  const ctx = command === 'setup' && isNpxRun() ? plain : namesKovoHere(plain, COMMAND_NAMES)
  const help = text => plain.out(helpFor(plain, text))
  // With --json every command answers with one envelope, whatever goes wrong (never stderr text alone). A name that is no
  // command has none to answer for: exit 1 and stderr, as without --json.
  const json = rest.includes('--json') && Object.hasOwn(COMMANDS, command)
  // Before a command runs, an error is one of its arguments. One while it is loaded means a broken install: Node.js tells it.
  /** @type {'arguments' | 'loading' | 'running'} */
  let stage = 'arguments'
  /** @type {typeof import('./setup-envelope.mjs') | null} what tells an error of a running command with --json */
  let envelope = null
  const start = async (spec, flags, ...given) => {
    stage = 'loading'
    const [code, answers] = await Promise.all([
      spec.load(flags),
      json ? import('./setup-envelope.mjs') : null,
      spec.offline ? null : import('./rpc.mjs').then(rpc => rpc.loadOffAnswer()),
    ])
    envelope = answers
    stage = 'running'
    return spec.run(code, ctx, flags, ...given)
  }
  try {
    if (command === undefined || command === '--help' || command === '-h' || command === 'help') {
      help(MAIN_HELP)
      return command === undefined ? 1 : 0
    }
    if (command === '--version' || command === '-v' || command === 'version') {
      ctx.out(versionLabel(installSource()))
      ctx.err(`Node ${process.version} ${nodeRuntimeLabel(ctx)}`)
      return 0
    }
    const spec = COMMANDS[command]
    if (!spec) throw new CliError(`Unknown command "${command}".`, { hint: 'Run `kovo --help` for the command list.' })

    if (spec.subcommands) {
      const [sub, ...subArgs] = rest
      if (sub === undefined || sub === '--help' || sub === '-h') {
        help(spec.help)
        return sub === undefined ? 1 : 0
      }
      const subSpec = spec.subcommands[sub]
      if (!subSpec) throw new CliError(`Unknown subcommand "${command} ${sub}".`, { hint: `Run \`${kovoCommand([command, '--help'])}\`.` })
      const { values, positionals } = parse(subArgs, subSpec.options, command !== 'lab' || ['logs', 'vendor', 'address'].includes(sub))
      if (values.help) {
        help(spec.help)
        return 0
      }
      if (sub === 'list' && positionals.length) throw new CliError(`Unexpected argument "${positionals[0]}".`)
      const maxPositionals = subSpec.positionals ?? 1
      if (positionals.length > maxPositionals) throw new CliError(`Unexpected argument "${positionals[maxPositionals]}".`)
      // One shape for every subcommand: (ctx, flags, positionals, overrides); entries adapt it to their own signature.
      return await start(subSpec, normalizeFlags(values), positionals, overrides)
    }

    const maxPositionals = spec.positionals ?? 0
    const typed = command === 'setup' ? withSignInCodeValue(rest) : rest
    const { values, positionals } = parse(typed, spec.options, maxPositionals > 0)
    if (values.help) {
      help(`${spec.help}${(await spec.helpHere?.(plain, values)) ?? ''}`)
      return 0
    }
    if (positionals.length > maxPositionals) throw new CliError(`Unexpected argument "${positionals[maxPositionals]}".`)
    // One shape for every command: (ctx, flags, overrides, argv, positionals); entries that need a seam read it from overrides, and one that
    // hands its call on needs the options as they were typed.
    return await start(spec, normalizeFlags(values), overrides, rest, positionals)
  } catch (error) {
    if (stage === 'loading') throw error
    if (json) {
      const subcommand = COMMANDS[command]?.subcommands?.[rest[0]] ? rest[0] : null
      const named = subcommand === null ? command : `${command} ${subcommand}`
      const { onboardingCommand } = envelope ?? (await import('./setup-envelope.mjs'))
      return onboardingCommand(ctx, { json: true }, named, () => {
        throw stage === 'running' || !(error instanceof CliError) ? error : new CliError(error.message, { exitCode: 8, hint: error.hint })
      })
    }
    if (error instanceof CliError) {
      ctx.err(`kovo: ${redactSecrets(error.message)}`)
      if (error.hint) ctx.err(`hint: ${error.hint}`)
      return error.status === null ? error.exitCode : agentExitCode(command, error.status)
    }
    ctx.err(`kovo: unexpected error: ${redactSecrets(error?.message ?? error)}`)
    if (ctx.env.KOVO_DEBUG) ctx.err(redactSecrets(error?.stack ?? ''))
    return 1
  } finally {
    // A command without an envelope of its own.
    for (const { message } of takeLabNews(ctx)) ctx.err(`[kovo] ${redactSecrets(message)}`)
  }
}
