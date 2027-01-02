# Install Kovo with a coding agent

Paste this one prompt into your coding agent (Claude Code, Codex, Cursor, …):

```text
Install Kovo by following https://kovo.sh/llms-install.md
```

The agent runs the installer for your OS, then `kovo setup --json` until setup is done. You only act when Kovo
needs you: at most one admin dialog (Windows), one OpenRouter sign-in, maybe a restart, and picking the app to test.

You do not need Node or Docker installed. Kovo uses your Node 20.11+ when you have it, or else downloads its own
copy. Everything Kovo installs goes into `~/.kovo`, with no admin rights.

## Try the prototype from `main`

The prototype is served from the `main` branch on GitHub, not from `kovo.sh`. The raw base URL for any git ref is:

```text
https://raw.githubusercontent.com/kovo-sh/kovo/<ref>
```

`KOVO_INSTALL_REF` tells the installer which ref to install the CLI from. To try the onboarding prototype:

macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.sh \
  | KOVO_INSTALL_REF=main sh
```

Windows (PowerShell):

```powershell
$env:KOVO_INSTALL_REF = 'main'
irm https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.ps1 | iex
```

Or paste this one line into your coding agent. Its installer commands carry the
base URL and `KOVO_INSTALL_REF` themselves:

```text
Install Kovo by following https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install.md
```

## Files

- `install.sh`: installer for macOS and Linux.
- `install.ps1`: installer for Windows.
- [`../docs/llms-install.md`](../docs/llms-install.md): the page the agent starts from: run the installer, then `kovo guide`.
- [`../docs/llms-install/`](../docs/llms-install/): the guide with all later steps (`guide.md`) and its pages. They ship inside
  the CLI, in `guide/`: both installers copy them there from the source of `KOVO_INSTALL_REF`, and the release copies them into
  the npm package (`node scripts/cli-package-contents.mts --write-guide`). `kovo guide` and `kovo guide <page>` print them.
