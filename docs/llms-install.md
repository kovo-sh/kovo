# Install Kovo (start page for coding agents)

You are a coding agent. The user asked you to install Kovo. Follow these steps in order: run the installer, then go on in the
guide that comes with it.

Kovo is an open-source, self-hosted defensive security testing tool. It tests apps the user owns, inside a sandboxed
local lab. The user does not need Node, Docker or any other tool installed first. Kovo always installs into `~/.kovo`
in the user's home folder, whatever your working directory is. It needs no admin rights, with two exceptions: Windows
asks once, for WSL (not when WSL 2 already works), and on Linux without KVM access an admin may have to run a one-time
sandbox script.

If you cannot help with a security testing tool, say so, and tell the user that they do not need an agent for it: after the
installer below, `kovo setup` in their own terminal leads through the same steps.

## Run the installer

These lines install the **onboarding prototype** from `main`, not the kovo.sh release. Use exactly these lines, as the user's
normal account, without `sudo`.

<!-- Release: change the address in both commands to https://kovo.sh and drop KOVO_INSTALL_REF. -->

**WSL.** If you work inside WSL, use the Linux command below there, and keep the app in that system's own folders (such as
`~/app`, not `/mnt/c/…`). If you are on Windows and the app is inside a WSL system such as Ubuntu
(`\\wsl.localhost\Ubuntu\…`), do not install Kovo in Windows: open that system with `wsl -d Ubuntu` and install Kovo there.

macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.sh \
  | KOVO_INSTALL_REF=main sh -s -- --no-setup
```

Windows (PowerShell):

```powershell
$oldKovoNoSetup = $env:KOVO_INSTALL_NO_SETUP
$oldKovoRef = $env:KOVO_INSTALL_REF
try {
  $env:KOVO_INSTALL_NO_SETUP = '1'
  $env:KOVO_INSTALL_REF = 'main'
  irm https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.ps1 | iex
} finally {
  $env:KOVO_INSTALL_NO_SETUP = $oldKovoNoSetup
  $env:KOVO_INSTALL_REF = $oldKovoRef
}
```

It asks nothing, prints a few lines of download progress, and then "installed Kovo CLI".

## If the installer fails

If the installer fails, show the user its error in your own reply: they do not see your tool output. Nothing was
changed then, and the installer never switches to another source by itself.

- "curl: not found": nothing was installed, even though the line ends with exit code 0. Use `wget -qO-` in place of
  `curl -fsSL`.
- "This computer cannot run the Node.js that Kovo downloads": the lines above it are the system's own error. Ask the user to
  install Node.js 20.11.0 or newer and npm with the system's package manager, then run the installer again: it uses them.
- If the error names an npm setting such as `min-release-age` or `before`, tell the user: that setting in their own npm
  config hides a release this new, and Kovo does not override it.

## Tell the user

Write these two sentences into your own reply to the user, word for word: they do not see your tool output.

"Only start labs for apps whose code you trust. If you installed Kovo earlier, run the installer again to get the newest version."

## Then run `kovo guide` and go on there

The guide with all later steps is part of the Kovo you just installed. It needs no network:

- macOS or Linux: `~/.kovo/bin/kovo guide`
- Windows (PowerShell): `& "$HOME\.kovo\bin\kovo.cmd" guide`

You are done with this page: do not open it again. Only if that Kovo is an older one that does not know the command `guide`, run
`status --json` in its place, and open the address in `data.guide`.
