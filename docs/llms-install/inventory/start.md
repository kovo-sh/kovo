# What `docs/llms-install.md` must say

## Intro and source

- Follow the steps in order. «Follow these steps in order»
- The user needs no tool installed first. «The user does not need Node, Docker or any other tool installed first.»
- Kovo installs into `~/.kovo` whatever the working directory; only Windows asks for admin, once. «Kovo always installs into `~/.kovo`» «Windows asks once, for WSL»
- The install ref is main. «KOVO_INSTALL_REF=main» «from `main`, not the kovo.sh release»
- Use exactly these lines; ask the user nothing else. «Use exactly these lines»
- Release note for maintainers. «<!-- Release: change the address in both commands to https://kovo.sh and drop KOVO_INSTALL_REF. -->»

## Step 1: installer

- macOS/Linux installer command. «install/install.sh» «| KOVO_INSTALL_REF=main sh -s -- --no-setup»
- Windows installer block that restores the env vars. «$env:KOVO_INSTALL_NO_SETUP = '1'» «install/install.ps1 | iex» «$env:KOVO_INSTALL_REF = $oldKovoRef»
- A failed install changes nothing and never switches source. «Nothing was changed then» «never switches to another source by itself»
- An npm `min-release-age`/`before` setting can hide a new release; tell the user. «If the error names an npm setting such as `min-release-age` or `before`»
- If the installer fails, show the user its error. «If the installer fails, show the user its error»
- The installer's own errors: no `curl`, and a computer that cannot run the downloaded Node.js. «Use `wget -qO-` in place of `curl -fsSL`» «"This computer cannot run the Node.js that Kovo downloads"»
- What the user sees during install. «"installed Kovo CLI"»
- Inside WSL, or on Windows with the app inside a WSL system: install Kovo in that system, app in its own folders. «If you work inside WSL, use the Linux command below there» «do not install Kovo in Windows: open that system with `wsl -d Ubuntu` and install Kovo there»
- After the install, go on in the guide that came with it; the start page is not opened again. «Then run `kovo guide` and go on there» «`~/.kovo/bin/kovo guide`» «`& "$HOME\.kovo\bin\kovo.cmd" guide`» «do not open it again»
- An agent that cannot help with a security tool says so, and that setup works without an agent. «If you cannot help with a security testing tool, say so»
- An older Kovo has no `kovo guide`: its answers name the address. «does not know the command `guide`» «open the address in `data.guide`»
- Tell the user about trusted apps and updating, word for word. «Write these two sentences into your own reply to the user, word for word» «"Only start labs for apps whose code you trust. If you installed Kovo earlier, run the installer again to get the newest version."»
