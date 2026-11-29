# Installing adwsome

`adwsome` is a pure-Python package (`py3-none-any`). It needs Python 3.10 or
newer and network access to the domain controller's ADWS port (TCP 9389).

> **Experimental, vibe coded with DeepSeek V4.1 Flash.** MIT-licensed and free
> to use, modify and redistribute, but not production software. Use it only in
> authorized lab or engagement environments.

## Recommended: download the release wheel

1. Open this repository's **Releases** page.
2. Download `adwsome-0.1.0-py3-none-any.whl` and, if you want to verify it,
   `SHA256SUMS`.
3. Install it with [pipx](https://pipx.pypa.io/):

```bash
pipx install ./adwsome-0.1.0-py3-none-any.whl
pipx inject adwsome dsinternals   # optional: shadow-credential commands
adwsome --version
```

If you do not use pipx:

```bash
python3 -m venv ~/.venvs/adwsome
~/.venvs/adwsome/bin/pip install ./adwsome-0.1.0-py3-none-any.whl dsinternals
~/.venvs/adwsome/bin/adwsome --version
```

Put `~/.venvs/adwsome/bin` on your `PATH`, or symlink the console script:

```bash
mkdir -p ~/.local/bin
ln -sf ~/.venvs/adwsome/bin/adwsome ~/.local/bin/adwsome
```

## From source

```bash
git clone https://github.com/rovnaki/adwsome.git
cd adwsome
python3 -m venv .venv
. .venv/bin/activate
pip install '.[shadow]'
adwsome --version
```

Replace `adwsome` with the repository owner once the project is published.

## Verify the download

```bash
sha256sum -c SHA256SUMS
```

## First run

```bash
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' info
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' \
  query -f '(objectClass=user)' --attrs sAMAccountName --count
adwsome --help
```

The DC must expose ADWS on TCP 9389. Pass `--port` if it uses a non-standard
port. See the main [README](README.md) for the full command reference.

## Notes

- `collect` is ADWS-only: it does not collect SMB sessions, local
  administrators, SYSVOL/GPO files, or registry data.
- Certificate Services support is a lightweight ESC1-ESC3/template overview.
- Use this tool only against systems you own or are explicitly authorized to
  test.
