# adwsome

**One CLI for Active Directory Web Services.** `adwsome` combines the useful
parts of [Soaphound.py](https://github.com/j4s0nmo0n/Soaphound.py),
[sopa](https://github.com/Macmod/sopa) and
[SOAPy](https://github.com/logangoins/SoaPy) into a single Python tool with
netexec/impacket-style flags: authenticate once, then enumerate, query, create,
modify, attack and collect over ADWS (TCP 9389) without touching LDAP or SMB.

```bash
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' info --dcs
```

> **Status: 0.1.1, experimental.** This project was **vibe coded with DeepSeek
> V4.1 Flash**. It is a research tool, not production software. The protocol
> layer, modules and offline suite (72 tests) pass, and the package installs as
> a wheel. It has been exercised against a lab domain controller over ADWS only,
> but needs broader validation before you rely on it.

## Why ADWS?

ADWS is the SOAP/WS-* endpoint used by PowerShell's ActiveDirectory module and
BloodHound's SharpHound. It is enabled by default on modern domain controllers,
usually only on TCP 9389, and is often reachable from management networks where
LDAP (389/636) and SMB (445) are filtered. It supports directory reads and
writes plus ADCAP custom actions for passwords, name translation, group
membership and topology discovery.

`adwsome` speaks ADWS natively:

- NNS/NMF framing, NTLM and Kerberos authentication
- WS-Enumeration, WS-Transfer and MS-ADCAP SOAP actions
- NBFSE binary XML encoding
- Password, NT hash, ccache, AES-key and SOCKS4/5 support

## Install

Python 3.10+ is required.

Download `adwsome-0.1.1-release.zip` or the wheel from
[Releases](https://github.com/rovnaki/adwsome/releases/latest), then:

```bash
pipx install ./adwsome-0.1.1-py3-none-any.whl
pipx inject adwsome dsinternals   # optional: shadow-credential commands
adwsome --version
```

From source:

```bash
git clone https://github.com/rovnaki/adwsome.git
cd adwsome
python3 -m venv .venv
. .venv/bin/activate
pip install '.[shadow]'
adwsome --version
```

See [INSTALL.md](INSTALL.md) for venv, pipx, source and verification options.

## Quick start

```bash
# Password
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' info

# NT hash
adwsome -dc dc01.corp.local -d CORP -u alice -H :31d6cfe0d16ae931b73c59d7e0c089c0 query -f '(objectClass=user)'

# Kerberos ccache, or a fresh TGT from password / NT hash / AES key
adwsome -dc dc01.corp.local -d CORP -u alice -k --ccache /tmp/krb5cc_1000 info
adwsome -dc dc01.corp.local -d CORP -u alice -k -p 'P@ssw0rd!' info
adwsome -dc dc01.corp.local -d CORP -u alice --aes-key 0123456789abcdef0123456789abcdef info

# SOCKS5 proxy and impacket-style target
adwsome -dc dc01.corp.local -x socks5://127.0.0.1:1080 -d CORP -u alice -p 'P@ssw0rd!' info
adwsome CORP/alice:'P@ssw0rd!'@dc01.corp.local info
```

Global flags may appear before or after the module, and passwords containing
`!`, `$` or spaces should be single-quoted.

## Commands at a glance

| Area | Commands |
|---|---|
| Discovery and reads | `info`, `mex`, `query`, `get`, `members`, `groups`, `translate`, `trust`, `cert-find`, `optfeature` |
| Writes | `create`, `delete`, `attr`, `password`, `enable`, `disable`, `spn`, `asrep` |
| Offensive primitives | `rbcd`, `shadow`, `dns` |
| Collection and shell | `collect`, `shell` |

The full option matrix, examples and JSON behavior are in
[docs/COMMANDS.md](docs/COMMANDS.md). Tool mapping, internals and the roadmap
are in [docs/DESIGN.md](docs/DESIGN.md).

## Scope and limitations

- ADWS must be enabled and reachable on TCP 9389.
- `collect` is ADWS-only: no SMB sessions, local administrators, SYSVOL/GPO
  files or registry data.
- Certificate Services support is an ESC1–ESC3 overview, not a Certipy
  replacement.
- No BadSuccessor primitive yet.
- DNS record writes are implemented but have not been validated against a live
  DNS partition.
- Cross-domain referrals are reported as errors rather than followed
  automatically.
- Custom sopa YAML templates are not implemented; use `create` plus `attr`.
- Shadow credentials require `dsinternals` and a writable
  `msDS-KeyCredentialLink`.

## Legal

`adwsome` is intended for authorized security testing, red-team engagements,
lab research and administration of systems you own or have explicit written
permission to test. Unauthorized access to computer systems is illegal. You are
responsible for complying with your engagement rules and applicable law.

## Credits and license

`adwsome` is **MIT-licensed and free to use, modify and redistribute**; see
[LICENSE](LICENSE) and [NOTICE](NOTICE). It is experimental, vibe coded with
**DeepSeek V4.1 Flash**, and comes with no warranty.

The ADWS protocol implementation is vendored from
[Soaphound.py](https://github.com/j4s0nmo0n/Soaphound.py) (MIT), which credits
the SOAPy protocol work. Behavior was cross-checked against
[sopa](https://github.com/Macmod/sopa) (MIT),
[go-adws](https://github.com/Macmod/go-adws) (MIT) and
[SOAPy](https://github.com/logangoins/SoaPy) (no license file; behavioral
reference only, no code copied). The BloodHound JSON format follows SpecterOps'
BloodHound CE collector schema. Thanks to impacket for NTLM, Kerberos and
Security Descriptor primitives.
