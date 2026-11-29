# adwsome

**One CLI for Active Directory Web Services.** `adwsome` folds the useful parts of
[Soaphound.py](https://github.com/j4s0nmo0n/Soaphound.py),
[sopa](https://github.com/Macmod/sopa) and
[SOAPy](https://github.com/logangoins/SoaPy) into a single Python tool with
netexec/impacket-style flags: authenticate once, then enumerate, query, create,
modify, attack and collect over ADWS (TCP 9389) without touching LDAP or SMB.

```
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' info --dcs
```

> **Status: 0.1.0, experimental.** This project was **vibe coded with
> DeepSeek V4.1 Flash**. It is provided as an experimental research tool, not
> production software. The protocol layer, modules and offline test suite
> (72 tests) pass, and the package installs as a wheel. It has been exercised
> against a lab domain controller (ADWS-only), but it needs broader validation
> before you rely on it.

---

## Why ADWS?

ADWS is the SOAP/WS-* endpoint that PowerShell's ActiveDirectory module and
BloodHound's SharpHound use. It is enabled by default on modern domain
controllers, normally only on TCP 9389, and is frequently reachable from
management networks where LDAP (389/636) and SMB (445) are filtered. It
supports the same directory reads and writes as LDAP, plus a set of
"custom actions" (ADCAP) for password operations, name translation, group
membership and topology discovery.

`adwsome` speaks ADWS natively:

* NNS/NMF framing and NTLM/Kerberos authentication (vendored from Soaphound's
  MIT-licensed protocol stack)
* WS-Enumeration, WS-Transfer and MS-ADCAP SOAP actions
* NBFSE binary XML encoding (the compact encoding ADWS requires)
* NTLM password/hash auth, Kerberos via ccache/password/NT hash/AES key, SOCKS4/5 proxies

---

## Install

Python 3.10+ is required.

### Download a release (recommended)

Open the repository's **Releases** page. For a one-file download, grab
`adwsome-0.1.0-release.zip` (wheel + source archive + this install guide), or
download `adwsome-0.1.0-py3-none-any.whl` directly. Install with
[pipx](https://pipx.pypa.io/):

```bash
pipx install ./adwsome-0.1.0-py3-none-any.whl
pipx inject adwsome dsinternals   # optional: shadow-credential commands
adwsome --version
```

See [INSTALL.md](INSTALL.md) for the venv, source and verification options.

### From source

```bash
git clone https://github.com/rovnaki/adwsome.git
cd adwsome
python3 -m venv .venv
. .venv/bin/activate
pip install '.[shadow]'
adwsome --version
```

Replace `adwsome` with the repository owner once published.

Or run it from a checkout without installing:

```bash
python -m adwsome --help
```

For development:

```bash
pip install -e '.[dev,shadow]'
python -m unittest discover -s tests -v
```

---

## Quick start

```bash
# Password auth
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' info

# NT hash auth
adwsome -dc dc01.corp.local -d CORP -u alice -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 query -f '(objectClass=user)'

# Kerberos ccache (realm is uppercased automatically)
adwsome -dc dc01.corp.local -d CORP -u alice -k --ccache /tmp/krb5cc_1000 info

# Kerberos with a password, NT hash or AES key (obtains a TGT from the KDC)
adwsome -dc dc01.corp.local -d CORP -u alice -k -p 'P@ssw0rd!' info
adwsome -dc dc01.corp.local -d CORP -u alice -k -H 31d6cfe0d16ae931b73c59d7e0c089c0 info
adwsome -dc dc01.corp.local -d CORP -u alice --aes-key 0123456789abcdef0123456789abcdef info

# Through a SOCKS5 proxy (hostnames resolved by the proxy)
adwsome -dc dc01.corp.local -x socks5://127.0.0.1:1080 -d CORP -u alice -p 'P@ssw0rd!' info

# impacket-style target
adwsome CORP/alice:'P@ssw0rd!'@dc01.corp.local info
```

Global flags may appear **before or after** the module:

```bash
adwsome query -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' -f '(objectClass=user)'
```

Passwords containing `!`, `$` or spaces should be single-quoted to protect them
from the shell.

---

## Global options

| Flag | Meaning |
|---|---|
| `-t, --target HOST`, `-dc, --dc-ip HOST` | DC hostname or IP (required) |
| `-d, --domain DOMAIN` | NetBIOS or DNS domain; inferred from target/username when possible |
| `-u, --username USER` | Username (`alice`, `CORP\alice`, `alice@corp.local`) |
| `-p, --password PASS` | Password (prompted on a TTY if omitted) |
| `-H, --hashes [LM:]NT` | NT hash (LM half optional) |
| `-k, --kerberos` | Use Kerberos; ccache, password, NT hash or AES key |
| `--ccache FILE` | Kerberos credential cache path (implies `-k`) |
| `--kdc-host HOST` | KDC for Kerberos |
| `--aes-key HEX` | Kerberos AES key (implies `-k`; obtains a TGT from the KDC) |
| `-x, --socks5, --proxy URL` | `socks5://[user:pass@]host:port`, or bare `host:port` |
| `--proxy-username`, `--proxy-password` | Proxy credentials when not in the URL |
| `--fqdn FQDN` | Override the FQDN used for the ADWS SPN and URLs |
| `--port PORT` | ADWS port (default `9389`) |
| `--timeout SEC` | Socket timeout (default `15`) |
| `--json` | Machine-readable JSON instead of tables |
| `-v, --verbose`, `--debug` | More diagnostics |
| `--no-banner`, `--no-color` | Cosmetic |
| `--version` | Print version |

The target is resolved to an FQDN with a reverse lookup when an IP is supplied;
`--fqdn` overrides that for split-DNS or proxy setups.

---

## Commands

### Discovery and reads

| Command | What it does |
|---|---|
| `info [--dcs]` | RootDSE naming contexts, AD version/domain/forest, optional DC list |
| `mex` | Fetch the ADWS Metadata Exchange document |
| `query -f LDAP [--attrs ...] [--base DN] [--scope ...] [--limit N] [--count]` | Raw LDAP-filter query over WS-Enumeration |
| `get IDENTITY [--attrs ...]` | Read one object by DN, sAMAccountName, UPN, SPN or CN |
| `members [--recursive] GROUP` | ADCAP group membership |
| `groups [--authorization] PRINCIPAL` | Direct or authorization groups for a principal |
| `translate [--from F] [--to F] NAME...` | DN ↔ canonical-name translation (ADCAP) |
| `trust [--audit]` | Domain trusts; `--audit` adds risk flags |
| `cert-find` | Certificate templates/CAs with ESC1–ESC3 heuristics |
| `optfeature --feature-id GUID [--enable\|--disable] DN` | MS-ADCAP optional-feature toggle |

### Writes

| Command | What it does |
|---|---|
| `create {user,computer,group,ou,container} NAME` | Create an object (`--ou/--parent`, `--account-password`, `--disabled`, `--upn`, `--scope`, `--group-type`, `--distribution`) |
| `delete [--yes] IDENTITY` | Delete an object |
| `attr {add,replace,delete} IDENTITY ATTR [VALUE ...] [--type XSD]` | Generic attribute modification (`xsd:string`, `xsd:int`, `xsd:base64Binary`, …) |
| `password set IDENTITY PASSWORD` | Administrative password reset (ADCAP, unicodePwd fallback) |
| `password change IDENTITY OLD NEW` | User password change (ADCAP) |
| `enable / disable IDENTITY` | Toggle `ACCOUNTDISABLE` while preserving other UAC bits |
| `spn [--add ...] [--remove ...] [--clear] IDENTITY` | List, add, remove or clear SPNs |
| `asrep [--disable] IDENTITY` | Set/clear `DONT_REQ_PREAUTH` |

### Offensive primitives

| Command | What it does |
|---|---|
| `rbcd {add,remove} TARGET SOURCE` | Write/remove a resource-based constrained delegation ACE |
| `shadow {add,list,remove,clear,info} TARGET` | Shadow credentials (`msDS-KeyCredentialLink`), PFX/PEM export |
| `dns {list,add,remove,modify,tombstone,resurrect} [NAME]` | AD-integrated DNS records (`--zone`, `--ip`, `--new-ip`, `--ttl`, `--allow-multiple`, `--delete-node`) |

Shadow credentials need the optional dependency:

```bash
pip install '.[shadow]'
```

### Collection and shell

| Command | What it does |
|---|---|
| `collect [-c {Default,Stealth,ADWSOnly}] [-o DIR] [--zip] [--prefix STEM] [--no-acl]` | BloodHound CE v6 JSON (users, groups, computers, OUs, containers, GPOs, domains, trusts) |
| `shell` | Line-based interactive shell reusing the authenticated connection settings |

---

## Examples

### Enumeration

```bash
# Domain controllers and functional levels
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' info --dcs

# Users with adminCount set
adwsome query -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' \
  -f '(&(objectClass=user)(adminCount=1))' \
  --attrs sAMAccountName,memberOf,userAccountControl --count

# Read a specific object, including binary attributes (rendered/JSON-safe)
adwsome get -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' alice \
  --attrs memberOf,userAccountControl,objectSid

# Who is in Domain Admins, recursively?
adwsome members -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' \
  --recursive 'Domain Admins'

# Find unconstrained delegation computers
adwsome query -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' \
  -f '(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))' \
  --attrs sAMAccountName,dNSHostName
```

### Objects and attributes

```bash
# Create a disabled user in an OU
adwsome create user bob --ou 'OU=Staff,DC=corp,DC=local' --disabled

# Create an enabled user with a password
adwsome create user bob --ou 'OU=Staff,DC=corp,DC=local' \
  --account-password 'Str0ng!Passw0rd'

# Create a computer (a random password is generated and printed) and a group
adwsome create computer WS01
adwsome create group 'Helpdesk' --scope global

# Generic edits
adwsome attr add alice description 'Contractor'
adwsome attr replace alice title 'Engineer'
adwsome attr delete alice description

# Password operations
adwsome password set bob 'NewStr0ng!Pass'
adwsome password change bob 'NewStr0ng!Pass' 'EvenNewer!Pass'

# SPNs and pre-auth
adwsome spn --add 'HOST/ws01.corp.local' WS01$
adwsome spn --clear WS01$
adwsome asrep --disable alice
adwsome asrep alice            # clear the flag
```

### Delegation and shadow credentials

```bash
# Resource-based constrained delegation: allow WS01$ to impersonate to DC01$
adwsome rbcd add 'CN=DC01,OU=Domain Controllers,DC=corp,DC=local' 'CN=WS01,CN=Computers,DC=corp,DC=local'
adwsome rbcd remove 'CN=DC01,OU=Domain Controllers,DC=corp,DC=local' 'CN=WS01,CN=Computers,DC=corp,DC=local'

# Shadow credentials: add a key credential and export a PFX
adwsome shadow add alice --export PFX --cert-filename alice-shadow
adwsome shadow list alice
adwsome shadow info alice --device-id 11111111-2222-3333-4444-555555555555
adwsome shadow remove alice --device-id 11111111-2222-3333-4444-555555555555
adwsome shadow clear alice
```

### DNS

```bash
adwsome dns list --zone corp.local
adwsome dns add www --zone corp.local --ip 10.0.0.50 --ttl 300
adwsome dns modify www --zone corp.local --ip 10.0.0.50 --new-ip 10.0.0.51
adwsome dns remove www --zone corp.local
adwsome dns tombstone www --zone corp.local
adwsome dns resurrect www --zone corp.local
```

### Certificate services and trusts

```bash
adwsome cert-find
adwsome trust
adwsome trust --audit
```

### BloodHound collection

```bash
adwsome collect -c Stealth -o ./bh --zip
# -> ./bh/<timestamp>bloodhound.zip
```

`collect` writes one JSON file per object type using the BloodHound CE v6
envelope (`meta.version = 6`) and can zip them for direct import. All three
preset names are accepted for compatibility; the current implementation is
pure ADWS, so they collect the same directory data. Unlike Soaphound's
`Default` mode there is **no SMB fallback**, so session, local-admin and
SYSVOL/GPO-file data are not included.

### Shell

```bash
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' shell
adwsome> query -f '(objectClass=user)' --attrs sAMAccountName --count
adwsome> get alice
adwsome> exit
```

Shell commands reuse the connection settings supplied on the command line.
The shell is deliberately simple (one command per line, no job control).

---

## JSON output

Add `--json` to any module to suppress banners/tables and emit JSON:

```bash
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' \
  query -f '(objectClass=user)' --attrs sAMAccountName --json
```

Binary attributes (`objectSid`, `objectGUID`, `nTSecurityDescriptor`, …) are
base64-encoded in JSON and rendered as readable SID/GUID/hex in tables.

---

## How it maps to the original tools

| Capability | Soaphound.py | sopa | SOAPy | adwsome |
|---|---|---|---|---|
| ADWS transport (NNS/NMF/NBFSE) | ✅ | ✅ (go-adws) | ✅ | ✅ vendored MIT stack |
| Query/get objects | ✅ | ✅ | ✅ | `query`, `get` |
| Create/delete/modify | partial | ✅ | partial | `create`, `delete`, `attr` |
| Password set/change | — | ✅ | — | `password` |
| Group membership / principal groups | ✅ | ✅ | ✅ | `members`, `groups` |
| Name translation | ✅ | ✅ | — | `translate` |
| Domain/forest/DC info, MEX | ✅ | ✅ | — | `info`, `mex` |
| SPN / AS-REP writes | — | — | ✅ | `spn`, `asrep` |
| RBCD | — | — | ✅ | `rbcd` |
| Shadow credentials | — | — | ✅ | `shadow` |
| AD-integrated DNS | — | — | ✅ | `dns` |
| BloodHound collection | ✅ | — | — | `collect` |
| Certificate templates / ESC | ✅ | — | — | `cert-find` (ESC1–3) |
| Trust audit | ✅ | — | — | `trust --audit` |
| ADCAP optional feature | ✅ | ✅ | — | `optfeature` |
| Interactive shell | — | ✅ | — | `shell` |
| Custom YAML create templates | — | ✅ | — | not implemented |
| SMB sessions / local admins / GPO files | ✅ | — | — | not implemented (ADWS-only) |

The CLI shape follows netexec/impacket conventions (`-dc/-d/-u/-p/-H/-k`,
module-first or target-first invocation, `--json`, per-module `--help`) rather
than cloning any one upstream command set.

---

## Architecture

```
adwsome/
├── cli.py           # argument parsing, dispatch, netexec-style UX
├── connection.py    # ADWSConnection: channels, rootDSE, query/get/put/create, ADCAP
├── soap.py          # SOAP envelopes, WS-Enumeration/Transfer, MS-ADCAP builders/parsers
├── objects.py       # create objects, attributes, UAC, SPN, passwords, RBCD
├── shadow.py        # msDS-KeyCredentialLink + certificate/PFX handling
├── collect.py       # BloodHound CE v6 JSON collection
├── enumeration.py   # certificate templates/CAs, trust audit
├── dns.py           # MS-DNSP dnsRecord encode/decode and CRUD
├── display.py       # color, tables, JSON
└── protocol/        # vendored NNS/NMF/NBFSE stack (MIT, Soaphound)
    ├── ms_nns.py
    ├── ms_nmf.py
    ├── encoder/
    └── LICENSE.soaphound
```

Each command opens a short-lived ADWS channel and closes it after the
operation; the shell reuses credentials and naming contexts but not a live
socket. This keeps the failure modes simple and avoids half-authenticated
long-lived sessions.

---

## Limitations and roadmap

* **Limited live validation.** The unit tests build requests and parse
  synthetic responses; the collector and read paths were smoke-tested against
  one lab DC, but ACL edge cases and DNS writes still need a lab run.
* ADWS must be enabled and reachable on TCP 9389.
* `collect` is ADWS-only: no SMB sessions, local administrators, SYSVOL/GPO
  files or registry data.
* Certificate Services support is a lightweight ESC1–ESC3/template overview,
  not a full Certipy replacement.
* No BadSuccessor primitive yet.
* DNS record support is implemented but untested against a live DNS partition.
* Cross-domain referrals are surfaced as errors rather than automatically
  followed.
* Custom YAML templates from sopa are not implemented; use `create` plus
  `attr`.
* Shadow credentials require `dsinternals` and a writable
  `msDS-KeyCredentialLink`.

---

## Legal

`adwsome` is intended for authorized security testing, red-team engagements,
lab research and administration of systems you own or have explicit written
permission to test. Unauthorized access to computer systems is illegal. You are
responsible for complying with your engagement rules and applicable law.

---

## Credits and license

`adwsome` is **MIT-licensed and free to use, modify and redistribute**; see
[LICENSE](LICENSE) and [NOTICE](NOTICE). It is an experimental tool, built by
vibe coding with **DeepSeek V4.1 Flash**, and comes with no warranty.

It vendors the ADWS protocol implementation from
[Soaphound.py](https://github.com/j4s0nmo0n/Soaphound.py) (MIT), which in turn
credits the SOAPy protocol work. The command surface and ADWS behavior were
cross-checked against [sopa](https://github.com/Macmod/sopa) (MIT),
[go-adws](https://github.com/Macmod/go-adws) (MIT) and
[SOAPy](https://github.com/logangoins/SoaPy) (no license file; used only as a
behavioral reference, no code copied). The BloodHound JSON format follows
SpecterOps' BloodHound CE collector schema. Thanks to the impacket project for
NTLM/Kerberos/Security Descriptor primitives.
