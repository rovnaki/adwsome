# Command reference

All commands use the same authentication flags and can emit JSON with
`--json`. Global flags may appear before or after the module name.

```bash
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' query -f '(objectClass=user)'
adwsome query -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' -f '(objectClass=user)'
```

## Global options

| Flag | Meaning |
|---|---|
| `-t, --target HOST`, `-dc, --dc-ip HOST` | DC hostname or IP (required) |
| `-d, --domain DOMAIN` | NetBIOS or DNS domain; inferred from target/username when possible |
| `-u, --username USER` | Username (`alice`, `CORP\alice`, `alice@corp.local`) |
| `-p, --password PASS` | Password (prompted on a TTY if omitted) |
| `-H, --hashes [LM:]NT` | NT hash (LM half optional) |
| `-k, --kerberos` | Use Kerberos: ccache, password, NT hash or AES key |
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

When an IP is supplied, the target is resolved to an FQDN with a reverse
lookup; the rootDSE `dnsHostName` can correct a guessed name. `--fqdn`
overrides that for split-DNS or proxy setups.

## Discovery and reads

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

`translate` accepts `--from`/`--to` values `DistinguishedName` or
`CanonicalName`; ADWS does not accept an email address or sAMAccountName as a
translate input. Use `query` or `get` to resolve those first.

## Writes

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

When `create computer` is used without `--account-password`, a random password
is generated, printed, and set as `unicodePwd`; an enabled workstation trust
account without a password is rejected by AD.

## Offensive primitives

| Command | What it does |
|---|---|
| `rbcd {add,remove} TARGET SOURCE` | Write/remove a resource-based constrained delegation ACE |
| `shadow {add,list,remove,clear,info} TARGET` | Shadow credentials (`msDS-KeyCredentialLink`), PFX/PEM export |
| `dns {list,add,remove,modify,tombstone,resurrect} [NAME]` | AD-integrated DNS records (`--zone`, `--ip`, `--new-ip`, `--ttl`, `--allow-multiple`, `--delete-node`) |

Shadow credentials need the optional dependency:

```bash
pip install '.[shadow]'
```

## Collection and shell

| Command | What it does |
|---|---|
| `collect [-c {Default,Stealth,ADWSOnly}] [-o DIR] [--zip] [--prefix STEM] [--no-acl]` | BloodHound CE v6 JSON (users, groups, computers, OUs, containers, GPOs, domains, trusts) |
| `shell` | Line-based interactive shell reusing the authenticated connection settings |

`collect` writes one JSON file per object type using the BloodHound CE v6
envelope (`meta.version = 6`) and can zip them for direct import. All three
preset names are accepted for compatibility; the current implementation is
pure ADWS, so they collect the same directory data. Unlike Soaphound's
`Default` mode there is **no SMB fallback**, so session, local-admin and
SYSVOL/GPO-file data are not included.

## Examples

### Enumeration

```bash
# Domain controllers and functional levels
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' info --dcs

# Users with adminCount set
adwsome query -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' \
  -f '(&(objectClass=user)(adminCount=1))' \
  --attrs sAMAccountName,memberOf,userAccountControl --count

# Read a specific object, including binary attributes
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
# Resource-based constrained delegation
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

### Shell

```bash
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' shell
adwsome> query -f '(objectClass=user)' --attrs sAMAccountName --count
adwsome> get alice
adwsome> exit
```

Shell commands reuse the connection settings supplied on the command line.
The shell is deliberately simple: one command per line, no job control.

## JSON output

Add `--json` to any module to suppress banners/tables and emit JSON:

```bash
adwsome -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd!' \
  query -f '(objectClass=user)' --attrs sAMAccountName --json
```

Binary attributes (`objectSid`, `objectGUID`, `nTSecurityDescriptor`) are
base64-encoded in JSON and rendered as readable SID/GUID/hex in tables.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Transport, authentication or protocol error |
| `2` | CLI usage error |
| `130` | Interrupted |
