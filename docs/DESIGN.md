# Design, mapping and roadmap

`adwsome` is a native ADWS client. It does not shell out to Soaphound, sopa or
SOAPy; the protocol stack is vendored and the command layer is implemented in
this repository.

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

The CLI follows netexec/impacket conventions (`-dc/-d/-u/-p/-H/-k`,
module-first or target-first invocation, `--json`, per-module `--help`) rather
than cloning any one upstream command set.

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
operation. The shell reuses credentials and naming contexts but not a live
socket. This keeps failure modes simple and avoids half-authenticated
long-lived sessions.

The transport path is:

1. TCP connection to the DC on port 9389.
2. NMF preamble and upgrade to NNS.
3. NTLM or SPNEGO/Kerberos authentication, then NNS sealing.
4. SOAP 1.2 requests over NMF, with NBFSE binary XML encoding.
5. WS-Enumeration (query/pull), WS-Transfer (get/put/delete/create) or
   MS-ADCAP custom actions.

`ldap:389` appears only as the ADWS instance identifier header; no LDAP or SMB
socket is opened by `adwsome`.

## Limitations and roadmap

- **Limited live validation.** Unit tests build requests and parse synthetic
  responses; the collector and read paths were smoke-tested against one lab DC,
  but ACL edge cases and DNS writes still need a lab run.
- ADWS must be enabled and reachable on TCP 9389.
- `collect` is ADWS-only: no SMB sessions, local administrators, SYSVOL/GPO
  files or registry data.
- Certificate Services support is a lightweight ESC1–ESC3/template overview,
  not a full Certipy replacement.
- No BadSuccessor primitive yet.
- DNS record support is implemented but untested against a live DNS partition.
- Cross-domain referrals are surfaced as errors rather than automatically
  followed.
- Custom YAML templates from sopa are not implemented; use `create` plus
  `attr`.
- Shadow credentials require `dsinternals` and a writable
  `msDS-KeyCredentialLink`.
- Kerberos RC4 sealing and NTLM receive-MAC verification have not been
  exhaustively tested against every DC configuration.

## Packaging

The project uses setuptools with `requires-python = ">=3.10"`. CI runs the
unit suite and a package build on Python 3.10–3.13. Release tags matching
`v*` build a wheel, sdist and a one-file release zip and attach them to the
GitHub release.
