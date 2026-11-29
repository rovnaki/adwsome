# Changelog

## 0.1.1 - 2026-11-29

Maintenance release: Python 3.10 compatibility and documentation cleanup.

- Fixed Python 3.10 test failures by importing `Self` from
  `typing-extensions` (added as a runtime dependency).
- Split the long README into focused pages under `docs/`; the landing page now
  links to the command reference and design notes.
- Removed leftover repository-owner placeholder text.
- Normalized executable bits on vendored protocol files.
- Bundled `docs/` in the source distribution.

## 0.1.0 - 2026-11-29

Initial public release. Experimental tool, vibe coded with DeepSeek V4.1
Flash; MIT-licensed and free to use, modify and redistribute.

- ADWS transport: NNS/NMF framing, NBFSE binary XML, NTLM and Kerberos
  (ccache, password, NT hash, AES key), SOCKS4/SOCKS5.
- Modules: `info`, `mex`, `query`, `get`, `members`, `groups`, `translate`,
  `trust`, `create`, `delete`, `attr`, `password`, `enable`, `disable`, `spn`,
  `asrep`, `rbcd`, `shadow`, `dns`, `collect`, `cert-find`, `optfeature`,
  `shell`.
- BloodHound CE v6 JSON collection over ADWS (no SMB/LDAP).
- ADCS template overview (ESC1-ESC3), trust audit, MS-ADCAP primitives.
- Offline unit tests covering SOAP builders/parsers, object creation,
  security descriptors, DNS records, BloodHound output, and CLI parsing.
