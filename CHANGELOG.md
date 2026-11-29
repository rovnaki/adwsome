# Changelog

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
