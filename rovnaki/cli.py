"""Command line interface for rovnaki."""

from __future__ import annotations

import argparse
import getpass
import os
import shlex
import sys
import traceback
from collections.abc import Callable, Sequence

from . import __version__, display, enumeration, objects, shadow, soap
from . import dns as dns_mod
from .collect import collect
from .connection import ADWSConnection, ADWSTransportError, Credentials
from .display import (
    banner,
    error,
    format_attr,
    info,
    print_json,
    success,
    table,
    warn,
)
from .protocol.ms_nns import NNSError

MODULES = [
    "info",
    "mex",
    "query",
    "get",
    "members",
    "groups",
    "translate",
    "trust",
    "trust-audit",
    "create",
    "delete",
    "attr",
    "password",
    "enable",
    "disable",
    "spn",
    "asrep",
    "rbcd",
    "shadow",
    "dns",
    "collect",
    "cert-find",
    "optfeature",
    "shell",
]


class CLIError(Exception):
    pass


# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------


def add_common(parser: argparse.ArgumentParser, *, suppress: bool = False) -> None:
    def d(value):
        return argparse.SUPPRESS if suppress else value

    parser.add_argument("-t", "--target", "-dc", "--dc-ip", dest="target", default=d(None),
                        metavar="HOST", help="DC host name or IP address (ADWS TCP/9389)")
    parser.add_argument("-d", "--domain", default=d(None), metavar="DOMAIN",
                        help="AD domain (FQDN)")
    parser.add_argument("-u", "--username", default=d(None), metavar="USER",
                        help="username (DOMAIN\\user or user@domain also accepted)")
    parser.add_argument("-p", "--password", default=d(None), metavar="PASS",
                        help="password (prompted when omitted)")
    parser.add_argument("-H", "--hashes", default=d(None), metavar="[LM:]NT",
                        help="NTLM hash, LM:NT or :NT")
    parser.add_argument("-k", "--kerberos", action="store_true", default=d(False),
                        help="use Kerberos (ccache) authentication")
    parser.add_argument("--ccache", default=d(None), metavar="FILE",
                        help="Kerberos credential cache (sets KRB5CCNAME)")
    parser.add_argument("--aes-key", default=d(None), metavar="HEX",
                        help="Kerberos AES key (implies -k; no ccache needed)")
    parser.add_argument("--kdc-host", default=d(None), metavar="HOST",
                        help="KDC host for Kerberos")
    parser.add_argument("-x", "--socks5", "--proxy", dest="socks5", default=d(None),
                        metavar="[socks5://][USER:PASS@]HOST:PORT",
                        help="route the ADWS connection through a SOCKS proxy")
    parser.add_argument("--proxy-username", default=d(None), metavar="USER")
    parser.add_argument("--proxy-password", default=d(None), metavar="PASS")
    parser.add_argument("--fqdn", default=d(None), metavar="FQDN",
                        help="override the DC FQDN used for SPNs and WS-Addressing")
    parser.add_argument("--port", type=int, default=d(9389), metavar="PORT",
                        help="ADWS port (default 9389)")
    parser.add_argument("--timeout", type=float, default=d(15.0), metavar="SEC",
                        help="connection/read timeout (default 15)")
    parser.add_argument("--json", action="store_true", default=d(False),
                        help="emit machine readable JSON")
    parser.add_argument("-v", "--verbose", action="count", default=d(0),
                        help="increase verbosity")
    parser.add_argument("--debug", action="store_true", default=d(False),
                        help="show tracebacks on errors")
    parser.add_argument("--no-banner", action="store_true", default=d(False),
                        help="suppress the banner")
    parser.add_argument("--no-color", action="store_true", default=d(False),
                        help="disable ANSI colours")


def _sub(sub, name: str, help_text: str, *, common: argparse.ArgumentParser) -> argparse.ArgumentParser:
    p = sub.add_parser(name, help=help_text, description=help_text, parents=[common])
    return p


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    add_common(common, suppress=True)

    parser = argparse.ArgumentParser(
        prog="rovnaki",
        description="rovnaki - a unified Active Directory Web Services toolkit",
        epilog=(
            "examples:\n"
            "  rovnaki -dc dc01.corp.local -d CORP -u alice -p 'P@ssw0rd' info\n"
            "  rovnaki 10.0.0.10 -d CORP -u alice -H :NTHASH query -f '(objectClass=user)'\n"
            "  rovnaki CORP/alice:'P@ssw0rd'@dc01.corp.local members 'Domain Admins'\n"
            "  rovnaki dc01.corp.local -k -d CORP -u alice collect --zip"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_common(parser, suppress=False)
    parser.add_argument("--version", action="version", version=f"rovnaki {__version__}")
    sub = parser.add_subparsers(dest="module", metavar="MODULE")
    sub.required = True

    _sub(sub, "info", "show DC, domain, forest and protocol information", common=common).add_argument(
        "--dcs", action="store_true", help="also list domain controllers"
    )
    _sub(sub, "mex", "dump the WS-MetadataExchange document", common=common)

    p = _sub(sub, "query", "run an LDAP query through WS-Enumeration", common=common)
    p.add_argument("-f", "--filter", default="(objectClass=*)", metavar="LDAP",
                   help="LDAP filter (default: (objectClass=*))")
    p.add_argument("--attrs", "-a", nargs="+", default=["distinguishedName", "sAMAccountName", "objectClass"],
                   metavar="ATTR", help="attributes to return")
    p.add_argument("--base", default=None, metavar="DN", help="search base")
    p.add_argument("--scope", choices=["Base", "OneLevel", "Subtree"], default="Subtree")
    p.add_argument("--limit", type=int, default=0, metavar="N", help="stop after N results")
    p.add_argument("--count", action="store_true", help="print only the result count")

    p = _sub(sub, "get", "read one object by DN, sAMAccountName, UPN or SPN", common=common)
    p.add_argument("identity", metavar="IDENTITY")
    p.add_argument("--attrs", "-a", nargs="+", default=_GET_DEFAULT_ATTRS, metavar="ATTR",
                   help="attributes to fetch (WS-Transfer requires explicit names)")

    p = _sub(sub, "members", "list members of a group (MS-ADCAP)", common=common)
    p.add_argument("group", metavar="GROUP")
    p.add_argument("--recursive", "-r", action="store_true", help="recurse nested groups")

    p = _sub(sub, "groups", "list groups a principal belongs to (MS-ADCAP)", common=common)
    p.add_argument("principal", metavar="PRINCIPAL")
    p.add_argument("--authorization", action="store_true",
                   help="use GetADPrincipalAuthorizationGroup (token groups)")

    p = _sub(sub, "translate", "translate names between DN and canonical form (MS-ADCAP)", common=common)
    p.add_argument("names", nargs="+", metavar="NAME")
    p.add_argument("--from", dest="format_offered", default="DistinguishedName",
                   choices=["DistinguishedName", "CanonicalName"])
    p.add_argument("--to", dest="format_desired", default="CanonicalName",
                   choices=["DistinguishedName", "CanonicalName"])

    p = _sub(sub, "trust", "audit domain trusts", common=common)
    p.add_argument("--audit", action="store_true", help="accepted for compatibility")
    p = _sub(sub, "trust-audit", "audit domain trusts", common=common)

    p = _sub(sub, "create", "create an AD object", common=common)
    p.add_argument("kind", choices=["user", "computer", "group", "ou", "container"])
    p.add_argument("name", metavar="NAME")
    p.add_argument("--ou", default=None, metavar="DN|OU", help="parent OU (DN or OU name)")
    p.add_argument("--parent", default=None, metavar="DN", help="parent container for ou/container")
    p.add_argument("--account-password", default=None, metavar="PASS", help="initial password (computer: generated if omitted)")
    p.add_argument("--disabled", action="store_true", help="create a disabled user")
    p.add_argument("--upn", default=None, metavar="UPN")
    p.add_argument("--scope", choices=["global", "domain", "universal"], default="global")
    p.add_argument("--group-type", type=int, default=-2147483646, metavar="INT")
    p.add_argument("--distribution", action="store_true", help="create a distribution group")

    p = _sub(sub, "delete", "delete an AD object", common=common)
    p.add_argument("identity", metavar="IDENTITY")
    p.add_argument("--yes", "-y", action="store_true", help="do not ask for confirmation")

    p = _sub(sub, "attr", "add, replace or delete an attribute value", common=common)
    p.add_argument("action", choices=["add", "replace", "delete"])
    p.add_argument("identity", metavar="IDENTITY")
    p.add_argument("attribute", metavar="ATTR")
    p.add_argument("values", nargs="*", metavar="VALUE")
    p.add_argument("--type", dest="xsi_type", default=None, metavar="XSD",
                   help="value type (xsd:string, xsd:int, xsd:base64Binary)")

    p = _sub(sub, "password", "set or change a password (MS-ADCAP)", common=common)
    p.add_argument("action", choices=["set", "change"])
    p.add_argument("identity", metavar="IDENTITY")
    p.add_argument("passwords", nargs="+", metavar="PASSWORD",
                   help="set: NEW; change: OLD NEW")

    p = _sub(sub, "enable", "enable an account", common=common)
    p.add_argument("identity", metavar="IDENTITY")
    p = _sub(sub, "disable", "disable an account", common=common)
    p.add_argument("identity", metavar="IDENTITY")

    p = _sub(sub, "spn", "add, remove, clear or list servicePrincipalName values", common=common)
    p.add_argument("identity", metavar="IDENTITY")
    p.add_argument("--add", nargs="+", metavar="SPN")
    p.add_argument("--remove", nargs="+", metavar="SPN")
    p.add_argument("--clear", action="store_true")

    p = _sub(sub, "asrep", "enable or disable AS-REP roasting", common=common)
    p.add_argument("identity", metavar="IDENTITY")
    p.add_argument("--disable", action="store_true", help="set UF_DONT_REQUIRE_PREAUTH off")

    p = _sub(sub, "rbcd", "configure resource-based constrained delegation", common=common)
    p.add_argument("action", choices=["add", "remove"])
    p.add_argument("object", metavar="TARGET", help="delegating computer (target)")
    p.add_argument("source", metavar="SOURCE", help="trusted source computer")

    p = _sub(sub, "shadow", "manage msDS-KeyCredentialLink (shadow credentials)", common=common)
    p.add_argument("action", choices=["add", "list", "remove", "clear", "info"])
    p.add_argument("object", metavar="TARGET", help="object to modify")
    p.add_argument("--device-id", default=None, metavar="GUID")
    p.add_argument("--cert-filename", default=None, metavar="STEM")
    p.add_argument("--export", choices=["PFX", "PEM"], default="PFX")
    p.add_argument("--pfx-password", default=None, metavar="PASS")

    p = _sub(sub, "dns", "manage AD-integrated DNS records", common=common)
    p.add_argument("action", choices=["list", "add", "remove", "modify", "tombstone", "resurrect"])
    p.add_argument("name", nargs="?", metavar="NAME")
    p.add_argument("--zone", default=None, metavar="ZONE", help="DNS zone (default: domain)")
    p.add_argument("--ip", default=None, metavar="IP")
    p.add_argument("--new-ip", default=None, metavar="IP")
    p.add_argument("--ttl", type=int, default=180)
    p.add_argument("--allow-multiple", action="store_true")
    p.add_argument("--delete-node", action="store_true", help="delete the whole dnsNode")

    p = _sub(sub, "collect", "collect BloodHound CE v6 JSON over ADWS", common=common)
    p.add_argument("-c", "--collection", choices=["Default", "Stealth", "ADWSOnly"], default="Default")
    p.add_argument("-o", "--output-dir", default="bloodhound", metavar="DIR")
    p.add_argument("--zip", action="store_true", help="zip the generated JSON files")
    p.add_argument("--prefix", default=None, metavar="STEM")
    p.add_argument("--no-acl", action="store_true", help="omit security descriptors")

    _sub(sub, "cert-find", "enumerate ADCS templates and CAs (ESC heuristics)", common=common)

    p = _sub(sub, "optfeature", "toggle an optional AD feature (MS-ADCAP)", common=common)
    p.add_argument("dn", metavar="DN")
    p.add_argument("--feature-id", required=True, metavar="GUID")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--enable", dest="enable", action="store_true", default=True)
    group.add_argument("--disable", dest="enable", action="store_false")

    _sub(sub, "shell", "interactive rovnaki shell", common=common)
    return parser


def normalize_argv(argv: list[str]) -> list[str]:
    """Accept netexec/impacket-ish targets before the module name."""
    if not argv:
        return argv
    first = argv[0]
    if first.startswith("-") or first in MODULES:
        return argv
    if "@" in first:
        left, target = first.rsplit("@", 1)
        domain = None
        if "/" in left:
            domain, left = left.split("/", 1)
        if ":" in left:
            user, password = left.split(":", 1)
        else:
            user, password = left, ""
        prefix = ["-t", target, "-u", user]
        if password:
            prefix += ["-p", password]
        if domain:
            prefix += ["-d", domain]
        return prefix + argv[1:]
    return ["-t", first] + argv[1:]


# ---------------------------------------------------------------------------
# connection construction
# ---------------------------------------------------------------------------


def _infer_domain(target: str, fqdn: str) -> str:
    host = fqdn if fqdn else target
    if _looks_like_ip(host):
        return ""
    parts = host.rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return ""


def _looks_like_ip(value: str) -> bool:
    return value.count(".") == 3 and all(part.isdigit() for part in value.split("."))


def make_connection(args: argparse.Namespace) -> ADWSConnection:
    target = args.target
    if not target:
        raise CLIError("no target: pass -dc/--dc-ip, -t/--target, or HOST before the module")
    port = args.port
    if ":" in target and target.count(":") == 1:
        host, maybe_port = target.rsplit(":", 1)
        if maybe_port.isdigit():
            target, port = host, int(maybe_port)
    username = args.username
    if not username:
        raise CLIError("no username: pass -u/--username")
    domain = args.domain
    if "\\" in username:
        domain, username = username.split("\\", 1)
    elif "@" in username and not domain:
        username, domain = username.split("@", 1)
    if not domain:
        domain = _infer_domain(target, args.fqdn or "")
    if not domain:
        raise CLIError("no domain: pass -d/--domain (could not infer it from the target)")

    password = args.password
    nt_hash = lm_hash = ""
    if args.hashes:
        h = args.hashes.strip()
        if ":" in h:
            lm_hash, nt_hash = h.split(":", 1)
        else:
            nt_hash = h
        if not nt_hash and not lm_hash:
            raise CLIError("empty --hashes value")

    auth = "kerberos" if (args.kerberos or args.aes_key or args.ccache) else "ntlm"
    if auth == "kerberos":
        # Kerberos realms are conventionally upper-case and CCache lookups are
        # case-sensitive in some impacket versions.
        domain = domain.upper()
        if args.ccache:
            os.environ["KRB5CCNAME"] = args.ccache
    elif not args.hashes and password is None:
        if not sys.stdin.isatty():
            raise CLIError("no password: pass -p/--password, -H/--hashes or -k")
        password = getpass.getpass(f"Password for {domain}\\{username}: ")

    creds = Credentials(
        domain=domain,
        username=username,
        password=password,
        nt_hash=nt_hash,
        lm_hash=lm_hash,
        auth=auth,
        kdc_host=args.kdc_host,
        aes_key=args.aes_key or "",
    )
    args._domain = domain
    args._username = username
    args._password = password
    args.target = target
    args.port = port
    conn = ADWSConnection(
        target,
        creds,
        port=port,
        timeout=args.timeout,
        fqdn=args.fqdn,
        proxy=args.socks5,
        proxy_username=args.proxy_username,
        proxy_password=args.proxy_password,
    )
    conn.root_dse()
    return conn


# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------


def emit_rows(rows: Sequence[dict[str, object]], args: argparse.Namespace,
              headers: Sequence[str] | None = None) -> None:
    if args.json:
        print_json(list(rows))
        return
    if not rows:
        info("no results")
        return
    if headers is None:
        headers = list(rows[0].keys())
    table(headers, [[row.get(h, "") for h in headers] for row in rows])


_GET_DEFAULT_ATTRS = list(soap.GET_DEFAULT_ATTRS)


def _normalise_attrs(attrs: Sequence[str]) -> list[str]:
    out: list[str] = []
    for attr in attrs:
        out.extend(part for part in attr.replace(",", " ").split() if part)
    return out


def _item_row(
    item: soap.ObjectItem, attrs: Sequence[str], *, raw: bool = False
) -> dict[str, object]:
    row: dict[str, object] = {"dn": item.dn}
    if "*" in attrs:
        for key, values in item.attributes.items():
            value = values[0] if len(values) == 1 else values
            row[key] = value if raw else format_attr(key, value)
        return row
    for attr in attrs:
        values = item.attributes.get(attr) or item.attributes.get(attr.lower()) or []
        if not values:
            row[attr] = "" if not raw else None
        else:
            value = values[0] if len(values) == 1 else values
            row[attr] = value if raw else format_attr(attr, value)
    return row


# ---------------------------------------------------------------------------
# handlers
# ---------------------------------------------------------------------------


def cmd_info(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dse = conn.root_dse(refresh=True)

    def val(name: str) -> str:
        vals = dse.get(name) or dse.get(name.lower()) or []
        return ", ".join(format_attr(name, v) for v in vals)

    rows = {
        "target": conn.target,
        "fqdn": conn.fqdn,
        "domain": conn.domain,
        "base_dn": conn.base_dn,
        "configuration_dn": conn.configuration_dn,
        "schema_dn": conn.schema_dn,
    }
    for key in (
        "dnsHostName", "domainControllerFunctionality", "domainFunctionality",
        "forestFunctionality", "isGlobalCatalogReady", "supportedLDAPVersion",
        "currentTime",
    ):
        value = val(key)
        if value:
            if key.endswith("Functionality"):
                value = _FUNCTIONAL_LEVEL_NAMES.get(value.split(",")[0].strip(), value)
            rows[key] = value

    domain_info = forest_info = version = None
    try:
        version = conn.get_version()
    except (soap.ADWSError, ADWSTransportError) as exc:
        warn(f"GetVersion failed: {exc}")
    try:
        domain_info = conn.get_domain()
    except (soap.ADWSError, ADWSTransportError) as exc:
        warn(f"GetADDomain failed: {exc}")
    try:
        forest_info = conn.get_forest()
    except (soap.ADWSError, ADWSTransportError) as exc:
        warn(f"GetADForest failed: {exc}")

    dcs_data: list[dict[str, object]] = []
    if args.dcs:
        try:
            items = conn.query(
                "(objectClass=nTDSDSA)",
                ["distinguishedName"],
                base_dn=f"CN=Sites,{conn.configuration_dn}",
            )
        except (soap.ADWSError, ADWSTransportError) as exc:
            warn(f"could not enumerate domain controllers: {exc}")
            items = []
        if items:
            try:
                dcs_data = [_flat_dict(d) for d in conn.get_domain_controllers([i.dn for i in items if i.dn])]
            except (soap.ADWSError, ADWSTransportError) as exc:
                warn(f"could not read domain controllers: {exc}")
    if args.json:
        print_json({
            "info": rows, "version": version, "domain": domain_info,
            "forest": forest_info, "dcs": dcs_data,
        })
        return
    table(["field", "value"], rows.items())
    if version:
        print()
        info(f"ADWS protocol version {version.get('string')} "
             f"({version.get('major')}.{version.get('minor')})")
    if domain_info:
        print()
        info("domain")
        table(["field", "value"], [[k, _display_value(k, _flat(v))] for k, v in domain_info.items()])
    if forest_info:
        print()
        info("forest")
        table(["field", "value"], [[k, _display_value(k, _flat(v))] for k, v in forest_info.items()])
    if dcs_data:
        print()
        info("domain controllers")
        emit_rows(dcs_data, args)


_FUNCTIONAL_LEVEL_NAMES = {
    "0": "Windows 2000", "1": "Windows Server 2003", "2": "Windows Server 2003",
    "3": "Windows Server 2008", "4": "Windows Server 2008 R2",
    "5": "Windows Server 2012", "6": "Windows Server 2012 R2",
    "7": "Windows Server 2016", "8": "Windows Server 2025",
}


def _display_value(key: str, value: str) -> str:
    if key.lower() in ("forestmode", "domainmode", "functionallevel"):
        return _FUNCTIONAL_LEVEL_NAMES.get(value.strip(), value)
    return value


def _flat(value: object) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)


def _flat_dict(data: dict[str, object]) -> dict[str, object]:
    return {k: _flat(v) for k, v in data.items()}


def cmd_mex(args: argparse.Namespace, conn: ADWSConnection) -> None:
    document = conn.mex()
    if args.json:
        print_json({"mex": document})
    else:
        print(document)


def cmd_query(args: argparse.Namespace, conn: ADWSConnection) -> None:
    attrs = _normalise_attrs(args.attrs)
    items = conn.query(
        args.filter, attrs, base_dn=args.base, scope=args.scope, limit=args.limit
    )
    if args.count:
        if args.json:
            print_json({"count": len(items)})
        else:
            print(len(items))
        return
    rows = [_item_row(i, attrs, raw=args.json) for i in items]
    headers = ["dn"]
    if "*" in attrs and rows:
        headers += [key for key in rows[0] if key != "dn"]
    else:
        headers += [a for a in attrs if a != "*"]
    emit_rows(rows, args, headers)


def cmd_get(args: argparse.Namespace, conn: ADWSConnection) -> None:
    item = conn.find_one(args.identity, _normalise_attrs(args.attrs))
    if args.json:
        print_json(item.to_dict())
        return
    rows = [{"attribute": k, "value": format_attr(k, v[0] if len(v) == 1 else v)}
            for k, v in sorted(item.attributes.items())]
    table(["attribute", "value"], [[r["attribute"], r["value"]] for r in rows])


def cmd_members(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dn = conn.resolve_dn(args.group)
    members = conn.group_members(dn, recursive=args.recursive)
    rows = [
        {"dn": m.dn, "name": m.name, "sam": m.sam, "class": m.object_class,
         "sid": m.sid, "guid": m.guid}
        for m in members
    ]
    emit_rows(rows, args, ["dn", "name", "sam", "class", "sid"])


def cmd_groups(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dn = conn.resolve_dn(args.principal)
    authorization = args.authorization
    try:
        groups = conn.principal_groups(dn, authorization=authorization)
    except soap.ADWSError as exc:
        detail = (getattr(exc, "detail", "") or str(exc)).lower()
        if authorization and "authorization group" in detail:
            warn(
                "authorization groups require elevated rights "
                f"({exc}); falling back to ordinary group membership"
            )
            groups = conn.principal_groups(dn, authorization=False)
            authorization = False
        else:
            raise
    rows = [
        {"dn": g.dn, "name": g.name, "sam": g.sam, "scope": g.group_scope,
         "type": g.group_type}
        for g in groups
    ]
    emit_rows(rows, args, ["dn", "name", "sam", "scope", "type"])


def cmd_translate(args: argparse.Namespace, conn: ADWSConnection) -> None:
    results = conn.translate_name(args.names, args.format_offered, args.format_desired)
    rows = [
        {"name": name, "result": result, "status": "ok" if result == 0 else "error"}
        for name, result in results
    ]
    emit_rows(rows, args, ["name", "result", "status"])


def cmd_trust(args: argparse.Namespace, conn: ADWSConnection) -> None:
    rows = enumeration.trust_audit(conn)
    emit_rows(rows, args, ["name", "partner", "direction", "attributes", "risk"])


def cmd_create(args: argparse.Namespace, conn: ADWSConnection) -> None:
    kind = args.kind
    if kind == "user":
        dn = objects.create_user(
            conn, args.name, ou=args.ou, password=args.account_password,
            enabled=not args.disabled, upn=args.upn,
        )
    elif kind == "computer":
        # AD rejects WORKSTATION_TRUST_ACCOUNT (0x1000) without a password
        # with Win32 8245 / WILL_NOT_PERFORM.  SOAPy always supplies one;
        # generate one here when the user did not ask for a specific value.
        password = args.account_password
        if not password:
            password = objects.random_password(16)
            if args.json:
                print(f"[*] generated computer password: {password}", file=sys.stderr)
            else:
                display.info(f"generated computer password: {password}")
        dn = objects.create_computer(conn, args.name, ou=args.ou, password=password)
    elif kind == "group":
        dn = objects.create_group(
            conn, args.name, ou=args.ou, group_type=args.group_type,
            scope=args.scope, security=not args.distribution,
        )
    elif kind == "ou":
        dn = objects.create_ou(conn, args.name, parent=args.parent or args.ou)
    else:
        dn = objects.create_container(conn, args.name, parent=args.parent or args.ou)
    if args.json:
        print_json({"dn": dn, "kind": kind})
    else:
        success(f"created {kind} {dn}")


def _confirm(args: argparse.Namespace, prompt: str) -> None:
    if args.yes:
        return
    if not sys.stdin.isatty():
        raise CLIError("refusing a destructive operation without --yes on a non-interactive stdin")
    answer = input(f"{prompt} [y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        raise CLIError("aborted")


def cmd_delete(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dn = conn.resolve_dn(args.identity)
    _confirm(args, f"delete {dn}?")
    ok = conn.delete(dn)
    if args.json:
        print_json({"dn": dn, "deleted": ok})
    else:
        success(f"deleted {dn}")


def cmd_attr(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dn = conn.resolve_dn(args.identity)
    if args.action == "add" and not args.values:
        raise CLIError("attr add requires at least one value")
    ok = objects.set_attribute(
        conn, dn, args.action, args.attribute, args.values, xsi_type=args.xsi_type
    )
    if args.json:
        print_json({"dn": dn, "attribute": args.attribute, "operation": args.action, "ok": ok})
    else:
        success(f"{args.action} {args.attribute} on {dn}")


def cmd_password(args: argparse.Namespace, conn: ADWSConnection) -> None:
    if args.action == "set":
        if len(args.passwords) != 1:
            raise CLIError("password set expects exactly one new password")
        objects.reset_password(conn, conn.resolve_dn(args.identity), args.passwords[0])
    else:
        if len(args.passwords) != 2:
            raise CLIError("password change expects OLD and NEW passwords")
        objects.change_password(
            conn, conn.resolve_dn(args.identity), args.passwords[0], args.passwords[1]
        )
    if args.json:
        print_json({"identity": args.identity, "changed": True})
    else:
        success(f"password {args.action} completed for {args.identity}")


def cmd_set_enabled(enabled: bool) -> Callable[[argparse.Namespace, ADWSConnection], None]:
    def handler(args: argparse.Namespace, conn: ADWSConnection) -> None:
        dn = conn.resolve_dn(args.identity)
        objects.set_enabled(conn, dn, enabled)
        if args.json:
            print_json({"dn": dn, "enabled": enabled})
        else:
            success(f"{'enabled' if enabled else 'disabled'} {dn}")
    return handler


def cmd_spn(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dn = conn.resolve_dn(args.identity)
    if args.clear:
        objects.set_spn(conn, dn, [], clear=True)
        result = {"dn": dn, "action": "clear"}
    elif args.remove:
        objects.set_spn(conn, dn, args.remove, remove=True)
        result = {"dn": dn, "removed": args.remove}
    elif args.add:
        objects.set_spn(conn, dn, args.add)
        result = {"dn": dn, "added": args.add}
    else:
        item = conn.get(dn, ["servicePrincipalName"])
        values = item.attributes.get("servicePrincipalName") or []
        rows = [{"spn": format_attr("servicePrincipalName", v)} for v in values]
        emit_rows(rows, args, ["spn"])
        return
    if args.json:
        print_json(result)
    else:
        success(f"updated servicePrincipalName on {dn}")


def cmd_asrep(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dn = conn.resolve_dn(args.identity)
    enable = not args.disable
    objects.set_asrep(conn, dn, enable)
    if args.json:
        print_json({"dn": dn, "asrep_roastable": enable})
    else:
        success(f"{'enabled' if enable else 'disabled'} AS-REP roasting on {dn}")


def cmd_rbcd(args: argparse.Namespace, conn: ADWSConnection) -> None:
    target = conn.resolve_dn(args.object)
    source = conn.resolve_dn(args.source)
    objects.set_rbcd(conn, target, source, remove=args.action == "remove")
    if args.json:
        print_json({"target": target, "source": source, "action": args.action})
    else:
        success(f"RBCD {args.action}: {source} -> {target}")


def cmd_shadow(args: argparse.Namespace, conn: ADWSConnection) -> None:
    target = conn.resolve_dn(args.object)
    if args.action == "add":
        result = shadow.add_credential(
            conn, target, filename=args.cert_filename, export_type=args.export,
            password=args.pfx_password,
        )
        if args.json:
            print_json(result)
        else:
            for key, value in result.items():
                print(f"{key}: {value}")
    elif args.action == "list":
        emit_rows(shadow.list_credentials(conn, target), args, ["device_id", "created"])
    elif args.action == "remove":
        if not args.device_id:
            raise CLIError("shadow remove requires --device-id")
        ok = shadow.remove_credential(conn, target, args.device_id)
        if not ok:
            raise CLIError(f"device id {args.device_id} not found on {target}")
        if args.json:
            print_json({"dn": target, "removed": args.device_id})
        else:
            success(f"removed {args.device_id} from {target}")
    elif args.action == "clear":
        count = shadow.clear_credentials(conn, target)
        if args.json:
            print_json({"dn": target, "removed": count})
        else:
            success(f"removed {count} key credential(s) from {target}")
    else:
        if not args.device_id:
            raise CLIError("shadow info requires --device-id")
        data = shadow.credential_info(conn, target, args.device_id)
        if data is None:
            raise CLIError(f"device id {args.device_id} not found on {target}")
        if args.json:
            print_json(data)
        else:
            table(["field", "value"], [[k, _flat(v)] for k, v in data.items()])


def cmd_dns(args: argparse.Namespace, conn: ADWSConnection) -> None:
    zone = args.zone or conn.domain
    if args.action == "list":
        rows = dns_mod.list_records(conn, zone)
        emit_rows(rows, args, ["name", "type", "ip", "ttl", "timestamp", "dn"])
        return
    if not args.name:
        raise CLIError(f"dns {args.action} requires a record name")
    if args.action == "add":
        if not args.ip:
            raise CLIError("dns add requires --ip")
        result = dns_mod.add_record(
            conn, zone, args.name, args.ip, ttl=args.ttl,
            allow_multiple=args.allow_multiple,
        )
    elif args.action == "remove":
        count = dns_mod.remove_record(
            conn, zone, args.name, args.ip, delete_node=args.delete_node
        )
        result = f"removed {count} record(s)"
    elif args.action == "modify":
        if not args.ip or not args.new_ip:
            raise CLIError("dns modify requires --ip (old) and --new-ip")
        dns_mod.modify_record(conn, zone, args.name, args.ip, args.new_ip, ttl=args.ttl)
        result = f"modified {args.name}"
    elif args.action == "tombstone":
        count = dns_mod.tombstone_record(conn, zone, args.name)
        result = f"tombstoned {count} record(s)"
    else:
        count = dns_mod.resurrect_record(conn, zone, args.name)
        result = f"resurrected {count} record(s)"
    if args.json:
        print_json({"zone": zone, "name": args.name, "result": result})
    else:
        success(result)


def cmd_collect(args: argparse.Namespace, conn: ADWSConnection) -> None:
    counts = collect(
        conn,
        args.output_dir,
        collection=args.collection,
        zip_output=args.zip,
        prefix=args.prefix,
        include_acl=not args.no_acl,
    )
    if args.json:
        print_json(counts)
    else:
        rows = [{"kind": k, "count": v} for k, v in counts.items()]
        table(["kind", "count"], [[r["kind"], r["count"]] for r in rows])


def cmd_cert_find(args: argparse.Namespace, conn: ADWSConnection) -> None:
    data = enumeration.cert_find(conn)
    if args.json:
        print_json(data)
        return
    templates = data["templates"]
    rows = [
        {
            "name": t["name"],
            "schema": t["schema"],
            "vulnerabilities": t["vulnerabilities"] or "-",
            "manager_approval": t["manager_approval"],
            "san": t["enrollee_supplies_subject"],
        }
        for t in templates
    ]
    info(f"certificate templates ({len(templates)})")
    emit_rows(rows, args, ["name", "schema", "vulnerabilities", "manager_approval", "san"])
    print()
    info(f"enterprise CAs ({len(data['cas'])})")
    emit_rows(data["cas"], args, ["name", "dns", "has_certificate"])


def cmd_trust_audit(args: argparse.Namespace, conn: ADWSConnection) -> None:
    emit_rows(enumeration.trust_audit(conn), args)


def cmd_optfeature(args: argparse.Namespace, conn: ADWSConnection) -> None:
    dn = args.dn if args.dn.upper().startswith(("CN=", "OU=", "DC=")) else conn.resolve_dn(args.dn)
    ok = conn.change_optional_feature(dn, args.feature_id, args.enable)
    if args.json:
        print_json({"dn": dn, "feature_id": args.feature_id, "enabled": args.enable, "ok": ok})
    else:
        success(f"feature {args.feature_id} {'enabled' if args.enable else 'disabled'} on {dn}")


def cmd_shell(args: argparse.Namespace, conn: ADWSConnection) -> None:
    base = [
        "-t", args.target, "-d", args._domain, "-u", args._username,
        "--no-banner",
    ]
    if args.kerberos or args.aes_key or args.ccache:
        base.append("-k")
        if args.aes_key:
            base += ["--aes-key", args.aes_key]
        if args.ccache:
            base += ["--ccache", args.ccache]
    if args.hashes:
        base += ["-H", args.hashes]
    elif not (args.kerberos or args.aes_key or args.ccache):
        base += ["-p", args._password or ""]
    if args.socks5:
        base += ["-x", args.socks5]
    if args.proxy_username:
        base += ["--proxy-username", args.proxy_username]
    if args.proxy_password:
        base += ["--proxy-password", args.proxy_password]
    if args.fqdn:
        base += ["--fqdn", args.fqdn]
    if args.port != 9389:
        base += ["--port", str(args.port)]
    if args.timeout != 15.0:
        base += ["--timeout", str(args.timeout)]
    if args.json:
        base.append("--json")
    if args.debug:
        base.append("--debug")
    print("rovnaki interactive shell - type 'help' for commands, 'exit' to quit")
    while True:
        try:
            line = input("rovnaki> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("exit", "quit", "q"):
            break
        if line in ("help", "?"):
            print("modules: " + ", ".join(m for m in MODULES if m != "shell"))
            print("example: query -f '(objectClass=user)' --attrs sAMAccountName --limit 10")
            continue
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            error(str(exc))
            continue
        try:
            main(base + tokens)
        except SystemExit:
            pass
        except Exception as exc:  # keep the shell alive
            error(str(exc))


HANDLERS: dict[str, Callable[[argparse.Namespace, ADWSConnection], None]] = {
    "info": cmd_info,
    "mex": cmd_mex,
    "query": cmd_query,
    "get": cmd_get,
    "members": cmd_members,
    "groups": cmd_groups,
    "translate": cmd_translate,
    "trust": cmd_trust,
    "trust-audit": cmd_trust_audit,
    "create": cmd_create,
    "delete": cmd_delete,
    "attr": cmd_attr,
    "password": cmd_password,
    "enable": cmd_set_enabled(True),
    "disable": cmd_set_enabled(False),
    "spn": cmd_spn,
    "asrep": cmd_asrep,
    "rbcd": cmd_rbcd,
    "shadow": cmd_shadow,
    "dns": cmd_dns,
    "collect": cmd_collect,
    "cert-find": cmd_cert_find,
    "optfeature": cmd_optfeature,
    "shell": cmd_shell,
}


def main(argv: list[str] | None = None) -> int:
    argv = normalize_argv(list(sys.argv[1:] if argv is None else argv))
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.no_color:
        os.environ["NO_COLOR"] = "1"
        display._COLOR = False
    if not args.no_banner and not args.json:
        banner()

    try:
        conn = make_connection(args)
        HANDLERS[args.module](args, conn)
        return 0
    except CLIError as exc:
        error(str(exc))
        return 2
    except (soap.ADWSError, ADWSTransportError, NNSError) as exc:
        error(str(exc))
        if getattr(args, "debug", False):
            traceback.print_exc()
        return 1
    except (OSError, ValueError, RuntimeError) as exc:
        error(str(exc))
        if getattr(args, "debug", False):
            traceback.print_exc()
        return 1
    except KeyboardInterrupt:
        error("interrupted")
        return 130
