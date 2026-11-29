"""Object lifecycle and common attribute operations."""

from __future__ import annotations

import base64
import random
import string
from collections.abc import Sequence

from impacket.ldap.ldaptypes import (
    ACCESS_ALLOWED_ACE,
    ACCESS_MASK,
    ACE,
    ACL,
    LDAP_SID,
    SR_SECURITY_DESCRIPTOR,
)

from . import soap
from .connection import ADWSConnection
from .display import guid_to_str, sid_to_str

UAC_ACCOUNTDISABLE = 0x0002
UAC_NORMAL_ACCOUNT = 0x0200
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_NOT_REQUIRED_PREAUTH = 0x400000
UAC_WORKSTATION_TRUST = 0x1000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
UAC_PASSWD_NOTREQD = 0x0020

INT_ATTRIBUTES = {
    "useraccountcontrol",
    "groupType".lower(),
    "primarygroupid",
    "msds-supportedencryptiontypes",
    "msds-behavior-version",
    "flags",
    "trustdirection",
    "trusttype",
    "trustattributes",
    "samaccounttype",
    "pwdproperties",
    "msds-managedpasswordinterval",
}

BINARY_ATTRIBUTES = {
    "objectsid",
    "objectguid",
    "ntsecuritydescriptor",
    "msds-allowedtoactonbehalfofotheridentity",
    "msds-keycredentiallink",
    "msds-groupmsamembership",
    "unicodepwd",
    "userpassword",
    "supplementalcredentials",
    "msds-managedpassword",
    "cacertificate",
    "usercertificate",
    "dnsrecord",
}


def encode_password(password: str) -> str:
    return base64.b64encode(f'"{password}"'.encode("utf-16-le")).decode()


def xsd_type_for(attribute: str, values: Sequence[object] = ()) -> str:
    key = attribute.lower().split(":")[-1]
    if key in BINARY_ATTRIBUTES:
        return "xsd:base64Binary"
    if key in INT_ATTRIBUTES or (values and all(isinstance(v, int) for v in values)):
        return "xsd:int"
    return "xsd:string"


def _normalise_values(attribute: str, values: Sequence[object]) -> list[object]:
    key = attribute.lower().split(":")[-1]
    if key in BINARY_ATTRIBUTES:
        return [
            base64.b64encode(v).decode() if isinstance(v, (bytes, bytearray)) else str(v)
            for v in values
        ]
    return list(values)


def set_attribute(
    conn: ADWSConnection,
    dn: str,
    operation: str,
    attribute: str,
    values: Sequence[object] = (),
    *,
    xsi_type: str | None = None,
) -> bool:
    op = operation.lower()
    if op not in ("add", "replace", "delete"):
        raise ValueError(f"invalid operation {operation!r}")
    attr = attribute.split(":")[-1]
    vals = _normalise_values(attr, values)
    return conn.put(dn, op, attr, vals, xsi_type or xsd_type_for(attr, vals))


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


def _parent_dn(conn: ADWSConnection, ou: str | None, default: str) -> str:
    if not ou:
        return default
    if ou.upper().startswith(("OU=", "CN=", "DC=")):
        return ou
    return f"OU={ou},{conn.base_dn}"


def create_user(
    conn: ADWSConnection,
    name: str,
    *,
    ou: str | None = None,
    password: str | None = None,
    enabled: bool = True,
    upn: str | None = None,
) -> str:
    parent = _parent_dn(conn, ou, f"CN=Users,{conn.base_dn}")
    uac = UAC_NORMAL_ACCOUNT if enabled else UAC_NORMAL_ACCOUNT | UAC_ACCOUNTDISABLE
    if password:
        uac |= UAC_DONT_EXPIRE_PASSWORD
    # Keep the IMDA AddRequest minimal: ADWS rejects some extra/typed
    # AttributeTypeAndValue combinations even though LDAP would accept them.
    attrs: list[tuple[str, str, Sequence[object]]] = [
        ("objectClass", "xsd:string", ["user"]),
        ("cn", "xsd:string", [name]),
        ("sAMAccountName", "xsd:string", [name]),
        ("userPrincipalName", "xsd:string", [upn or f"{name}@{getattr(conn, 'domain_fqdn', conn.domain)}"]),
        ("sn", "xsd:string", [name]),
        ("userAccountControl", "xsd:string", [str(uac)]),
    ]
    if password:
        attrs.append(("unicodePwd", "xsd:base64Binary", [encode_password(password)]))
    return conn.create(parent, f"CN={name}", attrs)


def create_computer(
    conn: ADWSConnection,
    name: str,
    *,
    ou: str | None = None,
    password: str | None = None,
) -> str:
    parent = _parent_dn(conn, ou, f"CN=Computers,{conn.base_dn}")
    sam = name if name.endswith("$") else f"{name}$"
    short = sam.rstrip("$")
    domain = getattr(conn, "domain_fqdn", conn.domain)
    attrs: list[tuple[str, str, Sequence[object]]] = [
        ("objectClass", "xsd:string", ["computer"]),
        ("dnsHostName", "xsd:string", [f"{short}.{domain}"]),
        ("userAccountControl", "xsd:string", [str(UAC_WORKSTATION_TRUST)]),
        ("servicePrincipalName", "xsd:string", [
            f"HOST/{short}",
            f"HOST/{short}.{domain}",
            f"RestrictedKrbHost/{short}",
            f"RestrictedKrbHost/{short}.{domain}",
        ]),
        ("sAMAccountName", "xsd:string", [sam]),
    ]
    if password:
        attrs.append(("unicodePwd", "xsd:base64Binary", [encode_password(password)]))
    return conn.create(parent, f"CN={short}", attrs)


def create_group(
    conn: ADWSConnection,
    name: str,
    *,
    ou: str | None = None,
    group_type: int = -2147483646,
    scope: str = "global",
    security: bool = True,
) -> str:
    parent = _parent_dn(conn, ou, f"CN=Users,{conn.base_dn}")
    scope_bits = {"global": 0x2, "domain": 0x4, "universal": 0x8}
    gtype = scope_bits.get(scope.lower(), 0x2)
    if security:
        gtype |= 0x80000000
    if group_type != -2147483646:
        gtype = group_type
    if gtype & 0x80000000:
        gtype -= 0x100000000
    attrs: list[tuple[str, str, Sequence[object]]] = [
        ("objectClass", "xsd:string", ["group"]),
        ("cn", "xsd:string", [name]),
        ("sAMAccountName", "xsd:string", [name]),
        ("groupType", "xsd:string", [str(gtype)]),
    ]
    return conn.create(parent, f"CN={name}", attrs)


def create_ou(conn: ADWSConnection, name: str, *, parent: str | None = None) -> str:
    parent_dn = _parent_dn(conn, parent, conn.base_dn)
    attrs = [
        ("objectClass", "xsd:string", ["organizationalUnit"]),
        ("ou", "xsd:string", [name]),
    ]
    return conn.create(parent_dn, f"OU={name}", attrs)


def create_container(conn: ADWSConnection, name: str, *, parent: str | None = None) -> str:
    parent_dn = _parent_dn(conn, parent, conn.base_dn)
    attrs = [
        ("objectClass", "xsd:string", ["container"]),
        ("cn", "xsd:string", [name]),
    ]
    return conn.create(parent_dn, f"CN={name}", attrs)


# ---------------------------------------------------------------------------
# Mutations
# ---------------------------------------------------------------------------


def _get_int(conn: ADWSConnection, dn: str, attribute: str) -> int:
    item = conn.get(dn, [attribute])
    vals = item.attributes.get(attribute) or item.attributes.get(attribute.lower())
    if not vals:
        return 0
    try:
        return int(vals[0])
    except (TypeError, ValueError):
        return 0


def set_enabled(conn: ADWSConnection, dn: str, enabled: bool) -> None:
    uac = _get_int(conn, dn, "userAccountControl")
    new = uac & ~UAC_ACCOUNTDISABLE if enabled else uac | UAC_ACCOUNTDISABLE
    set_attribute(conn, dn, "replace", "userAccountControl", [new])


def set_asrep(conn: ADWSConnection, dn: str, enabled: bool) -> None:
    uac = _get_int(conn, dn, "userAccountControl")
    new = uac | UAC_NOT_REQUIRED_PREAUTH if enabled else uac & ~UAC_NOT_REQUIRED_PREAUTH
    set_attribute(conn, dn, "replace", "userAccountControl", [new])


def set_spn(
    conn: ADWSConnection,
    dn: str,
    spns: Sequence[str],
    *,
    remove: bool = False,
    clear: bool = False,
) -> None:
    if clear:
        set_attribute(conn, dn, "replace", "servicePrincipalName", [])
    elif remove:
        set_attribute(conn, dn, "delete", "servicePrincipalName", list(spns))
    else:
        set_attribute(conn, dn, "add", "servicePrincipalName", list(spns))


def reset_password(conn: ADWSConnection, dn: str, password: str) -> None:
    try:
        conn.set_password(dn, password)
        return
    except soap.ADWSError:
        # Fall back to a direct unicodePwd replace when ADCAP is refused.
        set_attribute(
            conn,
            dn,
            "replace",
            "unicodePwd",
            [encode_password(password)],
            xsi_type="xsd:base64Binary",
        )


def change_password(
    conn: ADWSConnection, dn: str, old_password: str, new_password: str
) -> None:
    conn.change_password(dn, old_password, new_password)


# ---------------------------------------------------------------------------
# RBCD
# ---------------------------------------------------------------------------


def _empty_sd() -> SR_SECURITY_DESCRIPTOR:
    sd = SR_SECURITY_DESCRIPTOR()
    sd["Revision"] = b"\x01"
    sd["Sbz1"] = b"\x00"
    sd["Control"] = 32772
    sd["OwnerSid"] = LDAP_SID()
    sd["OwnerSid"].fromCanonical("S-1-5-32-544")
    sd["GroupSid"] = b""
    sd["Sacl"] = b""
    acl = ACL()
    acl["AclRevision"] = 4
    acl["Sbz1"] = 0
    acl["Sbz2"] = 0
    acl.aces = []
    sd["Dacl"] = acl
    return sd


def _allow_ace(sid: LDAP_SID) -> ACE:
    ace = ACE()
    ace["AceType"] = ACCESS_ALLOWED_ACE.ACE_TYPE
    ace["AceFlags"] = 0
    data = ACCESS_ALLOWED_ACE()
    data["Mask"] = ACCESS_MASK()
    data["Mask"]["Mask"] = 983551
    data["Sid"] = sid.getData()
    ace["Ace"] = data
    return ace


def _object_sid(conn: ADWSConnection, dn: str) -> LDAP_SID:
    item = conn.get(dn, ["objectSid"])
    raw = item.attributes.get("objectSid") or item.attributes.get("objectsid")
    if not raw:
        raise soap.ADWSError(f"objectSid not readable on {dn}")
    return LDAP_SID(data=bytes(raw[0]))


def set_rbcd(
    conn: ADWSConnection, target_dn: str, source_dn: str, *, remove: bool = False
) -> None:
    target = conn.get(
        target_dn, ["msDS-AllowedToActOnBehalfOfOtherIdentity", "objectSid"]
    )
    raw = (
        target.attributes.get("msDS-AllowedToActOnBehalfOfOtherIdentity")
        or target.attributes.get("msds-allowedtoactonbehalfofotheridentity")
        or []
    )
    sd = SR_SECURITY_DESCRIPTOR(data=bytes(raw[0])) if raw else _empty_sd()
    source_sid = _object_sid(conn, source_dn)
    canonical = source_sid.formatCanonical()
    aces = [
        ace
        for ace in (sd["Dacl"].aces if sd["Dacl"] else [])
        if ace["Ace"]["Sid"].formatCanonical() != canonical
    ]
    if not remove:
        aces.append(_allow_ace(source_sid))
    if sd["Dacl"] is None:
        sd["Dacl"] = ACL()
        sd["Dacl"]["AclRevision"] = 4
        sd["Dacl"]["Sbz1"] = 0
        sd["Dacl"]["Sbz2"] = 0
    sd["Dacl"].aces = aces
    if remove and not aces:
        set_attribute(
            conn,
            target_dn,
            "delete",
            "msDS-AllowedToActOnBehalfOfOtherIdentity",
            [],
            xsi_type="xsd:base64Binary",
        )
        return
    value = base64.b64encode(sd.getData()).decode()
    set_attribute(
        conn,
        target_dn,
        "replace",
        "msDS-AllowedToActOnBehalfOfOtherIdentity",
        [value],
        xsi_type="xsd:base64Binary",
    )


def describe_object(item: soap.ObjectItem) -> dict[str, object]:
    attrs = item.attributes
    sid = attrs.get("objectSid") or attrs.get("objectsid")
    guid = attrs.get("objectGUID") or attrs.get("objectguid")
    uac = attrs.get("userAccountControl") or attrs.get("useraccountcontrol")
    return {
        "dn": item.dn,
        "sid": sid_to_str(bytes(sid[0])) if sid and isinstance(sid[0], bytes) else (sid[0] if sid else ""),
        "guid": guid_to_str(bytes(guid[0])) if guid and isinstance(guid[0], bytes) else (guid[0] if guid else ""),
        "sam": _first(attrs, "sAMAccountName"),
        "name": _first(attrs, "name") or _first(attrs, "cn"),
        "uac": int(uac[0]) if uac else 0,
        "spn": attrs.get("servicePrincipalName") or attrs.get("serviceprincipalname") or [],
        "description": _first(attrs, "description"),
    }


def _first(attrs: dict[str, list[object]], name: str) -> str:
    vals = attrs.get(name) or attrs.get(name.lower()) or []
    if not vals:
        return ""
    value = vals[0]
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def random_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(random.choice(alphabet) for _ in range(length))
