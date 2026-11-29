"""BloodHound collection over ADWS.

Produces BloodHound CE v6 JSON.  The collector is intentionally independent
of Soaphound's LDAP/SMB code paths: every object is read through ADWS.
"""

from __future__ import annotations

import json
import os
import re
import zipfile
from collections.abc import Sequence
from datetime import datetime, timezone

from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR
from impacket.uuid import bin_to_string as _bin_to_uuid

from . import soap
from .connection import ADWSConnection
from .display import info, now_stamp, sid_to_str, success

# Extended-right / attribute GUIDs used by BloodHound.
_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
_MEMBER_ATTR = "bf9679c0-0de6-11d0-a285-00aa003049e2"
_KEY_CREDENTIAL_LINK = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
_SPN_ATTR = "f3a64788-5306-11d1-a9c5-0000f80367c1"
_ALLOWED_TO_ACT = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
_WRITE_ACCOUNT_RESTRICTIONS = "4c164200-20c0-11d0-a768-00aa006e0529"
_GENERIC_ALL = 0x10000000
_GENERIC_WRITE = 0x40000000
_WRITE_DACL = 0x00040000
_WRITE_OWNER = 0x00080000
_WRITE_PROP = 0x00000020
_CONTROL_ACCESS = 0x00000100
_DELETE = 0x00010000
_READ_PROP = 0x00000010
_SELF = 0x00000008
_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
_GET_CHANGES_FILTERED = "89e95b76-444d-4c62-991a-0facbeda640c"
_LAPS_READ = "c7407360-20bf-11d0-a768-00aa006e0529"
_GPLINK_ATTR = "f30e3bbf-9ff0-11d1-b603-0000f80367c1"

_ATTRIBUTE_RIGHTS = {
    _MEMBER_ATTR: "AddMember",
    _KEY_CREDENTIAL_LINK: "AddKeyCredentialLink",
    _SPN_ATTR: "WriteSPN",
    _ALLOWED_TO_ACT: "AddAllowedToAct",
    _WRITE_ACCOUNT_RESTRICTIONS: "WriteAccountRestrictions",
    _FORCE_CHANGE_PASSWORD: "ForceChangePassword",
    _GPLINK_ATTR: "WriteGPLink",
}

# BloodHound CE only accepts a right on object classes where it is meaningful.
_RIGHT_CLASSES = {
    "AddMember": {"group"},
    "AddKeyCredentialLink": {"user", "computer"},
    "WriteSPN": {"user", "computer"},
    "AddAllowedToAct": {"computer"},
    "WriteAccountRestrictions": {"user", "computer"},
    "ForceChangePassword": {"user"},
    "ReadLAPSPassword": {"computer"},
    "WriteGPLink": {"domain", "organizational-unit", "container"},
}


def _right_allowed(right: str, entry_type: str) -> bool:
    classes = _RIGHT_CLASSES.get(right)
    return classes is None or entry_type in classes


def _a(item: soap.ObjectItem, name: str, default: object = "") -> object:
    vals = item.attributes.get(name)
    if vals is None:
        for key, value in item.attributes.items():
            if key.lower() == name.lower():
                vals = value
                break
    if not vals:
        return default
    return vals[0]


def _alist(item: soap.ObjectItem, name: str) -> list[object]:
    vals = item.attributes.get(name)
    if vals is None:
        for key, value in item.attributes.items():
            if key.lower() == name.lower():
                vals = value
                break
    return list(vals or [])


def _s(item: soap.ObjectItem, name: str, default: str = "") -> str:
    value = _a(item, name, default)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _int(item: soap.ObjectItem, name: str, default: int = 0) -> int:
    try:
        return int(_a(item, name, default))
    except (TypeError, ValueError):
        return default


def _bool_attr(item: soap.ObjectItem, name: str) -> bool:
    value = _a(item, name, False)
    return str(value).lower() in ("true", "1", "yes")


def _whencreated(value: object) -> int:
    """Convert LDAP generalized time to Unix seconds (BloodHound convention)."""
    text = str(value or "")
    m = re.match(r"(\d{14})(?:\.\d+)?Z", text)
    if not m:
        return 0
    try:
        dt = datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(
            tzinfo=timezone.utc
        )
        return int(dt.timestamp())
    except ValueError:
        return 0


def _filetime_to_unix(value: object, *, zero: int = 0) -> int:
    try:
        ft = int(value)
    except (TypeError, ValueError):
        return zero
    if ft <= 0:
        return zero
    return int(ft / 10_000_000 - 11_644_473_600)


def _sid(item: soap.ObjectItem) -> str:
    raw = _a(item, "objectSid", b"")
    if isinstance(raw, (bytes, bytearray)):
        return sid_to_str(bytes(raw))
    return str(raw)


def _guid(item: soap.ObjectItem) -> str:
    raw = _a(item, "objectGUID", b"")
    if isinstance(raw, (bytes, bytearray)) and len(raw) == 16:
        import uuid

        return str(uuid.UUID(bytes_le=bytes(raw))).upper()
    return str(raw)


_SE_DACL_PROTECTED = 0x1000


def _is_acl_protected(item: soap.ObjectItem) -> bool:
    """True when the object's DACL has SE_DACL_PROTECTED set."""
    raw = _a(item, "nTSecurityDescriptor", b"")
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return False
    try:
        return bool(SR_SECURITY_DESCRIPTOR(data=bytes(raw))["Control"] & _SE_DACL_PROTECTED)
    except Exception:
        return False


def _gplink_links(item: soap.ObjectItem, dn_to_id: dict[str, str]) -> list[dict[str, object]]:
    links: list[dict[str, object]] = []
    for match in re.finditer(r"LDAP://([^;]+);(\d+)", _s(item, "gPLink"), re.I):
        link_dn = match.group(1)
        target = dn_to_id.get(link_dn)
        if not target:
            link_upper = link_dn.upper()
            for dn, oid in dn_to_id.items():
                if dn.upper() == link_upper:
                    target = oid
                    break
        if target:
            links.append(
                {
                    "IsEnforced": bool(int(match.group(2)) & 0x2),
                    "GUID": target.upper(),
                }
            )
    return links


def _domain_sid_from_obj(item: soap.ObjectItem) -> str:
    raw = _a(item, "objectSid", b"")
    if isinstance(raw, (bytes, bytearray)):
        return sid_to_str(bytes(raw))
    return str(raw)


def _ace_guid(value: object) -> str:
    if isinstance(value, (bytes, bytearray)) and len(value) == 16:
        try:
            return _bin_to_uuid(bytes(value)).lower()
        except Exception:
            return ""
    text = str(value or "").strip()
    return text.lower() if _GUID_RE.match(text) else ""


_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _parse_acl(
    item: soap.ObjectItem,
    sid_to_type: dict[str, str],
    entry_type: str = "",
) -> list[dict[str, object]]:
    raw = _a(item, "nTSecurityDescriptor", b"")
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return []
    try:
        sd = SR_SECURITY_DESCRIPTOR(data=bytes(raw))
    except Exception:
        return []
    dacl = sd["Dacl"]
    if not dacl:
        return []
    aces: list[dict[str, object]] = []
    ignoresids = {"S-1-3-0", "S-1-5-18", "S-1-5-10"}

    try:
        owner = sd["OwnerSid"].formatCanonical()
        if owner and owner not in ignoresids:
            aces.append(
                {
                    "PrincipalSID": owner,
                    "PrincipalType": sid_to_type.get(owner, "Group"),
                    "RightName": "Owns",
                    "IsInherited": False,
                    "InheritanceHash": "",
                }
            )
    except Exception:
        pass

    for ace in dacl.aces:
        try:
            ace_type = int(ace["AceType"])
            ace_flags = int(ace["AceFlags"])
            if ace_type not in (0x00, 0x05):
                continue  # allow ACEs only; deny/audit ACEs are not BH grants
            if not (ace_flags & 0x10) and (ace_flags & 0x08):
                continue  # inherit-only ACE set on this object does not apply to it
            sid = ace["Ace"]["Sid"].formatCanonical()
            mask = int(ace["Ace"]["Mask"]["Mask"])
        except Exception:
            continue
        if sid in ignoresids:
            continue
        object_type = ""
        inherited_type = ""
        try:
            object_type = _ace_guid(ace["Ace"]["ObjectType"])
        except Exception:
            pass
        try:
            inherited_type = _ace_guid(ace["Ace"]["InheritedObjectType"])
        except Exception:
            pass
        is_inherited = bool(ace_flags & 0x10)

        rights: list[str] = []
        if mask & _GENERIC_ALL:
            rights.append("GenericAll")
        if mask & _GENERIC_WRITE:
            rights.append("GenericWrite")
        if mask & _WRITE_DACL:
            rights.append("WriteDacl")
        if mask & _WRITE_OWNER:
            rights.append("WriteOwner")
        if mask & _WRITE_PROP:
            if object_type:
                right = _ATTRIBUTE_RIGHTS.get(object_type)
                if right and _right_allowed(right, entry_type):
                    rights.append(right)
            elif entry_type in ("user", "group", "computer", "gpo", "organizational-unit"):
                rights.append("GenericWrite")
        if mask & _CONTROL_ACCESS:
            if object_type == _FORCE_CHANGE_PASSWORD:
                rights.append("ForceChangePassword")
            elif object_type == _GET_CHANGES:
                rights.append("GetChanges")
            elif object_type == _GET_CHANGES_ALL:
                rights.append("GetChangesAll")
            elif object_type == _GET_CHANGES_FILTERED:
                rights.append("GetChangesInFilteredSet")
            elif object_type == _LAPS_READ and entry_type == "computer":
                rights.append("ReadLAPSPassword")
            elif not object_type and entry_type in ("user", "domain"):
                rights.append("AllExtendedRights")
        if mask & _SELF and entry_type == "group" and object_type == _MEMBER_ATTR:
            rights.append("AddSelf")
        for right in dict.fromkeys(rights):
            if not _right_allowed(right, entry_type):
                continue
            aces.append(
                {
                    "PrincipalSID": sid,
                    "PrincipalType": sid_to_type.get(sid, "Group"),
                    "RightName": right,
                    "IsInherited": is_inherited,
                    "InheritanceHash": inherited_type or "",
                }
            )
    return aces


def _flatten(item: soap.ObjectItem) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, values in item.attributes.items():
        cleaned = []
        for v in values:
            if isinstance(v, bytes):
                cleaned.append(v.decode("utf-8", "replace"))
            else:
                cleaned.append(v)
        out[key] = cleaned[0] if len(cleaned) == 1 else cleaned
    return out


def _write_json(path: str, objects: Sequence[dict[str, object]], kind: str) -> None:
    payload = {
        "data": list(objects),
        "meta": {"methods": 0, "type": kind, "count": len(objects), "version": 6},
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"))
    info(f"wrote {len(objects):>6} {kind:<12} -> {path}")


def _base_props(
    item: soap.ObjectItem, domain: str, domain_sid: str
) -> dict[str, object]:
    domain = domain.upper()
    sam = _s(item, "sAMAccountName")
    classes = {str(v).lower() for v in _alist(item, "objectClass")}
    if "group" in classes:
        label = f"{sam.upper()}@{domain}"
    elif "user" in classes and "computer" not in classes:
        label = f"{sam.upper()}@{domain}"
    elif "computer" in classes:
        host = _s(item, "dNSHostName") or f"{sam.rstrip('$')}.{domain}"
        label = host.upper()
    elif "groupPolicyContainer" in classes or _s(item, "gPCFileSysPath"):
        label = f"{(_s(item, 'displayName') or _s(item, 'name')).upper()}@{domain}"
    elif "domain" in classes:
        label = domain
    else:
        label = f"{(_s(item, 'name') or _s(item, 'cn')).upper()}@{domain}"
    return {
        "name": label,
        "domain": domain,
        "domainsid": domain_sid,
        "distinguishedname": item.dn.upper(),
        "description": _s(item, "description"),
        "whencreated": _whencreated(_a(item, "whenCreated", "")),
    }


def _not_collected() -> dict[str, object]:
    return {
        "Collected": False,
        "FailureReason": "ADWS-only mode: not collected",
        "Results": [],
    }


def _delegation_targets(
    item: soap.ObjectItem,
    host_to_id: dict[str, str],
    sid_to_type: dict[str, str],
) -> list[dict[str, str]]:
    """Resolve msDS-AllowedToDelegateTo SPNs to BloodHound TypedPrincipals."""
    out: list[dict[str, str]] = []
    for spn in _alist(item, "msDS-AllowedToDelegateTo"):
        parts = str(spn).split("/")
        if len(parts) < 2:
            continue
        host = parts[1].split(":")[0].strip().upper()
        short = host.split(".")[0]
        sid = (
            host_to_id.get(host)
            or host_to_id.get(short)
            or host_to_id.get(short + "$")
        )
        if sid:
            out.append(
                {
                    "ObjectIdentifier": sid,
                    "ObjectType": sid_to_type.get(sid, "Computer"),
                }
            )
    return out


def _to_user(
    item: soap.ObjectItem,
    domain: str,
    domain_sid: str,
    sid_to_type: dict[str, str],
    host_to_id: dict[str, str] | None = None,
) -> dict[str, object]:
    uac = _int(item, "userAccountControl")
    sid = _sid(item)
    props = _base_props(item, domain, domain_sid)
    props.update(
        {
            "displayname": _s(item, "displayName"),
            "email": _s(item, "mail"),
            "title": _s(item, "title"),
            "homedirectory": _s(item, "homeDirectory"),
            "logonscript": _s(item, "scriptPath"),
            "userpassword": _s(item, "userPassword"),
            "unixpassword": _s(item, "unixUserPassword"),
            "unicodepassword": _s(item, "unicodePwd"),
            "sfupassword": _s(item, "msSFU30Password"),
            "admincount": bool(_int(item, "adminCount")),
            "useraccountcontrol": uac,
            "samaccounttype": _int(item, "sAMAccountType"),
            "sidhistory": [sid_to_str(v) if isinstance(v, bytes) else str(v) for v in _alist(item, "sIDHistory")],
            "serviceprincipalnames": [str(v) for v in _alist(item, "servicePrincipalName")],
            "primarygroupid": _int(item, "primaryGroupID"),
            "lastlogon": _filetime_to_unix(_a(item, "lastLogon")),
            "lastlogontimestamp": _filetime_to_unix(_a(item, "lastLogonTimestamp"), zero=-11644473600),
            "pwdlastset": _filetime_to_unix(_a(item, "pwdLastSet")),
            "enabled": not bool(uac & 0x2),
            "hasspn": bool(_alist(item, "servicePrincipalName")),
            "passwordnotreqd": bool(uac & 0x20),
            "dontreqpreauth": bool(uac & 0x400000),
            "pwdneverexpires": bool(uac & 0x10000),
            "sensitive": bool(uac & 0x100000),
            "trustedtoauth": bool(uac & 0x1000000),
            "unconstraineddelegation": bool(uac & 0x80000),
            "sid": sid,
            "objectid": sid,
        }
    )
    allowed = _delegation_targets(item, host_to_id or {}, sid_to_type)
    sid_history = [
        sid_to_str(v) if isinstance(v, bytes) else str(v)
        for v in _alist(item, "sIDHistory")
    ]
    return {
        "ObjectIdentifier": sid,
        "PrimaryGroupSID": f"{domain_sid}-{_int(item, 'primaryGroupID', 513)}" if domain_sid else "",
        "Properties": props,
        "Aces": _parse_acl(item, sid_to_type, "user"),
        "SPNTargets": [],
        "AllowedToDelegate": allowed,
        "HasSIDHistory": sid_history,
        "IsDeleted": _bool_attr(item, "isDeleted"),
        "IsACLProtected": _is_acl_protected(item),
    }


def _to_group(
    item: soap.ObjectItem,
    domain: str,
    domain_sid: str,
    sid_to_type: dict[str, str],
    dn_to_id: dict[str, str],
    dn_to_sid: dict[str, str],
) -> dict[str, object]:
    sid = _sid(item)
    props = _base_props(item, domain, domain_sid)
    props.update(
        {
            "admincount": bool(_int(item, "adminCount")),
            "sid": sid,
            "objectid": sid,
        }
    )
    members: list[dict[str, str]] = []
    for dn in _alist(item, "member"):
        dn = str(dn)
        oid = dn_to_id.get(dn)
        if not oid:
            fsp = re.match(r"^CN=([^,]+),CN=ForeignSecurityPrincipals", dn, re.I)
            if fsp:
                oid = fsp.group(1)
        if not oid:
            continue
        kind = sid_to_type.get(oid, "Group")
        members.append({"ObjectIdentifier": oid, "ObjectType": kind})
    return {
        "ObjectIdentifier": sid,
        "Properties": props,
        "Members": members,
        "Aces": _parse_acl(item, sid_to_type, "group"),
        "IsDeleted": _bool_attr(item, "isDeleted"),
        "IsACLProtected": _is_acl_protected(item),
    }


def _to_computer(
    item: soap.ObjectItem,
    domain: str,
    domain_sid: str,
    sid_to_type: dict[str, str],
    host_to_id: dict[str, str] | None = None,
) -> dict[str, object]:
    sid = _sid(item)
    props = _base_props(item, domain, domain_sid)
    props.update(
        {
            "operatingsystem": _s(item, "operatingSystem"),
            "operatingsystemversion": _s(item, "operatingSystemVersion"),
            "serviceprincipalnames": [str(v) for v in _alist(item, "servicePrincipalName")],
            "enabled": not bool(_int(item, "userAccountControl") & 0x2),
            "hasspn": bool(_alist(item, "servicePrincipalName")),
            "haslaps": bool(
                _a(item, "ms-Mcs-AdmPwdExpirationTime", b"")
                or _a(item, "msLAPS-PasswordExpirationTime", b"")
                or _a(item, "msLAPS-Password", b"")
            ),
            "haslapsenabled": bool(
                _a(item, "ms-Mcs-AdmPwdExpirationTime", b"")
                or _a(item, "msLAPS-PasswordExpirationTime", b"")
                or _a(item, "msLAPS-Password", b"")
            ),
            "pwdlastset": _filetime_to_unix(_a(item, "pwdLastSet")),
            "sidhistory": [sid_to_str(v) if isinstance(v, bytes) else str(v) for v in _alist(item, "sIDHistory")],
            "trustedtoauth": bool(_int(item, "userAccountControl") & 0x1000000),
            "unconstraineddelegation": bool(_int(item, "userAccountControl") & 0x80000),
            "lastlogon": _filetime_to_unix(_a(item, "lastLogon")),
            "lastlogontimestamp": _filetime_to_unix(_a(item, "lastLogonTimestamp"), zero=-1),
            "sid": sid,
            "objectid": sid,
        }
    )
    allowed_to_act: list[dict[str, str]] = []
    raw = _a(item, "msDS-AllowedToActOnBehalfOfOtherIdentity", b"")
    if isinstance(raw, (bytes, bytearray)) and raw:
        try:
            sd = SR_SECURITY_DESCRIPTOR(data=bytes(raw))
            for ace in sd["Dacl"].aces if sd["Dacl"] else []:
                sid_str = ace["Ace"]["Sid"].formatCanonical()
                allowed_to_act.append(
                    {
                        "ObjectIdentifier": sid_str,
                        "ObjectType": sid_to_type.get(sid_str, "Group"),
                    }
                )
        except Exception:
            pass
    return {
        "ObjectIdentifier": sid,
        "Properties": props,
        "AllowedToDelegate": _delegation_targets(item, host_to_id or {}, sid_to_type),
        "AllowedToAct": allowed_to_act,
        "PrimaryGroupSID": (
            f"{domain_sid}-{_int(item, 'primaryGroupID', 515)}" if domain_sid else ""
        ),
        "Sessions": _not_collected(),
        "PrivilegedSessions": _not_collected(),
        "RegistrySessions": _not_collected(),
        "LocalGroups": [],
        "UserRights": [],
        "DumpSMSAPassword": [],
        "Aces": _parse_acl(item, sid_to_type, "computer"),
        "IsDeleted": _bool_attr(item, "isDeleted"),
        "IsACLProtected": _is_acl_protected(item),
    }


def _parent_dn(dn: str) -> str:
    escaped = False
    for idx, char in enumerate(dn):
        if char == "\\" and not escaped:
            escaped = True
            continue
        if char == "," and not escaped:
            return dn[idx + 1 :]
        escaped = False
    return ""


def _contained_by(
    dn: str, dn_to_id: dict[str, str], dn_to_kind: dict[str, str]
) -> dict[str, str] | None:
    parent = _parent_dn(dn)
    if not parent:
        return None
    oid = dn_to_id.get(parent)
    if not oid:
        for candidate, value in dn_to_id.items():
            if candidate.upper() == parent.upper():
                oid = value
                break
    if not oid:
        return None
    return {"ObjectIdentifier": oid, "ObjectType": dn_to_kind.get(parent, "Container")}


def _child_objects(
    dn: str, dn_to_id: dict[str, str], dn_to_kind: dict[str, str]
) -> list[dict[str, str]]:
    children: list[dict[str, str]] = []
    base = (dn or "").upper()
    base_depth = base.count(",")
    for child_dn, oid in dn_to_id.items():
        upper = child_dn.upper()
        if upper.endswith("," + base) and upper.count(",") == base_depth + 1:
            children.append(
                {"ObjectIdentifier": oid, "ObjectType": dn_to_kind.get(child_dn, "Container")}
            )
    return children


def _to_ou_like(
    item: soap.ObjectItem,
    domain: str,
    domain_sid: str,
    sid_to_type: dict[str, str],
    dn_to_id: dict[str, str],
    kind: str,
    dn_to_kind: dict[str, str] | None = None,
) -> dict[str, object]:
    oid = _sid(item) or _guid(item)
    props = _base_props(item, domain, domain_sid)
    props.update({"objectid": oid})
    links = _gplink_links(item, dn_to_id)
    entry_type = "organizational-unit" if kind.upper() == "OU" else "container"
    obj = {
        "ObjectIdentifier": oid,
        "Properties": props,
        "Aces": _parse_acl(item, sid_to_type, entry_type),
        "IsDeleted": _bool_attr(item, "isDeleted"),
        "IsACLProtected": _is_acl_protected(item),
    }
    obj["Links"] = links
    obj["ChildObjects"] = _child_objects(item.dn, dn_to_id, dn_to_kind or {})
    return obj


def _to_gpo(
    item: soap.ObjectItem,
    domain: str,
    domain_sid: str,
    sid_to_type: dict[str, str],
) -> dict[str, object]:
    oid = _guid(item)
    props = _base_props(item, domain, domain_sid)
    gpcpath = _s(item, "gPCFileSysPath")
    if gpcpath:
        gpcpath = gpcpath.upper()
        if gpcpath.startswith("\\\\"):
            left, right = gpcpath[2:].split("\\", 1)
            gpcpath = f"\\\\{domain.upper()}\\{right}"
    props.update(
        {
            "gpcpath": gpcpath or None,
            "highvalue": False,
            "isenabled": (int(_s(item, "flags") or 0) != 3),
            "objectid": oid,
        }
    )
    return {
        "ObjectIdentifier": oid,
        "Properties": props,
        "Aces": _parse_acl(item, sid_to_type, "gpo"),
        "Links": [],
        "IsDeleted": _bool_attr(item, "isDeleted"),
        "IsACLProtected": _is_acl_protected(item),
    }


def _to_domain(
    item: soap.ObjectItem,
    domain: str,
    domain_sid: str,
    sid_to_type: dict[str, str],
    dn_to_id: dict[str, str],
    trusts: Sequence[dict[str, object]] = (),
    dn_to_kind: dict[str, str] | None = None,
) -> dict[str, object]:
    oid = _guid(item)
    props = _base_props(item, domain, domain_sid)
    props.update(
        {
            "functionallevel": _FUNCTIONAL_LEVELS.get(
                _int(item, "msDS-Behavior-Version"), _s(item, "msDS-Behavior-Version")
            ),
            "objectid": domain_sid,
        }
    )
    links = _gplink_links(item, dn_to_id)
    return {
        "ObjectIdentifier": domain_sid,
        "Properties": props,
        "Aces": _parse_acl(item, sid_to_type, "domain"),
        "ChildObjects": _child_objects(item.dn, dn_to_id, dn_to_kind or {}),
        "Links": links,
        "Trusts": list(trusts),
        "IsDeleted": False,
        "IsACLProtected": _is_acl_protected(item),
    }


_FUNCTIONAL_LEVELS = {
    0: "2000", 1: "2003", 2: "2003", 3: "2008", 4: "2008 R2",
    5: "2012", 6: "2012 R2", 7: "2016", 8: "2025",
}

_TRUST_DIRECTIONS = {0: "Disabled", 1: "Inbound", 2: "Outbound", 3: "Bidirectional"}


def _dns_relation(domain: str, partner: str) -> str:
    left = [p for p in str(domain).lower().strip(".").split(".") if p]
    right = [p for p in str(partner).lower().strip(".").split(".") if p]
    if left == right:
        return "same"
    if left[-len(right):] == right:
        return "parent-child"
    if right[-len(left):] == left:
        return "parent-child"
    for i in range(min(len(left), len(right)), 1, -1):
        if left[-i:] == right[-i:]:
            return "shortcut"
    return "unrelated"


def _trust_to_bh(item: soap.ObjectItem, domain: str = "") -> dict[str, object]:
    """Convert a trustedDomain object into BloodHound's domain Trust shape."""
    flags = _int(item, "trustAttributes")
    trust_type_id = _int(item, "trustType")
    quarantined = bool(flags & 0x00000004)
    within_forest = bool(flags & 0x00000020)
    forest_transitive = bool(flags & 0x00000008)
    treat_as_external = bool(flags & 0x00000040)
    cross_org = bool(flags & 0x00000010)
    if trust_type_id == 3:
        trust_type, transitive, sid_filtering = "MIT", True, quarantined
    elif trust_type_id == 4:
        trust_type, transitive, sid_filtering = "DCE", True, quarantined
    elif trust_type_id == 1:
        trust_type = "DOWNLEVEL"
        transitive = not bool(flags & 0x00000001)
        sid_filtering = quarantined
    elif within_forest:
        relation = _dns_relation(domain, _s(item, "trustPartner"))
        trust_type = {
            "parent-child": "ParentChild",
            "shortcut": "Shortcut",
            "same": "ParentChild",
        }.get(relation, "TreeRoot")
        transitive, sid_filtering = True, quarantined
    elif forest_transitive:
        trust_type, transitive, sid_filtering = "Forest", True, not treat_as_external
    elif treat_as_external or cross_org:
        trust_type, transitive, sid_filtering = "External", False, True
    else:
        trust_type = "Unknown"
        transitive = not bool(flags & 0x00000001)
        sid_filtering = quarantined
    sid = _a(item, "securityIdentifier", b"")
    if isinstance(sid, (bytes, bytearray)):
        target_sid = sid_to_str(bytes(sid))
    else:
        target_sid = str(sid or "")
    name = _s(item, "trustPartner") or _s(item, "flatName") or _s(item, "name")
    return {
        "TargetDomainName": name.upper(),
        "TargetDomainSid": target_sid,
        "IsTransitive": transitive,
        "TrustDirection": _TRUST_DIRECTIONS.get(_int(item, "trustDirection"), "Disabled"),
        "TrustType": trust_type,
        "SidFilteringEnabled": sid_filtering,
    }


TRUST_ATTRS = [
    "distinguishedName", "trustPartner", "flatName", "name", "securityIdentifier",
    "trustDirection", "trustType", "trustAttributes", "whenCreated",
]


USER_ATTRS = [
    "distinguishedName", "objectClass", "objectSid", "objectGUID", "sAMAccountName", "name",
    "userAccountControl", "primaryGroupID", "sAMAccountType", "servicePrincipalName",
    "displayName", "description", "mail", "title", "homeDirectory", "scriptPath",
    "userPassword", "unixUserPassword", "unicodePwd", "msSFU30Password", "adminCount",
    "msDS-AllowedToDelegateTo", "sIDHistory", "whenCreated", "lastLogon",
    "lastLogonTimestamp", "pwdLastSet", "isDeleted", "nTSecurityDescriptor",
]
COMPUTER_ATTRS = [
    "distinguishedName", "objectClass", "objectSid", "objectGUID", "sAMAccountName", "name",
    "userAccountControl", "primaryGroupID", "operatingSystem", "operatingSystemVersion",
    "servicePrincipalName", "description", "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "msLAPS-Password",
    "whenCreated", "lastLogon", "lastLogonTimestamp", "pwdLastSet", "sIDHistory",
    "isDeleted", "nTSecurityDescriptor",
]
GROUP_ATTRS = [
    "distinguishedName", "objectClass", "objectSid", "objectGUID", "sAMAccountName", "name",
    "description", "adminCount", "member", "whenCreated", "isDeleted",
    "nTSecurityDescriptor",
]
OU_ATTRS = [
    "distinguishedName", "objectClass", "objectGUID", "objectSid", "name", "description", "gPLink",
    "whenCreated", "isDeleted", "nTSecurityDescriptor",
]
GPO_ATTRS = [
    "distinguishedName", "objectClass", "objectGUID", "displayName", "name", "description",
    "gPCFileSysPath", "flags", "gPCMachineExtensionNames", "gPCUserExtensionNames",
    "gPCWQLFilter", "whenCreated", "isDeleted", "nTSecurityDescriptor",
]


_ATTR_CACHE: dict[tuple[str, tuple[str, ...]], list[str]] = {}


def _valid_attrs(
    conn: ADWSConnection,
    ldap_filter: str,
    attrs: Sequence[str],
    base_dn: str,
) -> list[str]:
    """Drop attributes the target schema does not accept for this filter.

    ADWS rejects the whole enumeration with ``InvalidProperty`` if a
    SelectionProperty is unknown to the schema.  Schema differences are
    common (msSFU30Password, LAPS v1/v2, gMSA attributes), so bisect once and
    cache the usable set per class/filter.
    """
    key = (ldap_filter, tuple(attrs))
    cached = _ATTR_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        conn.query(ldap_filter, list(attrs), base_dn=base_dn, limit=1)
    except soap.ADWSInvalidPropertyError:
        if len(attrs) == 1:
            _ATTR_CACHE[key] = []
            return []
        mid = len(attrs) // 2
        good = _valid_attrs(conn, ldap_filter, attrs[:mid], base_dn) + _valid_attrs(
            conn, ldap_filter, attrs[mid:], base_dn
        )
        _ATTR_CACHE[key] = good
        return good
    _ATTR_CACHE[key] = list(attrs)
    return list(attrs)


def _query(
    conn: ADWSConnection,
    ldap_filter: str,
    attrs: Sequence[str],
    *,
    base_dn: str | None = None,
    limit: int = 0,
) -> list[soap.ObjectItem]:
    base = base_dn or conn.base_dn
    usable = _valid_attrs(conn, ldap_filter, attrs, base)
    return conn.query(ldap_filter, usable, base_dn=base, limit=limit)


def collect(
    conn: ADWSConnection,
    output_dir: str,
    *,
    collection: str = "Default",
    zip_output: bool = False,
    prefix: str | None = None,
    include_acl: bool = True,
) -> dict[str, int]:
    os.makedirs(output_dir, exist_ok=True)
    prefix = prefix or now_stamp()
    conn.refresh_naming_contexts()
    info(f"collection method: {collection} (pure ADWS)")

    domain_items = _query(conn, "(objectClass=domain)", ["*"], base_dn=conn.base_dn, limit=2)
    if not domain_items:
        raise soap.ADWSError("could not read the domain object")
    domain_obj = domain_items[0]
    domain_sid = _domain_sid_from_obj(domain_obj)

    info("resolving object identifiers")
    id_items = _query(
        conn,
        "(|(objectClass=user)(objectClass=group)(objectClass=computer)(objectClass=organizationalUnit)(objectClass=container)(objectClass=groupPolicyContainer)(objectClass=builtinDomain))",
        [
            "distinguishedName", "objectSid", "objectGUID", "objectClass",
            "sAMAccountName", "dNSHostName", "servicePrincipalName",
        ],
        base_dn=conn.base_dn,
    )
    dn_to_id: dict[str, str] = {}
    dn_to_sid: dict[str, str] = {}
    dn_to_kind: dict[str, str] = {}
    sid_to_type: dict[str, str] = {}
    host_to_id: dict[str, str] = {}
    for obj in id_items:
        dn = obj.dn or _s(obj, "distinguishedName")
        sid = _sid(obj)
        guid = _guid(obj)
        classes = [str(v).lower() for v in _alist(obj, "objectClass")]
        if "user" in classes and "computer" not in classes:
            kind = "User"
        elif "computer" in classes:
            kind = "Computer"
        elif "group" in classes:
            kind = "Group"
        elif "organizationalunit" in classes:
            kind = "OU"
        elif "groupPolicyContainer".lower() in classes:
            kind = "GPO"
        else:
            kind = "Container"
        oid = sid or guid
        if dn and oid:
            dn_to_id[dn] = oid
            dn_to_kind[dn] = kind
        if sid:
            dn_to_sid[dn] = sid
            sid_to_type[sid] = kind
        if oid:
            for value in (
                _s(obj, "dNSHostName"),
                _s(obj, "sAMAccountName"),
            ):
                value = value.upper()
                if not value:
                    continue
                host_to_id[value] = oid
                if value.startswith("CN="):
                    continue
                host_to_id[value.split(".")[0]] = oid
                if value.endswith("$"):
                    host_to_id[value.rstrip("$")] = oid

    domain_dn = domain_obj.dn
    if domain_dn:
        dn_to_id[domain_dn] = domain_sid
        dn_to_kind[domain_dn] = "Domain"

    info("collecting domain trusts")
    trusts = [
        _trust_to_bh(t, getattr(conn, "domain_fqdn", ""))
        for t in _query(
            conn,
            "(objectClass=trustedDomain)", TRUST_ATTRS,
            base_dn=f"CN=System,{conn.base_dn}",
        )
    ]

    info("collecting domain object")
    domain_name = getattr(conn, "domain_fqdn", "") or conn.domain
    domains = [
        _to_domain(domain_obj, domain_name, domain_sid, sid_to_type, dn_to_id, trusts, dn_to_kind)
    ]

    info("collecting OUs")
    ous = [
        _to_ou_like(o, domain_name, domain_sid, sid_to_type, dn_to_id, "OU", dn_to_kind)
        for o in _query(
            conn, "(objectClass=organizationalUnit)", OU_ATTRS, base_dn=conn.base_dn
        )
    ]

    info("collecting containers")
    containers = [
        _to_ou_like(o, domain_name, domain_sid, sid_to_type, dn_to_id, "Container", dn_to_kind)
        for o in _query(
            conn,
            "(&(objectClass=container)(!(objectClass=groupPolicyContainer)))",
            OU_ATTRS,
            base_dn=conn.base_dn,
        )
    ]

    builtin = [
        _to_ou_like(o, domain_name, domain_sid, sid_to_type, dn_to_id, "Container", dn_to_kind)
        for o in _query(conn, "(objectClass=builtinDomain)", OU_ATTRS, base_dn=conn.base_dn)
    ]
    containers.extend(builtin)

    info("collecting GPOs")
    gpos = [
        _to_gpo(o, domain_name, domain_sid, sid_to_type)
        for o in _query(
            conn, "(objectClass=groupPolicyContainer)", GPO_ATTRS, base_dn=conn.base_dn
        )
    ]

    info("collecting groups")
    groups = [
        _to_group(o, domain_name, domain_sid, sid_to_type, dn_to_id, dn_to_sid)
        for o in _query(conn, "(objectClass=group)", GROUP_ATTRS, base_dn=conn.base_dn)
    ]

    info("collecting users")
    users = [
        _to_user(o, domain_name, domain_sid, sid_to_type, host_to_id)
        for o in _query(
            conn,
            "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer)))",
            USER_ATTRS,
            base_dn=conn.base_dn,
        )
    ]

    info("collecting computers")
    computers = [
        _to_computer(o, domain_name, domain_sid, sid_to_type, host_to_id)
        for o in _query(
            conn, "(objectClass=computer)", COMPUTER_ATTRS, base_dn=conn.base_dn
        )
    ]

    counts: dict[str, int] = {}
    files = [
        ("domains", domains),
        ("ous", ous),
        ("containers", containers),
        ("gpos", gpos),
        ("groups", groups),
        ("users", users),
        ("computers", computers),
    ]
    for _kind, objects in files:
        for obj in objects:
            contained = _contained_by(obj.get("Properties", {}).get("distinguishedname", ""), dn_to_id, dn_to_kind)
            if contained and "ContainedBy" not in obj:
                obj["ContainedBy"] = contained
    if not include_acl:
        for _kind, objects in files:
            for obj in objects:
                obj.pop("Aces", None)
    written = []
    for kind, objects in files:
        path = os.path.join(output_dir, f"{prefix}_{kind}.json")
        _write_json(path, objects, kind)
        written.append(path)
        counts[kind] = len(objects)

    if zip_output:
        zip_path = os.path.join(output_dir, f"{prefix}bloodhound.zip")
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for path in written:
                zf.write(path, os.path.basename(path))
        success(f"zipped {len(written)} files -> {zip_path}")
        counts["zip"] = 1
    return counts
