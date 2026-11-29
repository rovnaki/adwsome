"""ADCS certificate-template and domain-trust enumeration over ADWS."""

from __future__ import annotations

from . import soap
from .connection import ADWSConnection
from .display import info

CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
ANY_PURPOSE = "2.5.29.37.0"
CERT_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
PKINIT_CLIENT_AUTH = "1.3.6.1.5.2.3.4"
SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"

TEMPLATE_ATTRS = [
    "cn", "displayName", "description", "distinguishedName", "objectGUID",
    "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature",
    "msPKI-Certificate-Application-Policy", "pKIExtendedKeyUsage",
    "msPKI-Template-Schema-Version", "pKIMaxIssuingDepth", "flags",
    "nTSecurityDescriptor", "msPKI-RA-Application-Policies",
]

CA_ATTRS = [
    "cn", "dNSHostName", "distinguishedName", "cACertificate",
    "objectGUID", "msPKI-Enrollment-Servers",
]

TRUST_ATTRS = [
    "name", "trustPartner", "trustDirection", "trustType", "trustAttributes",
    "flatName", "whenCreated", "distinguishedName", "securityIdentifier",
]


def _s(item: soap.ObjectItem, name: str) -> str:
    vals = item.attributes.get(name) or item.attributes.get(name.lower()) or []
    if not vals:
        return ""
    value = vals[0]
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _ints(item: soap.ObjectItem, name: str) -> list[int]:
    vals = item.attributes.get(name) or item.attributes.get(name.lower()) or []
    out = []
    for v in vals:
        try:
            out.append(int(v))
        except (TypeError, ValueError):
            continue
    return out


def _ekus(item: soap.ObjectItem) -> list[str]:
    vals = (
        item.attributes.get("pKIExtendedKeyUsage")
        or item.attributes.get("pkixextendedkeyusage")
        or item.attributes.get("msPKI-Certificate-Application-Policy")
        or []
    )
    return [str(v) for v in vals]


def _escape_dn(dn: str) -> str:
    return dn.replace("\\", "\\\\").replace("(", "\\28").replace(")", "\\29")


def find_templates(conn: ADWSConnection) -> list[dict[str, object]]:
    base = f"CN=Certificate Templates,CN=Public Key Services,CN=Services,{conn.configuration_dn}"
    items = conn.query("(objectClass=pKICertificateTemplate)", TEMPLATE_ATTRS, base_dn=base)
    rows: list[dict[str, object]] = []
    for item in items:
        name_flag = (_ints(item, "msPKI-Certificate-Name-Flag") or [0])[0]
        enroll_flag = (_ints(item, "msPKI-Enrollment-Flag") or [0])[0]
        ra_sigs = (_ints(item, "msPKI-RA-Signature") or [0])[0]
        ekus = _ekus(item)
        san = bool(name_flag & 0x1)
        client_auth = (
            CLIENT_AUTH in ekus
            or PKINIT_CLIENT_AUTH in ekus
            or SMART_CARD_LOGON in ekus
            or ANY_PURPOSE in ekus
            or not ekus
        )
        manager_approval = bool(enroll_flag & 0x2)
        esc = []
        if san and client_auth and not manager_approval and ra_sigs == 0:
            esc.append("ESC1")
        if ANY_PURPOSE in ekus and not manager_approval:
            esc.append("ESC2")
        if CERT_REQUEST_AGENT in ekus and not manager_approval:
            esc.append("ESC3")
        rows.append(
            {
                "name": _s(item, "cn"),
                "displayName": _s(item, "displayName"),
                "schema": (_ints(item, "msPKI-Template-Schema-Version") or [0])[0],
                "enrollee_supplies_subject": san,
                "manager_approval": manager_approval,
                "ra_signatures": ra_sigs,
                "ekus": ekus,
                "client_auth": client_auth,
                "vulnerabilities": ", ".join(esc),
                "dn": item.dn,
            }
        )
    return rows


def find_cas(conn: ADWSConnection) -> list[dict[str, object]]:
    base = f"CN=Enrollment Services,CN=Public Key Services,CN=Services,{conn.configuration_dn}"
    items = conn.query("(objectClass=pKIEnrollmentService)", CA_ATTRS, base_dn=base)
    return [
        {
            "name": _s(item, "cn"),
            "dns": _s(item, "dNSHostName"),
            "dn": item.dn,
            "has_certificate": bool(item.attributes.get("cACertificate")),
        }
        for item in items
    ]


def cert_find(conn: ADWSConnection) -> dict[str, object]:
    conn.refresh_naming_contexts()
    info("querying certificate templates")
    templates = find_templates(conn)
    info("querying enterprise CAs")
    cas = find_cas(conn)
    return {"templates": templates, "cas": cas}


def trust_audit(conn: ADWSConnection) -> list[dict[str, object]]:
    base = f"CN=System,{conn.base_dn}"
    items = conn.query("(objectClass=trustedDomain)", TRUST_ATTRS, base_dn=base)
    rows = []
    for item in items:
        direction = (_ints(item, "trustDirection") or [0])[0]
        attributes = (_ints(item, "trustAttributes") or [0])[0]
        direction_name = {1: "Inbound", 2: "Outbound", 3: "Bidirectional"}.get(
            direction, str(direction)
        )
        risks = []
        if direction & 1:
            risks.append("inbound")
        if attributes & 0x4:
            risks.append("quarantined")
        if attributes & 0x8:
            risks.append("forest-transitive")
        if attributes & 0x40:
            risks.append("treat-as-external")
        if attributes & 0x80:
            risks.append("rc4")
        if not attributes & 0x4:
            risks.append("no-sel-quarantine")
        rows.append(
            {
                "name": _s(item, "name"),
                "partner": _s(item, "trustPartner"),
                "direction": direction_name,
                "type": (_ints(item, "trustType") or [0])[0],
                "attributes": attributes,
                "flat_name": _s(item, "flatName"),
                "risk": ", ".join(risks),
                "dn": item.dn,
            }
        )
    return rows
