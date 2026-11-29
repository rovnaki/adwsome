"""AD-integrated DNS record manipulation (MS-DNSP) over ADWS.

Only the record types that can be encoded unambiguously are exposed here.
The implementation writes the standard 24-byte DNS_RECORD header followed by
the RDATA into the ``dnsRecord`` attribute of a ``dnsNode`` object.
"""

from __future__ import annotations

import base64
import ipaddress
import socket
import struct
from datetime import datetime, timezone

from . import soap
from .connection import ADWSConnection

RECORD_A = 1
RECORD_AAAA = 28
RECORD_TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO",
    14: "MINFO", 15: "MX", 16: "TXT", 17: "RP", 18: "AFSDB", 24: "SIG",
    25: "KEY", 28: "AAAA", 29: "LOC", 33: "SRV", 35: "NAPTR", 36: "KX",
    37: "CERT", 39: "DNAME", 43: "DS", 46: "RRSIG", 47: "NSEC",
    48: "DNSKEY", 49: "DHCID", 50: "NSEC3", 51: "NSEC3PARAM",
    52: "TLSA", 53: "SMIMEA", 55: "HIP", 59: "CDS", 60: "CDNSKEY",
    61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD", 64: "SVCB", 65: "HTTPS",
}
TYPE_BY_NAME = {"A": RECORD_A, "AAAA": RECORD_AAAA}

_DNS_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _zone_root(conn: ADWSConnection, forest: bool = False) -> str:
    part = "ForestDnsZones" if forest else "DomainDnsZones"
    return f"CN=MicrosoftDNS,DC={part},{conn.base_dn}"


def _find_zone(conn: ADWSConnection, zone: str) -> str:
    for forest in (False, True):
        base = _zone_root(conn, forest)
        try:
            items = conn.query(
                f"(&(objectClass=dnsZone)(name={_ldap_escape(zone)}))",
                ["distinguishedName", "name"],
                base_dn=base,
                limit=1,
            )
        except soap.ADWSError:
            continue
        if items:
            return items[0].dn
    raise soap.ADWSError(f"DNS zone {zone!r} not found in AD-integrated DNS")


def _ldap_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\28").replace(")", "\\29").replace("*", "\\2a")


def _record(
    rtype: int,
    rdata: bytes,
    *,
    ttl: int = 180,
    rank: int = 0xF0,
    serial: int = 1,
    timestamp: int = 0,
) -> bytes:
    # MS-DNSP DNS_RECORD: 2+2+1+1+2+4+4+4+4 bytes.  TtlSeconds is big-endian,
    # every other scalar is little-endian.
    header = struct.pack("<HHBBHI", len(rdata), rtype, 5, rank, 0, serial)
    header += struct.pack(">I", ttl & 0xFFFFFFFF)
    header += struct.pack("<II", 0, timestamp & 0xFFFFFFFF)
    return header + rdata


def _rdata_ip(value: str, rtype: int) -> bytes:
    if rtype == RECORD_A:
        return socket.inet_aton(value)
    if rtype == RECORD_AAAA:
        return ipaddress.IPv6Address(value).packed
    raise ValueError("unsupported record type")


def _relative_name(fqdn: str, zone: str) -> tuple[str, str]:
    fqdn = fqdn.rstrip(".").lower()
    zone = zone.rstrip(".").lower()
    if fqdn == zone:
        return "@", fqdn
    if fqdn.endswith("." + zone):
        return fqdn[: -(len(zone) + 1)], fqdn
    return fqdn, fqdn


def _node_dn(zone_dn: str, relative: str) -> str:
    return f"DC={relative},{zone_dn}"


def _get_records(conn: ADWSConnection, node_dn: str) -> list[bytes]:
    try:
        item = conn.get(node_dn, ["dnsRecord"])
    except soap.ADWSError:
        return []
    vals = item.attributes.get("dnsRecord") or item.attributes.get("dnsrecord") or []
    return [bytes(v) for v in vals if isinstance(v, (bytes, bytearray))]


def _with_state(raw: bytes, *, ttl: int, timestamp: int) -> bytes:
    """Return a copy of *raw* with only TTL/timestamp changed, keeping RDATA."""
    if len(raw) < 24:
        raise ValueError("dnsRecord is shorter than its 24-byte header")
    out = bytearray(raw)
    struct.pack_into(">I", out, 12, ttl & 0xFFFFFFFF)
    struct.pack_into("<I", out, 20, timestamp & 0xFFFFFFFF)
    return bytes(out)


def _record_ip(raw: bytes) -> str:
    if len(raw) < 24:
        return ""
    rtype = struct.unpack_from("<H", raw, 2)[0]
    rdata = raw[24:]
    try:
        if rtype == RECORD_A and len(rdata) >= 4:
            return socket.inet_ntoa(rdata[:4])
        if rtype == RECORD_AAAA and len(rdata) >= 16:
            return str(ipaddress.IPv6Address(rdata[:16]))
    except Exception:
        return ""
    return ""


def _record_meta(raw: bytes) -> dict[str, object]:
    if len(raw) < 24:
        return {}
    _length, rtype, _version, rank, _flags, _serial = struct.unpack_from("<HHBBHI", raw, 0)
    ttl = struct.unpack_from(">I", raw, 12)[0]
    timestamp = struct.unpack_from("<I", raw, 20)[0]
    return {
        "type": RECORD_TYPE_NAMES.get(rtype, str(rtype)),
        "ttl": ttl,
        "rank": rank,
        "timestamp": timestamp,
        "ip": _record_ip(raw),
    }


def list_records(conn: ADWSConnection, zone: str) -> list[dict[str, object]]:
    zone_dn = _find_zone(conn, zone)
    items = conn.query("(objectClass=dnsNode)", ["name", "dnsRecord", "distinguishedName"], base_dn=zone_dn)
    rows = []
    for item in items:
        vals = item.attributes.get("dnsRecord") or item.attributes.get("dnsrecord") or []
        for raw in vals:
            if not isinstance(raw, (bytes, bytearray)):
                continue
            meta = _record_meta(bytes(raw))
            meta["name"] = item.dn.split(",")[0].split("=", 1)[-1]
            meta["dn"] = item.dn
            rows.append(meta)
    return rows


def add_record(
    conn: ADWSConnection,
    zone: str,
    name: str,
    ip: str,
    *,
    ttl: int = 180,
    allow_multiple: bool = False,
) -> str:
    zone_dn = _find_zone(conn, zone)
    relative, fqdn = _relative_name(name, zone)
    node_dn = _node_dn(zone_dn, relative)
    rdata = _rdata_ip(ip, RECORD_A if ":" not in ip else RECORD_AAAA)
    rtype = RECORD_A if ":" not in ip else RECORD_AAAA
    raw = _record(rtype, rdata, ttl=ttl)
    existing = _get_records(conn, node_dn)
    if existing and not allow_multiple:
        # Replace the same address if present, otherwise append.
        same = [r for r in existing if _record_ip(r) == ip]
        for r in same:
            conn.put(node_dn, "delete", "dnsRecord", [base64.b64encode(r).decode()], "xsd:base64Binary")
        existing = [r for r in existing if _record_ip(r) != ip]
    value = base64.b64encode(raw).decode()
    if existing or _node_exists(conn, node_dn):
        conn.put(node_dn, "add", "dnsRecord", [value], "xsd:base64Binary")
    else:
        conn.create(
            zone_dn,
            f"DC={relative}",
            [
                ("objectClass", "xsd:string", ["dnsNode"]),
                ("dc", "xsd:string", [relative]),
                ("dnsRecord", "xsd:base64Binary", [value]),
            ],
        )
    return f"{fqdn} {RECORD_TYPE_NAMES[rtype]} {ip}"


def _node_exists(conn: ADWSConnection, node_dn: str) -> bool:
    try:
        conn.get(node_dn, ["distinguishedName"])
        return True
    except soap.ADWSError:
        return False


def remove_record(
    conn: ADWSConnection, zone: str, name: str, ip: str | None = None, *, delete_node: bool = False
) -> int:
    zone_dn = _find_zone(conn, zone)
    relative, fqdn = _relative_name(name, zone)
    node_dn = _node_dn(zone_dn, relative)
    if delete_node:
        conn.delete(node_dn)
        return 1
    records = _get_records(conn, node_dn)
    removed = 0
    for raw in records:
        if ip and _record_ip(raw) != ip:
            continue
        conn.put(
            node_dn,
            "delete",
            "dnsRecord",
            [base64.b64encode(raw).decode()],
            "xsd:base64Binary",
        )
        removed += 1
    return removed


def modify_record(
    conn: ADWSConnection, zone: str, name: str, old_ip: str, new_ip: str, *, ttl: int = 180
) -> None:
    remove_record(conn, zone, name, old_ip)
    add_record(conn, zone, name, new_ip, ttl=ttl)


def _replace_record(conn: ADWSConnection, node_dn: str, old: bytes, new: bytes) -> None:
    conn.put(
        node_dn,
        "delete",
        "dnsRecord",
        [base64.b64encode(old).decode()],
        "xsd:base64Binary",
    )
    conn.put(
        node_dn,
        "add",
        "dnsRecord",
        [base64.b64encode(new).decode()],
        "xsd:base64Binary",
    )


def tombstone_record(conn: ADWSConnection, zone: str, name: str) -> int:
    """Mark records stale without destroying their type or RDATA."""
    zone_dn = _find_zone(conn, zone)
    relative, _ = _relative_name(name, zone)
    node_dn = _node_dn(zone_dn, relative)
    records = _get_records(conn, node_dn)
    for raw in records:
        new = _with_state(raw, ttl=0, timestamp=0)
        _replace_record(conn, node_dn, raw, new)
    return len(records)


def resurrect_record(conn: ADWSConnection, zone: str, name: str) -> int:
    """Restore a tombstoned record's TTL and timestamp, preserving RDATA."""
    zone_dn = _find_zone(conn, zone)
    relative, _ = _relative_name(name, zone)
    node_dn = _node_dn(zone_dn, relative)
    records = _get_records(conn, node_dn)
    now_hours = int((datetime.now(timezone.utc) - _DNS_EPOCH).total_seconds() // 3600)
    for raw in records:
        meta = _record_meta(raw)
        ttl = int(meta.get("ttl", 0)) or 180
        new = _with_state(raw, ttl=ttl, timestamp=now_hours)
        _replace_record(conn, node_dn, raw, new)
    return len(records)
