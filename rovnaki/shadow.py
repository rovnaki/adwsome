"""Shadow Credentials (msDS-KeyCredentialLink) operations."""

from __future__ import annotations

import os
import secrets
import string

from . import soap
from .connection import ADWSConnection
from .display import warn
from .objects import set_attribute


def _require_dsinternals():
    try:
        from dsinternals.common.cryptography.X509Certificate2 import X509Certificate2
        from dsinternals.common.data.DNWithBinary import DNWithBinary
        from dsinternals.common.data.hello.KeyCredential import KeyCredential
        from dsinternals.system.DateTime import DateTime
        from dsinternals.system.Guid import Guid
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "shadow credentials require the 'dsinternals' package "
            "(pip install dsinternals)"
        ) from exc
    return X509Certificate2, DNWithBinary, KeyCredential, DateTime, Guid


def _raw_values(conn: ADWSConnection, dn: str) -> list[str]:
    item = conn.get(dn, ["msDS-KeyCredentialLink", "distinguishedName"])
    values = (
        item.attributes.get("msDS-KeyCredentialLink")
        or item.attributes.get("msds-keycredentiallink")
        or []
    )
    out = []
    for v in values:
        if isinstance(v, (bytes, bytearray)):
            out.append(bytes(v).decode("utf-8", "replace"))
        else:
            out.append(str(v))
    return out


def _parse(raw: str):
    _, DNWithBinary, KeyCredential, _, _ = _require_dsinternals()
    return KeyCredential.fromDNWithBinary(
        DNWithBinary.fromRawDNWithBinary(raw.encode("utf-8"))
    )


def list_credentials(conn: ADWSConnection, target_dn: str) -> list[dict[str, str]]:
    values = _raw_values(conn, target_dn)
    rows = []
    for raw in values:
        try:
            kc = _parse(raw)
            rows.append(
                {
                    "device_id": kc.DeviceId.toFormatD() if kc.DeviceId else "",
                    "created": str(kc.CreationTime) if kc.CreationTime else "",
                }
            )
        except Exception as exc:
            rows.append({"device_id": f"<unparsed: {exc}>", "created": ""})
    return rows


def add_credential(
    conn: ADWSConnection,
    target_dn: str,
    *,
    filename: str | None = None,
    export_type: str = "PFX",
    password: str | None = None,
) -> dict[str, str]:
    X509Certificate2, _, KeyCredential, DateTime, Guid = _require_dsinternals()
    cert = X509Certificate2(
        subject=target_dn.split(",")[0].split("=")[-1],
        keySize=2048,
        notBefore=(-40 * 365),
        notAfter=(40 * 365),
    )
    kc = KeyCredential.fromX509Certificate2(
        certificate=cert,
        deviceId=Guid(),
        owner=target_dn,
        currentTime=DateTime(),
    )
    device_id = kc.DeviceId.toFormatD()
    value = kc.toDNWithBinary().toString()
    set_attribute(
        conn,
        target_dn,
        "add",
        "msDS-KeyCredentialLink",
        [value],
        xsi_type="xsd:string",
    )

    stem = filename or "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(8)
    )
    cert.ExportPEM(path_to_files=stem)
    cert_file = f"{stem}_cert.pem"
    key_file = f"{stem}_priv.pem"
    result = {"device_id": device_id, "cert": cert_file, "key": key_file}
    if export_type.upper() == "PFX":
        pfx_password = password or "".join(
            secrets.choice(string.ascii_letters + string.digits) for _ in range(20)
        )
        pfx_file = f"{stem}.pfx"
        _export_pfx(cert_file, key_file, pfx_password, pfx_file)
        result.update({"pfx": pfx_file, "password": pfx_password})
        try:
            os.unlink(cert_file)
            os.unlink(key_file)
        except OSError:
            pass
        result.pop("cert", None)
        result.pop("key", None)
    return result


def _export_pfx(cert_file: str, key_file: str, password: str, out_file: str) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption,
        load_pem_private_key,
    )
    from cryptography.hazmat.primitives.serialization.pkcs12 import (
        serialize_key_and_certificates,
    )

    with open(cert_file, "rb") as fh:
        cert = x509.load_pem_x509_certificate(fh.read())
    with open(key_file, "rb") as fh:
        key = load_pem_private_key(fh.read(), password=None)
    data = serialize_key_and_certificates(
        b"ShadowCredentialCert",
        key,
        cert,
        None,
        BestAvailableEncryption(password.encode()),
    )
    with open(out_file, "wb") as fh:
        fh.write(data)


def remove_credential(conn: ADWSConnection, target_dn: str, device_id: str) -> bool:
    for raw in _raw_values(conn, target_dn):
        try:
            kc = _parse(raw)
        except Exception:
            continue
        if kc.DeviceId and kc.DeviceId.toFormatD().lower() == device_id.lower():
            set_attribute(
                conn,
                target_dn,
                "delete",
                "msDS-KeyCredentialLink",
                [raw],
                xsi_type="xsd:string",
            )
            return True
    return False


def clear_credentials(conn: ADWSConnection, target_dn: str) -> int:
    values = _raw_values(conn, target_dn)
    removed = 0
    for raw in values:
        try:
            set_attribute(
                conn,
                target_dn,
                "delete",
                "msDS-KeyCredentialLink",
                [raw],
                xsi_type="xsd:string",
            )
            removed += 1
        except soap.ADWSError as exc:
            warn(f"failed to remove one KeyCredential: {exc}")
    return removed


def credential_info(conn: ADWSConnection, target_dn: str, device_id: str) -> dict[str, object] | None:
    for raw in _raw_values(conn, target_dn):
        try:
            kc = _parse(raw)
        except Exception:
            continue
        if kc.DeviceId and kc.DeviceId.toFormatD().lower() == device_id.lower():
            return {
                "device_id": kc.DeviceId.toFormatD(),
                "creation_time": str(kc.CreationTime),
                "owner": str(kc.Owner),
                "key_id": kc.KeyId.toFormatD() if getattr(kc, "KeyId", None) else "",
                "key_usage": getattr(kc, "KeyUsage", ""),
                "raw": raw,
            }
    return None
