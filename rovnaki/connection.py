"""High-level ADWS client built on the vendored MS-NNS / MC-NMF stack."""

from __future__ import annotations

import socket
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import unquote, urlparse

from . import soap
from .protocol.ms_nmf import NMFConnection
from .protocol.ms_nns import NNS, NNSError


class ADWSTransportError(Exception):
    """TCP/NNS/NMF level failure."""


@dataclass
class Credentials:
    domain: str
    username: str
    password: str | None = None
    nt_hash: str = ""
    lm_hash: str = ""
    auth: str = "ntlm"  # ntlm | kerberos
    kdc_host: str | None = None
    aes_key: str = ""


class _RawTransport:
    """Socket wrapper used for unauthenticated MEX (no NNS upgrade)."""

    def __init__(self, sock: socket.socket):
        self._sock = sock

    def recv(self, size: int) -> bytes:
        return self._sock.recv(size)

    def sendall(self, data: bytes) -> None:
        self._sock.sendall(data)


class ADWSConnection:
    """One ADWS endpoint.

    ADWS multiplexes several virtual endpoints over TCP/9389.  Each virtual
    endpoint requires its own NMF/NNS handshake, so a channel is opened per
    logical operation and closed afterwards.
    """

    def __init__(
        self,
        target: str,
        credentials: Credentials,
        *,
        port: int = 9389,
        ldap_port: int = 389,
        timeout: float = 15.0,
        fqdn: str | None = None,
        proxy: str | None = None,
        proxy_username: str | None = None,
        proxy_password: str | None = None,
    ):
        self.target = target
        self.port = port
        self.ldap_port = ldap_port
        self.timeout = timeout
        self.proxy = proxy
        self.proxy_username = proxy_username
        self.proxy_password = proxy_password
        self.credentials = credentials
        self._fqdn_explicit = fqdn is not None
        self.fqdn = fqdn or self._guess_fqdn(target)
        self.domain = credentials.domain
        if "." not in self.domain and "." in self.fqdn and not _is_ip(self.fqdn):
            # A NetBIOS domain (-d CORP) cannot build UPNs/DNS names or a
            # Kerberos realm.  When the DC FQDN is known, derive the DNS domain.
            self.domain = self.fqdn.split(".", 1)[1]
            self.credentials.domain = self.domain
        self.base_dn = domain_to_dn(self.domain)
        self.configuration_dn = f"CN=Configuration,{self.base_dn}"
        self.schema_dn = f"CN=Schema,{self.configuration_dn}"
        self._root_dse: dict[str, list[object]] | None = None

    @property
    def domain_fqdn(self) -> str:
        """DNS domain derived from the current naming context."""
        parts = []
        for rdn in self.base_dn.split(","):
            key, _, value = rdn.partition("=")
            if key.strip().upper() == "DC" and value:
                parts.append(value.strip())
        return ".".join(parts) if parts else self.domain

    # -- helpers ---------------------------------------------------------

    @staticmethod
    def _guess_fqdn(target: str) -> str:
        if not _is_ip(target):
            return target
        try:
            return socket.gethostbyaddr(target)[0].rstrip(".")
        except OSError:
            return target

    def _connect(self) -> socket.socket:
        if not self.proxy:
            return socket.create_connection((self.target, self.port), timeout=self.timeout)
        try:
            import socks  # PySocks
        except ImportError as exc:  # pragma: no cover
            raise ADWSTransportError("SOCKS support requires PySocks") from exc
        parsed = urlparse(self.proxy if "://" in self.proxy else f"socks5://{self.proxy}")
        if parsed.scheme not in ("socks5", "socks5h", "socks4"):
            raise ADWSTransportError(f"unsupported proxy scheme: {parsed.scheme}")
        proxy_type = socks.SOCKS4 if parsed.scheme == "socks4" else socks.SOCKS5
        return socks.create_connection(
            (self.target, self.port),
            timeout=self.timeout,
            proxy_type=proxy_type,
            proxy_addr=parsed.hostname,
            proxy_port=parsed.port or 1080,
            proxy_username=unquote(parsed.username) if parsed.username else self.proxy_username,
            proxy_password=unquote(parsed.password) if parsed.password else self.proxy_password,
            rdns=parsed.scheme != "socks4" and not _is_ip(self.target),
        )

    def _new_channel(self, resource: str, *, anonymous: bool = False):
        try:
            sock = self._connect()
        except OSError as exc:
            raise ADWSTransportError(
                f"cannot connect to {self.target}:{self.port}: {exc}"
            ) from exc
        sock.settimeout(self.timeout)
        try:
            if anonymous:
                nmf = NMFConnection(_RawTransport(sock), fqdn=self.fqdn, port=self.port)
            else:
                nns = NNS(
                    sock,
                    self.fqdn,
                    self.domain,
                    self.credentials.username,
                    self.credentials.password,
                    nt=self.credentials.nt_hash,
                    lm=self.credentials.lm_hash,
                    auth_protocol=self.credentials.auth,
                    kdc_host=self.credentials.kdc_host,
                    aes_key=self.credentials.aes_key,
                )
                nmf = NMFConnection(nns, fqdn=self.fqdn, port=self.port)
            nmf.connect(resource if resource == "mex" else f"Windows/{resource}")
            return sock, nmf
        except NNSError:
            sock.close()
            raise
        except Exception as exc:
            sock.close()
            raise ADWSTransportError(f"ADWS handshake failed: {exc}") from exc

    def _exchange(self, resource: str, request: str, *, anonymous: bool = False) -> str:
        sock, nmf = self._new_channel(resource, anonymous=anonymous)
        try:
            nmf.send(request)
            response = nmf.recv()
        except (ConnectionError, OSError) as exc:
            raise ADWSTransportError(f"ADWS {resource} request failed: {exc}") from exc
        except Exception as exc:
            if isinstance(exc, ADWSTransportError):
                raise
            raise ADWSTransportError(f"ADWS {resource} request failed: {exc}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass
        fault = soap.parse_fault(response)
        if fault is not None:
            raise fault
        return response

    # -- rootDSE ---------------------------------------------------------

    def root_dse(self, refresh: bool = False) -> dict[str, list[object]]:
        if self._root_dse is not None and not refresh:
            return self._root_dse
        response = self._exchange(
            "Resource",
            soap.root_dse_request(
                self.fqdn,
                ldap_port=self.ldap_port,
                port=self.port,
            ),
        )
        item = soap.parse_root_dse(response)
        self._root_dse = item.attributes
        if not self._fqdn_explicit:
            host = item.attributes.get("dnsHostName") or item.attributes.get("dnshostname")
            if host:
                self.fqdn = str(host[0]).rstrip(".").lower()
        for key in ("defaultNamingContext", "rootDomainNamingContext"):
            vals = item.attributes.get(key) or item.attributes.get(key.lower())
            if vals:
                self.base_dn = str(vals[0])
        for key, attr in (
            ("configurationNamingContext", "configuration_dn"),
            ("schemaNamingContext", "schema_dn"),
        ):
            vals = item.attributes.get(key) or item.attributes.get(key.lower())
            if vals:
                setattr(self, attr, str(vals[0]))
        if "." not in self.domain:
            self.domain = self.domain_fqdn
            self.credentials.domain = self.domain
        return self._root_dse

    def refresh_naming_contexts(self) -> None:
        dse = self.root_dse(refresh=True)
        for key in ("configurationNamingContext", "schemaNamingContext"):
            vals = dse.get(key) or dse.get(key.lower())
            if vals:
                if key.startswith("config"):
                    self.configuration_dn = str(vals[0])
                else:
                    self.schema_dn = str(vals[0])

    # -- enumeration -----------------------------------------------------

    def query(
        self,
        ldap_filter: str = "(objectClass=*)",
        attributes: Sequence[str] = ("distinguishedName",),
        *,
        base_dn: str | None = None,
        scope: str = "Subtree",
        limit: int = 0,
        page_size: int = 256,
    ) -> list[soap.ObjectItem]:
        base_dn = base_dn or self.base_dn
        requested = list(attributes)
        if not any(
            a in ("distinguishedName", "distinguishedname", "*") for a in requested
        ):
            requested.append("distinguishedName")
        attributes = tuple(requested)
        sock, nmf = self._new_channel("Enumeration")
        results: list[soap.ObjectItem] = []
        try:
            nmf.send(
                soap.enumerate_request(
                    self.fqdn, base_dn, ldap_filter, attributes, scope,
                    ldap_port=self.ldap_port, port=self.port,
                )
            )
            response = nmf.recv()
            fault = soap.parse_fault(response)
            if fault:
                raise fault
            context, end = soap.parse_enumerate_response(response)
            while not end:
                nmf.send(
                    soap.pull_request(
                        self.fqdn, context, page_size,
                        ldap_port=self.ldap_port, port=self.port,
                    )
                )
                response = nmf.recv()
                fault = soap.parse_fault(response)
                if fault:
                    raise fault
                items, context, end = soap.parse_pull_response(response)
                results.extend(items)
                if limit and len(results) >= limit:
                    results = results[:limit]
                    break
            if context and not end:
                try:
                    nmf.send(
                        soap.release_request(
                            self.fqdn,
                            context,
                            ldap_port=self.ldap_port,
                            port=self.port,
                        )
                    )
                    release_response = nmf.recv()
                    release_fault = soap.parse_fault(release_response)
                    if release_fault:
                        raise release_fault
                except Exception:
                    pass
        except (ConnectionError, OSError) as exc:
            raise ADWSTransportError(f"enumeration failed: {exc}") from exc
        except Exception as exc:
            if isinstance(exc, (ADWSTransportError, soap.ADWSError)):
                raise
            raise ADWSTransportError(f"enumeration failed: {exc}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass
        return results

    # -- WS-Transfer -----------------------------------------------------

    def get(
        self, dn: str, attributes: Sequence[str] = ("*",)
    ) -> soap.ObjectItem:
        requested = list(attributes)
        if not any(a in ("*", "distinguishedName", "distinguishedname") for a in requested):
            requested.append("distinguishedName")
        response = self._exchange(
            "Resource",
            soap.get_request(
                self.fqdn, dn, tuple(requested),
                ldap_port=self.ldap_port, port=self.port,
            ),
        )
        item = soap.parse_get_response(response)
        if not item.dn:
            item.dn = dn
        return item

    def put(
        self,
        dn: str,
        operation: str,
        attribute: str,
        values: Sequence[object] = (),
        xsi_type: str = "xsd:string",
    ) -> bool:
        response = self._exchange(
            "Resource",
            soap.put_request(
                self.fqdn,
                dn,
                soap.modify_xml(operation, attribute, values, xsi_type),
                ldap_port=self.ldap_port,
                port=self.port,
            ),
        )
        return soap.parse_empty(
            response, "ModifyResponse", allow_empty=True, response_names=("PutResponse",)
        )

    def delete(self, dn: str) -> bool:
        response = self._exchange(
            "Resource",
            soap.delete_request(
                self.fqdn, dn, ldap_port=self.ldap_port, port=self.port
            ),
        )
        return soap.parse_empty(
            response, "DeleteResponse", allow_empty=True, response_names=("DeleteResponse",)
        )

    def create(
        self,
        parent_dn: str,
        rdn: str,
        attributes: Iterable[tuple[str, str, Sequence[object]]],
    ) -> str:
        body = soap.add_request_xml(parent_dn, rdn, attributes)
        response = self._exchange(
            "ResourceFactory",
            soap.create_request(
                self.fqdn, body, ldap_port=self.ldap_port, port=self.port
            ),
        )
        return soap.parse_create_response(response)

    # -- MS-ADCAP --------------------------------------------------------

    def _adcap(self, resource: str, request: str, response_name: str) -> str:
        response = self._exchange(resource, request)
        return response

    def get_version(self) -> dict[str, object]:
        return soap.parse_version(
            self._adcap("TopologyManagement", soap.adcap_get_version(self.fqdn, port=self.port), "")
        )

    def get_domain(self) -> dict[str, object]:
        return soap.parse_domain(
            self._adcap("TopologyManagement", soap.adcap_get_domain(self.fqdn, port=self.port), "")
        )

    def get_forest(self) -> dict[str, object]:
        return soap.parse_forest(
            self._adcap("TopologyManagement", soap.adcap_get_forest(self.fqdn, port=self.port), "")
        )

    def get_domain_controllers(self, ntds_settings_dns: Sequence[str]) -> list[dict[str, object]]:
        return soap.parse_domain_controllers(
            self._adcap(
                "TopologyManagement",
                soap.adcap_get_domain_controllers(self.fqdn, ntds_settings_dns, port=self.port),
                "",
            )
        )

    def group_members(
        self, group_dn: str, *, recursive: bool = False
    ) -> list[soap.ADCAPObject]:
        return soap.parse_group_members(
            self._adcap(
                "AccountManagement",
                soap.adcap_group_members(
                    self.fqdn, group_dn, self.base_dn, recursive, port=self.port
                ),
                "",
            )
        )

    def principal_groups(
        self, principal_dn: str, *, authorization: bool = False
    ) -> list[soap.ADCAPObject]:
        response_name = (
            "GetADPrincipalAuthorizationGroupResponse"
            if authorization
            else "GetADPrincipalGroupMembershipResponse"
        )
        return soap.parse_principal_groups(
            self._adcap(
                "AccountManagement",
                soap.adcap_principal_groups(
                    self.fqdn, principal_dn, self.base_dn,
                    authorization=authorization, port=self.port,
                ),
                "",
            ),
            response_name,
        )

    def set_password(
        self, account_dn: str, new_password: str, partition_dn: str | None = None
    ) -> bool:
        response = self._adcap(
            "AccountManagement",
            soap.adcap_set_password(
                self.fqdn, account_dn, partition_dn or self.base_dn, new_password,
                port=self.port,
            ),
            "",
        )
        return soap.parse_empty(response, "SetPasswordResponse")

    def change_password(
        self,
        account_dn: str,
        old_password: str,
        new_password: str,
        partition_dn: str | None = None,
    ) -> bool:
        response = self._adcap(
            "AccountManagement",
            soap.adcap_change_password(
                self.fqdn,
                account_dn,
                partition_dn or self.base_dn,
                old_password,
                new_password,
                port=self.port,
            ),
            "",
        )
        return soap.parse_empty(response, "ChangePasswordResponse")

    def translate_name(
        self,
        names: Sequence[str],
        format_offered: str = "DistinguishedName",
        format_desired: str = "CanonicalName",
    ) -> list[tuple[str, int]]:
        return soap.parse_translate_response(
            self._adcap(
                "AccountManagement",
                soap.adcap_translate_name(
                    self.fqdn, names, format_offered, format_desired,
                    port=self.port,
                ),
                "",
            )
        )

    def change_optional_feature(self, dn: str, feature_id: str, enable: bool) -> bool:
        response = self._adcap(
            "TopologyManagement",
            soap.adcap_change_optional_feature(
                self.fqdn, dn, feature_id, enable, port=self.port
            ),
            "",
        )
        return soap.parse_empty(response, "ChangeOptionalFeatureResponse")

    # -- misc ------------------------------------------------------------

    def mex(self) -> str:
        """Fetch WS-MetadataExchange from the MetadataExchange endpoint."""
        request = soap.mex_get_request(self.fqdn, self.port)
        try:
            return soap.parse_mex(self._exchange("mex", request, anonymous=True))
        except ADWSTransportError:
            # Some DCs require authentication even for MEX.
            return soap.parse_mex(self._exchange("mex", request))

    # -- convenience lookups --------------------------------------------

    def resolve_dn(self, identity: str) -> str:
        """Resolve a DN, sAMAccountName, UPN or canonical name to a DN."""
        if identity.upper().startswith(("CN=", "OU=", "DC=")):
            return identity
        escaped = _ldap_escape(identity)
        for ldap_filter, attrs in (
            (f"(sAMAccountName={escaped})", ("distinguishedName",)),
            (f"(userPrincipalName={escaped})", ("distinguishedName",)),
            (f"(servicePrincipalName={escaped})", ("distinguishedName",)),
            (f"(cn={escaped})", ("distinguishedName",)),
            (f"(name={escaped})", ("distinguishedName",)),
        ):
            items = self.query(ldap_filter, attrs, limit=2)
            if len(items) == 1 and items[0].dn:
                return items[0].dn
            if len(items) > 1:
                raise soap.ADWSError(
                    f"identity {identity!r} is ambiguous ({len(items)} matches)"
                )
        raise soap.ADWSError(f"cannot resolve identity {identity!r}")

    def find_one(self, identity: str, attributes: Sequence[str]) -> soap.ObjectItem:
        dn = self.resolve_dn(identity)
        return self.get(dn, attributes)


def _is_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, value)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, value)
        return True
    except OSError:
        return False


def _ldap_escape(value: str) -> str:
    out = []
    for ch in value:
        if ch in "\\*()\x00":
            out.append("\\" + format(ord(ch), "02x"))
        else:
            out.append(ch)
    return "".join(out)


def domain_to_dn(domain: str) -> str:
    return ",".join(f"DC={part}" for part in domain.split(".") if part)
