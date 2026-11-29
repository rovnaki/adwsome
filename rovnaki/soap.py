"""SOAP message construction and parsing for ADWS.

The XML dialects implemented here are MS-WSDS (WS-Enumeration / WS-Transfer
against Active Directory Web Services) and MS-ADCAP (Active Directory
Custom Actions).  Protocol constants were verified against the MIT-licensed
``Macmod/go-adws`` implementation and Soaphound.py.
"""

from __future__ import annotations

import base64
import re
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "wsa": "http://www.w3.org/2005/08/addressing",
    "wst": "http://schemas.xmlsoap.org/ws/2004/09/transfer",
    "wsen": "http://schemas.xmlsoap.org/ws/2004/09/enumeration",
    "ad": "http://schemas.microsoft.com/2008/1/ActiveDirectory",
    "addata": "http://schemas.microsoft.com/2008/1/ActiveDirectory/Data",
    "adlq": "http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery",
    "da": "http://schemas.microsoft.com/2006/11/IdentityManagement/DirectoryAccess",
    "ca": "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions",
    "sera": "http://schemas.microsoft.com/2003/10/Serialization/Arrays",
    "xsd": "http://www.w3.org/2001/XMLSchema",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
    "mex": "http://schemas.xmlsoap.org/ws/2004/09/mex",
}

ACTION = {
    "enumerate": "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate",
    "pull": "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull",
    "get_status": "http://schemas.xmlsoap.org/ws/2004/09/enumeration/GetStatus",
    "renew": "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Renew",
    "release": "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Release",
    "get": "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get",
    "put": "http://schemas.xmlsoap.org/ws/2004/09/transfer/Put",
    "delete": "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
    "create": "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create",
    "create_resource": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/ResourceFactory/Create"
    ),
    "change_optional_feature": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "TopologyManagement/ChangeOptionalFeature"
    ),
    "get_ad_domain": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "TopologyManagement/GetADDomain"
    ),
    "get_ad_forest": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "TopologyManagement/GetADForest"
    ),
    "get_version": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "TopologyManagement/GetVersion"
    ),
    "get_ad_domain_controller": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "TopologyManagement/GetADDomainController"
    ),
    "get_ad_group_member": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "AccountManagement/GetADGroupMember"
    ),
    "get_ad_principal_authorization_group": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "AccountManagement/GetADPrincipalAuthorizationGroup"
    ),
    "get_ad_principal_group_membership": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "AccountManagement/GetADPrincipalGroupMembership"
    ),
    "set_password": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "AccountManagement/SetPassword"
    ),
    "change_password": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "AccountManagement/ChangePassword"
    ),
    "translate_name": (
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions/"
        "AccountManagement/TranslateName"
    ),
}

INSTANCE_URI = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Data/Instance"
ANONYMOUS = "http://www.w3.org/2005/08/addressing/anonymous"
ROOTDSE_GUID = "11111111-1111-1111-1111-111111111111"
DIALECT_XPATH = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/XPath-Level-1"
DIALECT_LDAP = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery"

# LDAP_SERVER_SD_FLAGS_OID = 1.2.840.113556.1.4.801, BER SEQUENCE { INTEGER 7 }
SD_FLAGS_CONTROL = "MIQAAAADAgEH"
# LDAP_SERVER_PERMISSIVE_MODIFY_OID
PERMISSIVE_MODIFY_CONTROL = "1.2.840.113556.1.4.1413"

_INVALID_XML = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]"
)


class ADWSError(Exception):
    """Base class for ADWS protocol errors."""

    def __init__(self, message: str, *, code: str = "", detail: str = ""):
        super().__init__(message)
        self.code = code
        self.detail = detail


class ADWSInvalidPropertyError(ADWSError):
    def __init__(self, prop: str, message: str = ""):
        self.invalid_property = prop
        super().__init__(message or f"invalid AD property: {prop}")


class ADWSReferralError(ADWSError):
    def __init__(self, url: str, message: str = ""):
        self.referral_url = url
        m = re.search(r"ldap://([^/]+)", url or "")
        self.referral_dc = m.group(1) if m else ""
        super().__init__(message or f"AD referral: {url}")


def esc(value: object) -> str:
    """Escape text for XML and drop characters illegal in XML 1.0."""
    s = _INVALID_XML.sub("", str(value))
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _msgid() -> str:
    return f"urn:uuid:{uuid.uuid4()}"


def endpoint(fqdn: str, resource: str, port: int = 9389) -> str:
    return f"net.tcp://{fqdn}:{port}/ActiveDirectoryWebServices/Windows/{resource}"


def _envelope(
    action: str,
    to: str,
    body: str,
    *,
    extra_headers: str = "",
    want_da: bool = False,
) -> str:
    ns = (
        f'xmlns:s="{NS["s"]}" xmlns:wsa="{NS["wsa"]}" xmlns:wst="{NS["wst"]}" '
        f'xmlns:addata="{NS["addata"]}" xmlns:ad="{NS["ad"]}" '
        f'xmlns:xsd="{NS["xsd"]}" xmlns:xsi="{NS["xsi"]}"'
    )
    if want_da:
        ns += f' xmlns:da="{NS["da"]}"'
    return f"""<?xml version="1.0" encoding="utf-8"?>
<s:Envelope {ns}>
  <s:Header>
    <wsa:Action s:mustUnderstand="1">{action}</wsa:Action>
    {extra_headers}
    <wsa:MessageID>{_msgid()}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>{ANONYMOUS}</wsa:Address></wsa:ReplyTo>
    <wsa:To s:mustUnderstand="1">{esc(to)}</wsa:To>
  </s:Header>
  <s:Body>
{body}
  </s:Body>
</s:Envelope>"""


def _instance_header(resource: str, ldap_port: int = 389) -> str:
    return f"<ad:instance>ldap:{ldap_port}</ad:instance>"


# ---------------------------------------------------------------------------
# WS-Enumeration
# ---------------------------------------------------------------------------


def enumerate_request(
    fqdn: str,
    base_dn: str,
    ldap_filter: str = "(objectClass=*)",
    attributes: Sequence[str] = ("distinguishedName",),
    scope: str = "Subtree",
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    scope = scope.capitalize()
    if scope not in ("Base", "Onelevel", "Subtree"):
        scope = "Subtree"
    selections = []
    for attr in attributes:
        if attr == "*":
            selections.append("ad:all")
        else:
            selections.append(f"addata:{attr}")
    selection_xml = "\n".join(
        f"              <ad:SelectionProperty>{esc(a)}</ad:SelectionProperty>"
        for a in selections
    )
    body = f"""    <wsen:Enumerate xmlns:wsen="{NS['wsen']}" xmlns:adlq="{NS['adlq']}">
      <wsen:Filter Dialect="{DIALECT_LDAP}">
        <adlq:LdapQuery>
          <adlq:Filter>{esc(ldap_filter)}</adlq:Filter>
          <adlq:BaseObject>{esc(base_dn)}</adlq:BaseObject>
          <adlq:Scope>{scope}</adlq:Scope>
        </adlq:LdapQuery>
      </wsen:Filter>
      <ad:Selection Dialect="{DIALECT_XPATH}">
{selection_xml}
      </ad:Selection>
    </wsen:Enumerate>"""
    return _envelope(
        ACTION["enumerate"],
        endpoint(fqdn, "Enumeration", port),
        body,
        extra_headers=_instance_header("Enumeration", ldap_port),
    )


def pull_request(
    fqdn: str,
    context: str,
    max_elements: int = 256,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    body = f"""    <wsen:Pull xmlns:wsen="{NS['wsen']}">
      <wsen:EnumerationContext>{esc(context)}</wsen:EnumerationContext>
      <wsen:MaxElements>{max_elements}</wsen:MaxElements>
      <ad:controls>
        <ad:control type="1.2.840.113556.1.4.801" criticality="true">
          <ad:controlValue xsi:type="xsd:base64Binary">{SD_FLAGS_CONTROL}</ad:controlValue>
        </ad:control>
      </ad:controls>
    </wsen:Pull>"""
    return _envelope(
        ACTION["pull"],
        endpoint(fqdn, "Enumeration", port),
        body,
        extra_headers=_instance_header("Enumeration", ldap_port),
    )


def release_request(
    fqdn: str,
    context: str,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    body = f"""    <wsen:Release xmlns:wsen="{NS['wsen']}">
      <wsen:EnumerationContext>{esc(context)}</wsen:EnumerationContext>
    </wsen:Release>"""
    headers = _instance_header("Enumeration", ldap_port)
    return _envelope(
        ACTION["release"],
        endpoint(fqdn, "Enumeration", port),
        body,
        extra_headers=headers,
    )


# ---------------------------------------------------------------------------
# WS-Transfer
# ---------------------------------------------------------------------------


def root_dse_request(
    fqdn: str,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    """WS-Transfer Get for the rootDSE.

    Unlike a normal object Get, ADWS expects an empty Body here; a
    ``BaseObjectSearchRequest`` with ``addata:*`` makes the server exceed
    its size limit.  The response is a single ``addata:top`` element whose
    children are the rootDSE attributes.
    """
    headers = (
        _instance_header("Resource", ldap_port)
        + f"\n    <ad:objectReferenceProperty>{ROOTDSE_GUID}</ad:objectReferenceProperty>"
    )
    return _envelope(
        ACTION["get"],
        endpoint(fqdn, "Resource", port),
        "",
        extra_headers=headers,
        want_da=True,
    )


GET_DEFAULT_ATTRS = (
    "distinguishedName", "objectClass", "objectGUID", "objectSid", "sAMAccountName",
    "userPrincipalName", "displayName", "description", "memberOf", "primaryGroupID",
    "userAccountControl", "servicePrincipalName", "dNSHostName", "mail",
    "whenCreated", "lastLogonTimestamp", "pwdLastSet", "adminCount",
)


def get_request(
    fqdn: str,
    dn: str,
    attributes: Sequence[str] = ("distinguishedName",),
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    expanded: list[str] = []
    for attr in attributes:
        if attr == "*":
            expanded.extend(GET_DEFAULT_ATTRS)
        else:
            expanded.append(attr)
    attributes = tuple(dict.fromkeys(expanded))
    attrs = "".join(
        f"      <da:AttributeType>addata:{esc(a)}</da:AttributeType>\n" for a in attributes
    )
    body = f"""    <da:BaseObjectSearchRequest Dialect="{DIALECT_XPATH}">
{attrs}    </da:BaseObjectSearchRequest>"""
    headers = (
        _instance_header("Resource", ldap_port)
        + f"\n    <ad:objectReferenceProperty>{esc(dn)}</ad:objectReferenceProperty>"
        + '\n    <da:IdentityManagementOperation s:mustUnderstand="1" />'
    )
    return _envelope(
        ACTION["get"],
        endpoint(fqdn, "Resource", port),
        body,
        extra_headers=headers,
        want_da=True,
    
    )


def put_request(
    fqdn: str,
    dn: str,
    modify_xml: str,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    headers = (
        _instance_header("Resource", ldap_port)
        + f"\n    <ad:objectReferenceProperty>{esc(dn)}</ad:objectReferenceProperty>"
        + '\n    <da:IdentityManagementOperation s:mustUnderstand="1" />'
    )
    return _envelope(
        ACTION["put"],
        endpoint(fqdn, "Resource", port),
        modify_xml,
        extra_headers=headers,
        want_da=True,
    )


def delete_request(
    fqdn: str, dn: str, *, ldap_port: int = 389, port: int = 9389
) -> str:
    headers = (
        _instance_header("Resource", ldap_port)
        + f"\n    <ad:objectReferenceProperty>{esc(dn)}</ad:objectReferenceProperty>"
    )
    return _envelope(
        ACTION["delete"],
        endpoint(fqdn, "Resource", port),
        "",
        extra_headers=headers,
    
    )


def create_request(
    fqdn: str,
    add_request_xml: str,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    headers = (
        _instance_header("ResourceFactory", ldap_port)
        + '\n    <da:IdentityManagementOperation s:mustUnderstand="1" />'
    )
    # This server's ResourceFactory contract exposes the standard
    # WS-Transfer Create action (the AD-specific ResourceFactory/Create
    # action returns a ContractFilter mismatch on Windows ADWS).  Keep the
    # request addressed to the ResourceFactory endpoint and send a minimal,
    # string-typed IMDA AddRequest.
    return _envelope(
        ACTION["create"],
        endpoint(fqdn, "ResourceFactory", port),
        add_request_xml,
        extra_headers=headers,
        want_da=True,
    )


def modify_xml(
    operation: str,
    attribute: str,
    values: Sequence[object] = (),
    xsi_type: str = "xsd:string",
) -> str:
    op = operation.lower()
    if op not in ("add", "replace", "delete"):
        raise ValueError(f"invalid modify operation: {operation}")
    attr = attribute if ":" in attribute else f"addata:{attribute}"
    if xsi_type and ":" not in xsi_type:
        xsi_type = f"xsd:{xsi_type}"
    values_xml = ""
    if values:
        values_xml = "        <da:AttributeValue>\n" + "".join(
            f'          <ad:value xsi:type="{esc(xsi_type)}">{esc(v)}</ad:value>\n'
            for v in values
        ) + "        </da:AttributeValue>\n"
    elif op == "add":
        raise ValueError("values are required for add")
    return f"""<da:ModifyRequest xmlns:da="{NS['da']}" xmlns:addata="{NS['addata']}" xmlns:ad="{NS['ad']}" xmlns:xsd="{NS['xsd']}" xmlns:xsi="{NS['xsi']}" Dialect="{DIALECT_XPATH}">
  <da:Change Operation="{op}">
    <da:AttributeType>{esc(attr)}</da:AttributeType>
{values_xml}  </da:Change>
  <ad:controls>
    <ad:control type="{PERMISSIVE_MODIFY_CONTROL}" criticality="true" />
    <ad:control type="1.2.840.113556.1.4.801" criticality="true">
      <ad:controlValue xsi:type="xsd:base64Binary">{SD_FLAGS_CONTROL}</ad:controlValue>
    </ad:control>
  </ad:controls>
</da:ModifyRequest>"""


def attribute_value_xml(
    attr_type: str, xsi_type: str, values: Sequence[object]
) -> str:
    if ":" not in attr_type:
        attr_type = f"addata:{attr_type}"
    if ":" not in xsi_type:
        xsi_type = f"xsd:{xsi_type}"
    vals = "".join(
        f'          <ad:value xsi:type="{esc(xsi_type)}">{esc(v)}</ad:value>\n'
        for v in values
    )
    return f"""    <da:AttributeTypeAndValue>
      <da:AttributeType>{esc(attr_type)}</da:AttributeType>
      <da:AttributeValue>
{vals}      </da:AttributeValue>
    </da:AttributeTypeAndValue>"""


def add_request_xml(
    parent_dn: str,
    rdn: str,
    attributes: Iterable[tuple[str, str, Sequence[object]]],
) -> str:
    blocks = [
        attribute_value_xml(attr, xsi, vals) for attr, xsi, vals in attributes
    ]
    blocks.append(
        attribute_value_xml("ad:relativeDistinguishedName", "xsd:string", [rdn])
    )
    blocks.append(
        attribute_value_xml("ad:container-hierarchy-parent", "xsd:string", [parent_dn])
    )
    return f"""<da:AddRequest xmlns:da="{NS['da']}" xmlns:addata="{NS['addata']}" xmlns:ad="{NS['ad']}" xmlns:xsd="{NS['xsd']}" xmlns:xsi="{NS['xsi']}" Dialect="{DIALECT_XPATH}">
{''.join(blocks)}    </da:AddRequest>"""


# ---------------------------------------------------------------------------
# MS-ADCAP
# ---------------------------------------------------------------------------


def _adcap(
    fqdn: str,
    resource: str,
    action: str,
    body: str,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    headers = f'<ca:Server xmlns:ca="{NS["ca"]}">ldap:{ldap_port}</ca:Server>'
    # ADCAP requests are routed to AccountManagement or TopologyManagement,
    # exactly like the WS-Transfer builders.  (The Instance URI is only a
    # builder sentinel in MS-ADCAP examples and must not be sent on the wire.)
    return _envelope(
        action, endpoint(fqdn, resource, port), body, extra_headers=headers
    )


def adcap_get_domain(
    fqdn: str, *, ldap_port: int = 389, port: int = 9389
) -> str:
    return _adcap(
        fqdn,
        "TopologyManagement",
        ACTION["get_ad_domain"],
        f'    <GetADDomainRequest xmlns="{NS["ca"]}" />',
        ldap_port=ldap_port,
        port=port,
    )


def adcap_get_forest(
    fqdn: str, *, ldap_port: int = 389, port: int = 9389
) -> str:
    return _adcap(
        fqdn,
        "TopologyManagement",
        ACTION["get_ad_forest"],
        f'    <GetADForestRequest xmlns="{NS["ca"]}" />',
        ldap_port=ldap_port,
        port=port,
    )


def adcap_get_version(
    fqdn: str, *, ldap_port: int = 389, port: int = 9389
) -> str:
    return _adcap(
        fqdn,
        "TopologyManagement",
        ACTION["get_version"],
        f'    <GetVersionRequest xmlns="{NS["ca"]}" />',
        ldap_port=ldap_port,
        port=port,
    )


def adcap_get_domain_controllers(
    fqdn: str,
    ntds_settings_dns: Sequence[str],
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    items = "".join(
        f"        <sera:string>{esc(dn)}</sera:string>\n" for dn in ntds_settings_dns
    )
    body = f"""    <GetADDomainControllerRequest xmlns="{NS['ca']}" xmlns:sera="{NS['sera']}">
      <NtdsSettingsDN>
{items}      </NtdsSettingsDN>
    </GetADDomainControllerRequest>"""
    return _adcap(
        fqdn,
        "TopologyManagement",
        ACTION["get_ad_domain_controller"],
        body,
        ldap_port=ldap_port,
        port=port,
    )


def adcap_group_members(
    fqdn: str,
    group_dn: str,
    partition_dn: str,
    recursive: bool = False,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    body = f"""    <GetADGroupMemberRequest xmlns="{NS['ca']}">
      <GroupDN>{esc(group_dn)}</GroupDN>
      <PartitionDN>{esc(partition_dn)}</PartitionDN>
      <Recursive>{"true" if recursive else "false"}</Recursive>
    </GetADGroupMemberRequest>"""
    return _adcap(
        fqdn,
        "AccountManagement",
        ACTION["get_ad_group_member"],
        body,
        ldap_port=ldap_port,
        port=port,
    )


def adcap_principal_groups(
    fqdn: str,
    principal_dn: str,
    partition_dn: str,
    *,
    authorization: bool = False,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    action = (
        ACTION["get_ad_principal_authorization_group"]
        if authorization
        else ACTION["get_ad_principal_group_membership"]
    )
    name = (
        "GetADPrincipalAuthorizationGroupRequest"
        if authorization
        else "GetADPrincipalGroupMembershipRequest"
    )
    body = f"""    <{name} xmlns="{NS['ca']}">
      <PartitionDN>{esc(partition_dn)}</PartitionDN>
      <PrincipalDN>{esc(principal_dn)}</PrincipalDN>
    </{name}>"""
    return _adcap(
        fqdn,
        "AccountManagement",
        action,
        body,
        ldap_port=ldap_port,
        port=port,
    )


def adcap_set_password(
    fqdn: str,
    account_dn: str,
    partition_dn: str,
    new_password: str,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    body = f"""    <SetPasswordRequest xmlns="{NS['ca']}">
      <AccountDN>{esc(account_dn)}</AccountDN>
      <NewPassword>{esc(new_password)}</NewPassword>
      <PartitionDN>{esc(partition_dn)}</PartitionDN>
    </SetPasswordRequest>"""
    return _adcap(
        fqdn,
        "AccountManagement",
        ACTION["set_password"],
        body,
        ldap_port=ldap_port,
        port=port,
    )


def adcap_change_password(
    fqdn: str,
    account_dn: str,
    partition_dn: str,
    old_password: str,
    new_password: str,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    body = f"""    <ChangePasswordRequest xmlns="{NS['ca']}">
      <AccountDN>{esc(account_dn)}</AccountDN>
      <NewPassword>{esc(new_password)}</NewPassword>
      <OldPassword>{esc(old_password)}</OldPassword>
      <PartitionDN>{esc(partition_dn)}</PartitionDN>
    </ChangePasswordRequest>"""
    return _adcap(
        fqdn,
        "AccountManagement",
        ACTION["change_password"],
        body,
        ldap_port=ldap_port,
        port=port,
    )


def adcap_translate_name(
    fqdn: str,
    names: Sequence[str],
    format_offered: str = "DistinguishedName",
    format_desired: str = "CanonicalName",
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    items = "".join(f"        <sera:string>{esc(n)}</sera:string>\n" for n in names)
    body = f"""    <TranslateNameRequest xmlns="{NS['ca']}" xmlns:sera="{NS['sera']}">
      <FormatDesired>{esc(format_desired)}</FormatDesired>
      <FormatOffered>{esc(format_offered)}</FormatOffered>
      <Names>
{items}      </Names>
    </TranslateNameRequest>"""
    return _adcap(
        fqdn,
        "AccountManagement",
        ACTION["translate_name"],
        body,
        ldap_port=ldap_port,
        port=port,
    )


def adcap_change_optional_feature(
    fqdn: str,
    dn: str,
    feature_id: str,
    enable: bool,
    *,
    ldap_port: int = 389,
    port: int = 9389,
) -> str:
    body = f"""    <ChangeOptionalFeatureRequest xmlns="{NS['ca']}">
      <DistinguishedName>{esc(dn)}</DistinguishedName>
      <Enable>{"true" if enable else "false"}</Enable>
      <FeatureId>{esc(feature_id)}</FeatureId>
    </ChangeOptionalFeatureRequest>"""
    return _adcap(
        fqdn,
        "TopologyManagement",
        ACTION["change_optional_feature"],
        body,
        ldap_port=ldap_port,
        port=port,
    )


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(elem: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in elem if _local(c.tag) == name]


def _first(elem: ET.Element, name: str) -> ET.Element | None:
    for c in elem:
        if _local(c.tag) == name:
            return c
    return None


def _text(elem: ET.Element | None) -> str:
    if elem is None:
        return ""
    return "".join(elem.itertext()).strip()


def _find_local(elem: ET.Element, *path: str) -> ET.Element | None:
    cur = elem
    for name in path:
        if cur is None:
            return None
        cur = _first(cur, name)
    return cur


def parse_fault(xml_text: str) -> ADWSError | None:
    """Return a populated exception if *xml_text* contains a SOAP fault."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    fault = next((e for e in root.iter() if _local(e.tag) == "Fault"), None)
    if fault is None:
        return None
    code = _text(_find_local(fault, "Code", "Value"))
    sub = _text(_find_local(fault, "Code", "Subcode", "Value"))
    reason = _text(_find_local(fault, "Reason", "Text"))
    directory_message = ""
    for elem in fault.iter():
        if _local(elem.tag) == "Message":
            text = _text(elem)
            if text and "deserialize" not in text.lower():
                directory_message = text
                break
        if _local(elem.tag) == "ShortMessage":
            text = _text(elem)
            if text:
                directory_message = text
                break
    detail = " ".join(t.strip() for t in fault.itertext() if t.strip())
    detail = re.sub(r"\s+", " ", detail)
    msg = directory_message or reason or detail or "ADWS SOAP fault"
    m = re.search(r"InvalidProperty[^ ]*[ :]+([A-Za-z0-9_-]+)", detail, re.I)
    if m or "InvalidProperty" in (code + sub + detail):
        prop = m.group(1) if m else ""
        return ADWSInvalidPropertyError(prop, msg)
    m = re.search(r"(ldap://[^\s\"]+)", detail)
    if m or "Referral" in (code + sub + detail):
        return ADWSReferralError(m.group(1) if m else "", msg)
    return ADWSError(msg, code=sub or code, detail=detail)


@dataclass
class ObjectItem:
    dn: str = ""
    guid: str = ""
    attributes: dict[str, list[object]] = field(default_factory=dict)

    def first(self, name: str, default: object = "") -> object:
        vals = self.attributes.get(name) or self.attributes.get(name.lower())
        if not vals:
            return default
        return vals[0]

    def strings(self, name: str) -> list[str]:
        vals = self.attributes.get(name) or self.attributes.get(name.lower()) or []
        return [
            v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)
            for v in vals
        ]

    def to_dict(self) -> dict[str, object]:
        def normalise(v: object) -> object:
            if isinstance(v, (bytes, bytearray)):
                return base64.b64encode(bytes(v)).decode()
            return v

        return {
            "dn": self.dn,
            "guid": self.guid,
            "attributes": {
                k: [normalise(v) for v in vals] for k, vals in self.attributes.items()
            },
        }


def _value_of(elem: ET.Element) -> object:
    text = elem.text or ""
    xsi_type = ""
    for k, v in elem.attrib.items():
        if _local(k) == "type":
            xsi_type = v
    return text, xsi_type


def _decode_values(attr_elem: ET.Element, value_elems: list[ET.Element]) -> list[object]:
    syntax = ""
    for k, v in attr_elem.attrib.items():
        if _local(k) == "LdapSyntax":
            syntax = v
    out: list[object] = []
    for val in value_elems:
        text = val.text or ""
        xsi_type = ""
        for k, v in val.attrib.items():
            if _local(k) == "type":
                xsi_type = v
        binary = (
            xsi_type.endswith("base64Binary")
            or syntax in ("OctetString", "Sid", "Guid")
            or _local(attr_elem.tag) in BINARY_ATTRIBUTES
        )
        if binary and text.strip():
            try:
                out.append(base64.b64decode(text.strip()))
                continue
            except Exception:
                pass
        out.append(text)
    return out


BINARY_ATTRIBUTES = {
    "objectsid",
    "ntsecuritydescriptor",
    "msds-allowedtoactonbehalfofotheridentity",
    "msds-keycredentiallink",
    "msds-groupmsamembership",
    "userpassword",
    "unicodepwd",
    "supplementalcredentials",
    "msds-managedpassword",
    "cacertificate",
    "usercertificate",
    "msds-transitedservicesignatures",
}


def _parse_item(container: ET.Element) -> ObjectItem:
    item = ObjectItem()
    for attr_elem in list(container):
        name = _local(attr_elem.tag)
        if name == "objectReferenceProperty":
            txt = _text(attr_elem)
            if txt:
                item.dn = txt
            continue
        values = _children(attr_elem, "value")
        if not values:
            # some servers emit attributes as plain text nodes
            txt = _text(attr_elem)
            if txt:
                item.attributes.setdefault(name, []).append(txt)
            continue
        decoded = _decode_values(attr_elem, values)
        if decoded:
            item.attributes[name] = decoded
    for key in ("distinguishedName", "distinguishedname"):
        if key in item.attributes and item.attributes[key]:
            item.dn = str(item.attributes[key][0])
            break
    return item


def parse_enumerate_response(xml_text: str) -> tuple[str, bool]:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", "EnumerateResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing EnumerateResponse")
    ctx = _text(_first(resp, "EnumerationContext"))
    eos = _first(resp, "EndOfSequence") is not None
    return ctx, eos


def parse_pull_response(xml_text: str) -> tuple[list[ObjectItem], str, bool]:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", "PullResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing PullResponse")
    ctx = _text(_first(resp, "EnumerationContext"))
    eos = _first(resp, "EndOfSequence") is not None
    items_elem = _first(resp, "Items")
    items: list[ObjectItem] = []
    if items_elem is not None:
        for child in list(items_elem):
            # ADWS names each item element after the object's class
            # (e.g. <addata:user>, <addata:domainDNS>), unlike the generic
            # <wsen:item> some WS-Enumeration servers emit.
            if _local(child.tag) in ("EndOfSequence",):
                continue
            items.append(_parse_item(child))
    return items, ctx, eos


def parse_root_dse(xml_text: str) -> ObjectItem:
    root = ET.fromstring(xml_text)
    body = _find_local(root, "Body")
    if body is None:
        raise parse_fault(xml_text) or ADWSError("missing SOAP body")
    top = _first(body, "top")
    if top is None:
        raise parse_fault(xml_text) or ADWSError("missing rootDSE top element")
    return _parse_item(top)


def parse_get_response(xml_text: str) -> ObjectItem:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", "BaseObjectSearchResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing BaseObjectSearchResponse")
    partials = _children(resp, "PartialAttribute")
    if not partials:
        return _parse_item(resp)
    item = ObjectItem()
    for partial in partials:
        sub = _parse_item(partial)
        item.attributes.update(sub.attributes)
        if sub.dn:
            item.dn = sub.dn
        if sub.guid:
            item.guid = sub.guid
    return item


def parse_create_response(xml_text: str) -> str:
    root = ET.fromstring(xml_text)
    body = _find_local(root, "Body")
    if body is None:
        raise parse_fault(xml_text) or ADWSError("missing SOAP body")
    resp = _first(body, "CreateResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing CreateResponse")
    created = _first(resp, "ResourceCreated")
    if created is not None:
        addr = _text(_first(created, "Address"))
        if addr:
            return addr
    ref = _first(resp, "objectReferenceProperty")
    if ref is not None and _text(ref):
        return _text(ref)
    # Some servers return the created object inline.
    item = _parse_item(resp)
    return item.dn or ""


@dataclass
class ADCAPObject:
    dn: str = ""
    name: str = ""
    object_class: str = ""
    guid: str = ""
    sid: str = ""
    sam: str = ""
    object_types: list[str] = field(default_factory=list)
    group_scope: str = ""
    group_type: str = ""


def _sid_text(value: str) -> str:
    """Decode an ADCAP base64 SID into ``S-1-5-...`` form when possible."""
    if not value:
        return value
    try:
        from impacket.ldap.ldaptypes import LDAP_SID

        return LDAP_SID(data=base64.b64decode(value)).formatCanonical()
    except Exception:
        return value


def _adcap_object(elem: ET.Element) -> ADCAPObject:
    obj = ADCAPObject()
    obj.dn = _text(_first(elem, "DistinguishedName"))
    obj.name = _text(_first(elem, "Name"))
    obj.object_class = _text(_first(elem, "ObjectClass"))
    obj.guid = _text(_first(elem, "ObjectGuid"))
    obj.sid = _sid_text(_text(_first(elem, "SID")))
    obj.sam = _text(_first(elem, "SamAccountName"))
    obj.group_scope = _text(_first(elem, "GroupScope"))
    obj.group_type = _text(_first(elem, "GroupType"))
    types = _first(elem, "ObjectTypes")
    if types is not None:
        obj.object_types = [
            _text(c) for c in list(types) if _text(c)
        ]
    return obj


def parse_group_members(xml_text: str) -> list[ADCAPObject]:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", "GetADGroupMemberResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing GetADGroupMemberResponse")
    members = _first(resp, "Members")
    if members is None:
        return []
    return [_adcap_object(c) for c in list(members) if _local(c.tag).endswith("Principal")]


def parse_principal_groups(xml_text: str, response_name: str) -> list[ADCAPObject]:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", response_name)
    if resp is None:
        raise parse_fault(xml_text) or ADWSError(f"missing {response_name}")
    member_of = _first(resp, "MemberOf")
    if member_of is None:
        return []
    return [_adcap_object(c) for c in list(member_of) if _local(c.tag).endswith("Group")]


def parse_translate_response(xml_text: str) -> list[tuple[str, int]]:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", "TranslateNameResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing TranslateNameResponse")
    arr = _first(resp, "NameTranslateResult")
    out: list[tuple[str, int]] = []
    if arr is not None:
        for c in list(arr):
            if _local(c.tag) != "ActiveDirectoryNameTranslateResult":
                continue
            out.append((_text(_first(c, "Name")), int(_text(_first(c, "Result")) or 0)))
    return out


def _parse_topology(xml_text: str, response: str, child: str) -> ET.Element | None:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", response)
    if resp is None:
        raise parse_fault(xml_text) or ADWSError(f"missing {response}")
    return _first(resp, child)


def _all_text_leaves(elem: ET.Element) -> dict[str, object]:
    """Flatten a topology element into a JSON-friendly dict."""
    out: dict[str, object] = {}
    for child in list(elem):
        name = _local(child.tag)
        grandchildren = list(child)
        if grandchildren:
            vals = [_text(c) for c in grandchildren]
            out[name] = vals if len(vals) != 1 else vals[0]
        else:
            value = _text(child)
            out[name] = _sid_text(value) if name.upper().endswith("SID") else value
    return out


def parse_version(xml_text: str) -> dict[str, object]:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", "GetVersionResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing GetVersionResponse")
    return {
        "major": int(_text(_first(resp, "VersionMajor")) or 0),
        "minor": int(_text(_first(resp, "VersionMinor")) or 0),
        "string": _text(_first(resp, "VersionString")),
    }


def parse_domain(xml_text: str) -> dict[str, object]:
    elem = _parse_topology(xml_text, "GetADDomainResponse", "Domain")
    return _all_text_leaves(elem) if elem is not None else {}


def parse_forest(xml_text: str) -> dict[str, object]:
    elem = _parse_topology(xml_text, "GetADForestResponse", "Forest")
    return _all_text_leaves(elem) if elem is not None else {}


def parse_domain_controllers(xml_text: str) -> list[dict[str, object]]:
    root = ET.fromstring(xml_text)
    resp = _find_local(root, "Body", "GetADDomainControllerResponse")
    if resp is None:
        raise parse_fault(xml_text) or ADWSError("missing GetADDomainControllerResponse")
    arr = _first(resp, "DomainControllers")
    if arr is None:
        return []
    return [_all_text_leaves(c) for c in list(arr) if _local(c.tag).endswith("DomainController")]


def parse_empty(
    xml_text: str,
    response_name: str,
    *,
    allow_empty: bool = False,
    response_names: Sequence[str] = (),
) -> bool:
    """Validate a success response with no interesting payload.

    WS-Transfer Put/Delete may return an empty Body or a ``wst:PutResponse`` /
    ``wst:DeleteResponse`` element; ADCAP operations return their named
    response element.  ``allow_empty`` covers the WS-Transfer forms.
    """
    root = ET.fromstring(xml_text)
    body = _find_local(root, "Body")
    if body is None:
        raise parse_fault(xml_text) or ADWSError("missing SOAP body")
    if _first(body, response_name) is not None:
        return True
    for name in response_names:
        if _first(body, name) is not None:
            return True
    if allow_empty and not list(body):
        return True
    raise parse_fault(xml_text) or ADWSError(f"missing {response_name}")


def pretty(xml_text: str) -> str:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return xml_text
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode")


def parse_mex(xml_text: str) -> str:
    # Keep the whole document: MEX responses contain nested metadata sections.
    return pretty(xml_text)


def mex_get_request(fqdn: str, port: int = 9389) -> str:
    """WS-MetadataExchange Get request for the unauthenticated /mex endpoint."""
    return _envelope(
        ACTION["get"],
        f"net.tcp://{fqdn}:{port}/ActiveDirectoryWebServices/mex",
        "",
    )
