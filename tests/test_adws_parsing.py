"""Offline regression tests for ADWS rootDSE and WS-Enumeration Pull parsing.

The payloads below are sanitised captures of real ADWS traffic: the rootDSE
Get request must carry an empty SOAP Body (no ``BaseObjectSearchRequest``),
and Pull items are named after the object class (``<addata:domainDNS>``,
``<addata:user>``) instead of the generic ``<wsen:item>``.  No domain
controller is required; every test runs against synthetic XML.
"""

from __future__ import annotations

import base64
import unittest
import xml.etree.ElementTree as ET

from rovnaki import soap
from rovnaki.connection import ADWSConnection, ADWSTransportError, Credentials

NS = (
    f'xmlns:s="{soap.NS["s"]}" '
    f'xmlns:wsa="{soap.NS["wsa"]}" '
    f'xmlns:wsen="{soap.NS["wsen"]}" '
    f'xmlns:ad="{soap.NS["ad"]}" '
    f'xmlns:addata="{soap.NS["addata"]}" '
    f'xmlns:da="{soap.NS["da"]}" '
    f'xmlns:xsi="{soap.NS["xsi"]}" '
    f'xmlns:xsd="{soap.NS["xsd"]}"'
)


def envelope(body: str) -> str:
    return f'<s:Envelope {NS}><s:Header/><s:Body>{body}</s:Body></s:Envelope>'


def invalid_property_fault() -> str:
    return envelope(
        "<s:Fault>"
        "<s:Code><s:Value>s:Receiver</s:Value></s:Code>"
        '<s:Reason><s:Text xml:lang="en">invalid attribute</s:Text></s:Reason>'
        "<s:Detail><ad:value>InvalidProperty: sAMAccountName</ad:value></s:Detail>"
        "</s:Fault>"
    )


def root_dse_top() -> str:
    """A sanitised ``<addata:top>`` rootDSE response body."""
    return (
        "<addata:top>"
        '<addata:dnsHostName LdapSyntax="String">'
        '<ad:value xsi:type="xsd:string">dc01.corp.local</ad:value>'
        "</addata:dnsHostName>"
        '<addata:defaultNamingContext LdapSyntax="DSDNString">'
        '<ad:value xsi:type="xsd:string">DC=corp,DC=local</ad:value>'
        "</addata:defaultNamingContext>"
        '<addata:namingContexts LdapSyntax="DSDNString">'
        '<ad:value xsi:type="xsd:string">DC=corp,DC=local</ad:value>'
        '<ad:value xsi:type="xsd:string">CN=Configuration,DC=corp,DC=local</ad:value>'
        "</addata:namingContexts>"
        '<addata:supportedCapabilities LdapSyntax="String">'
        '<ad:value xsi:type="xsd:string">1.2.840.113556.1.4.800</ad:value>'
        '<ad:value xsi:type="xsd:string">1.2.840.113556.1.4.1670</ad:value>'
        "</addata:supportedCapabilities>"
        '<addata:isSynchronized LdapSyntax="Boolean">'
        '<ad:value xsi:type="xsd:boolean">TRUE</ad:value>'
        "</addata:isSynchronized>"
        "</addata:top>"
    )


def pull_response_body(class_names: tuple[str, ...], *, context: str = "ctx-2", end: bool = False) -> str:
    """A sanitised ``<wsen:PullResponse>`` whose items are class-named."""
    if class_names == ("domainDNS", "user"):
        items = (
            "<addata:domainDNS>"
            '<addata:distinguishedName LdapSyntax="DSDNString">'
            '<ad:value xsi:type="xsd:string">DC=corp,DC=local</ad:value>'
            "</addata:distinguishedName>"
            '<addata:name LdapSyntax="String">'
            '<ad:value xsi:type="xsd:string">corp</ad:value>'
            "</addata:name>"
            "</addata:domainDNS>"
            "<addata:user>"
            '<addata:distinguishedName LdapSyntax="DSDNString">'
            '<ad:value xsi:type="xsd:string">CN=Alice,OU=Staff,DC=corp,DC=local</ad:value>'
            "</addata:distinguishedName>"
            '<addata:sAMAccountName LdapSyntax="String">'
            '<ad:value xsi:type="xsd:string">alice</ad:value>'
            "</addata:sAMAccountName>"
            '<addata:objectSid LdapSyntax="Sid">'
            f'<ad:value xsi:type="xsd:base64Binary">{base64.b64encode(b"S-1-5-21").decode()}</ad:value>'
            "</addata:objectSid>"
            "</addata:user>"
        )
    else:
        # Single-class pull used by the EndOfSequence test.
        items = "".join(
            f"<addata:{name}><addata:cn><ad:value>{name}</ad:value></addata:cn></addata:{name}>"
            for name in class_names
        )
    eos = "<wsen:EndOfSequence/>" if end else ""
    return (
        f"<wsen:PullResponse><wsen:EnumerationContext>{context}</wsen:EnumerationContext>"
        f"<wsen:Items>{items}</wsen:Items>{eos}</wsen:PullResponse>"
    )


class RootDSERequestTests(unittest.TestCase):
    def test_root_dse_request_has_empty_body(self) -> None:
        xml = soap.root_dse_request("dc01.corp.local")
        root = ET.fromstring(xml)
        body = next(
            e for e in root if e.tag.rsplit("}", 1)[-1] == "Body"
        )
        self.assertEqual(list(body), [])
        self.assertEqual((body.text or "").strip(), "")

    def test_root_dse_is_ws_transfer_get_for_resource(self) -> None:
        xml = soap.root_dse_request("dc01.corp.local")
        self.assertIn(soap.ACTION["get"], xml)
        self.assertIn(
            "net.tcp://dc01.corp.local:9389/ActiveDirectoryWebServices/Windows/Resource",
            xml,
        )
        self.assertIn("<ad:objectReferenceProperty>", xml)
        self.assertIn(soap.ROOTDSE_GUID, xml)
        self.assertIn("<ad:instance>ldap:389</ad:instance>", xml)

    def test_root_dse_request_does_not_send_search_container(self) -> None:
        xml = soap.root_dse_request("dc01.corp.local")
        self.assertNotIn("BaseObjectSearchRequest", xml)
        self.assertNotIn("<ad:Selection", xml)
        self.assertNotIn("<addata:", xml)

    def test_root_dse_request_honours_custom_ports(self) -> None:
        xml = soap.root_dse_request("dc01.corp.local", ldap_port=636, port=9443)
        self.assertIn("<ad:instance>ldap:636</ad:instance>", xml)
        self.assertIn(":9443/ActiveDirectoryWebServices/Windows/Resource", xml)
        self.assertNotIn(":9389/", xml)


class RootDSEParseTests(unittest.TestCase):
    def test_parse_root_dse_reads_top_children(self) -> None:
        item = soap.parse_root_dse(envelope(root_dse_top()))
        self.assertEqual(
            item.attributes["dnsHostName"], ["dc01.corp.local"]
        )
        self.assertEqual(
            item.attributes["defaultNamingContext"], ["DC=corp,DC=local"]
        )
        self.assertEqual(item.first("dnsHostName"), "dc01.corp.local")
        # The rootDSE has no distinguishedName of its own.
        self.assertEqual(item.dn, "")

    def test_parse_root_dse_multi_valued_attributes(self) -> None:
        item = soap.parse_root_dse(envelope(root_dse_top()))
        self.assertEqual(
            item.attributes["namingContexts"],
            ["DC=corp,DC=local", "CN=Configuration,DC=corp,DC=local"],
        )
        self.assertEqual(len(item.attributes["supportedCapabilities"]), 2)

    def test_parse_root_dse_accepts_unprefixed_top(self) -> None:
        body = "<top><addata:dnsHostName><ad:value>dc01.corp.local</ad:value></addata:dnsHostName></top>"
        item = soap.parse_root_dse(envelope(body))
        self.assertEqual(item.first("dnsHostName"), "dc01.corp.local")

    def test_parse_root_dse_plain_text_attribute_values(self) -> None:
        body = "<addata:top><addata:vendorName>Microsoft Corporation</addata:vendorName></addata:top>"
        item = soap.parse_root_dse(envelope(body))
        self.assertEqual(item.attributes["vendorName"], ["Microsoft Corporation"])

    def test_parse_root_dse_distinguished_name_sets_dn(self) -> None:
        body = (
            "<addata:top>"
            '<addata:distinguishedName LdapSyntax="DSDNString">'
            '<ad:value xsi:type="xsd:string">DC=corp,DC=local</ad:value>'
            "</addata:distinguishedName>"
            "</addata:top>"
        )
        item = soap.parse_root_dse(envelope(body))
        self.assertEqual(item.dn, "DC=corp,DC=local")


class PullParseTests(unittest.TestCase):
    def test_parse_pull_class_named_items(self) -> None:
        items, context, end = soap.parse_pull_response(
            envelope(pull_response_body(("domainDNS", "user")))
        )
        self.assertEqual(context, "ctx-2")
        self.assertFalse(end)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].dn, "DC=corp,DC=local")
        self.assertEqual(items[0].first("name"), "corp")
        self.assertEqual(items[1].dn, "CN=Alice,OU=Staff,DC=corp,DC=local")
        self.assertEqual(items[1].first("sAMAccountName"), "alice")

    def test_parse_pull_does_not_depend_on_item_tag_name(self) -> None:
        items, _, _ = soap.parse_pull_response(
            envelope(pull_response_body(("domainDNS", "user")))
        )
        # Neither object class is named "item", yet both must be parsed.
        self.assertTrue(all(isinstance(i, soap.ObjectItem) for i in items))
        self.assertEqual(
            [i.attributes.get("distinguishedName", [""])[0] for i in items],
            ["DC=corp,DC=local", "CN=Alice,OU=Staff,DC=corp,DC=local"],
        )

    def test_parse_pull_decodes_binary_class_item_attribute(self) -> None:
        items, _, _ = soap.parse_pull_response(
            envelope(pull_response_body(("domainDNS", "user")))
        )
        self.assertEqual(items[1].attributes["objectSid"][0], b"S-1-5-21")

    def test_parse_pull_end_of_sequence(self) -> None:
        items, context, end = soap.parse_pull_response(
            envelope(pull_response_body(("user",), context="ctx-9", end=True))
        )
        self.assertTrue(end)
        self.assertEqual(context, "ctx-9")
        self.assertEqual(len(items), 1)

    def test_parse_pull_empty_items(self) -> None:
        body = (
            "<wsen:PullResponse><wsen:EnumerationContext>ctx-1</wsen:EnumerationContext>"
            "<wsen:Items/></wsen:PullResponse>"
        )
        items, context, end = soap.parse_pull_response(envelope(body))
        self.assertEqual(items, [])
        self.assertEqual(context, "ctx-1")
        self.assertFalse(end)


class FaultAndMalformedTests(unittest.TestCase):
    def test_parse_pull_missing_pull_response_raises_adws_error(self) -> None:
        with self.assertRaises(soap.ADWSError):
            soap.parse_pull_response(envelope("<wsen:EnumerateResponse/>"))

    def test_parse_pull_missing_body_raises_adws_error(self) -> None:
        xml = f'<s:Envelope xmlns:s="{soap.NS["s"]}"><s:Header/></s:Envelope>'
        with self.assertRaises(soap.ADWSError):
            soap.parse_pull_response(xml)

    def test_parse_root_dse_missing_top_raises_adws_error(self) -> None:
        with self.assertRaises(soap.ADWSError):
            soap.parse_root_dse(envelope("<wsen:EnumerateResponse/>"))

    def test_parse_root_dse_empty_body_raises_adws_error(self) -> None:
        with self.assertRaises(soap.ADWSError):
            soap.parse_root_dse(envelope(""))

    def test_parse_root_dse_missing_body_raises_adws_error(self) -> None:
        xml = f'<s:Envelope xmlns:s="{soap.NS["s"]}"><s:Header/></s:Envelope>'
        with self.assertRaises(soap.ADWSError):
            soap.parse_root_dse(xml)

    def test_missing_pull_response_with_fault_raises_invalid_property(self) -> None:
        with self.assertRaises(soap.ADWSInvalidPropertyError):
            soap.parse_pull_response(invalid_property_fault())

    def test_missing_top_with_fault_raises_invalid_property(self) -> None:
        with self.assertRaises(soap.ADWSInvalidPropertyError):
            soap.parse_root_dse(invalid_property_fault())

    def test_invalid_xml_surfaces_element_tree_parse_error(self) -> None:
        # Truly malformed XML is not a protocol shape error: the standard
        # parser raises ET.ParseError before any ADWS-specific check runs.
        with self.assertRaises(ET.ParseError):
            soap.parse_root_dse("<not-closed")
        with self.assertRaises(ET.ParseError):
            soap.parse_pull_response("<not-closed")


class FakeSocket:
    def close(self) -> None:
        pass


class FakeNMF:
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.requests: list[str] = []

    def send(self, request: str) -> None:
        self.requests.append(request)

    def recv(self) -> str:
        if not self.responses:
            raise AssertionError("unexpected recv")
        return self.responses.pop(0)


class FakeConnection(ADWSConnection):
    def __init__(self, responses: list[str]) -> None:
        super().__init__(
            "dc01.corp.local", Credentials("CORP.LOCAL", "alice", password="x")
        )
        self.fake_nmf = FakeNMF(responses)

    def _new_channel(self, resource: str, *, anonymous: bool = False):
        return FakeSocket(), self.fake_nmf


class QueryFaultPropagationTests(unittest.TestCase):
    def test_query_preserves_invalid_property_error(self) -> None:
        conn = FakeConnection([invalid_property_fault()])
        with self.assertRaises(soap.ADWSInvalidPropertyError) as caught:
            conn.query("(objectClass=user)", ["sAMAccountName"], base_dn="DC=corp,DC=local")
        # The protocol error must not be swallowed or re-wrapped as transport.
        self.assertNotIsInstance(caught.exception, ADWSTransportError)
        self.assertEqual(caught.exception.invalid_property, "sAMAccountName")

    def test_query_rejects_invalid_property_even_on_pull(self) -> None:
        conn = FakeConnection(
            [
                envelope(
                    "<wsen:EnumerateResponse>"
                    "<wsen:EnumerationContext>ctx-1</wsen:EnumerationContext>"
                    "</wsen:EnumerateResponse>"
                ),
                invalid_property_fault(),
            ]
        )
        with self.assertRaises(soap.ADWSInvalidPropertyError):
            conn.query("(objectClass=user)", ["cn"], base_dn="DC=corp,DC=local")
        self.assertIn(soap.ACTION["pull"], conn.fake_nmf.requests[-1])


if __name__ == "__main__":
    unittest.main()
