"""Offline unit tests for the rovnaki SOAP layer."""

from __future__ import annotations

import base64
import unittest

from rovnaki import soap


class BuilderTests(unittest.TestCase):
    def test_enumerate_targets_enumeration_endpoint(self) -> None:
        xml = soap.enumerate_request(
            "dc01.corp.local", "DC=corp,DC=local", "(&(objectClass=user)(cn=a))",
            ["distinguishedName", "sAMAccountName", "*"],
        )
        self.assertIn(soap.ACTION["enumerate"], xml)
        self.assertIn("Windows/Enumeration", xml)
        self.assertIn("&amp;", xml)  # filter escaped
        self.assertIn("ad:all", xml)
        self.assertIn("addata:sAMAccountName", xml)
        self.assertIn("adlq:Scope>Subtree", xml)

    def test_pull_uses_sd_flags_control(self) -> None:
        xml = soap.pull_request("dc01.corp.local", "ctx-1")
        self.assertIn("ctx-1", xml)
        self.assertIn("1.2.840.113556.1.4.801", xml)
        self.assertIn(soap.SD_FLAGS_CONTROL, xml)
        self.assertIn("<wsen:MaxElements>256</wsen:MaxElements>", xml)

    def test_get_has_object_reference(self) -> None:
        xml = soap.get_request("dc01.corp.local", "CN=A,DC=corp,DC=local", ["cn"])
        self.assertIn(soap.ACTION["get"], xml)
        self.assertIn("objectReferenceProperty", xml)
        self.assertIn("CN=A,DC=corp,DC=local", xml)
        self.assertIn("addata:cn", xml)

    def test_delete_has_empty_body(self) -> None:
        xml = soap.delete_request("dc01.corp.local", "CN=A,DC=corp,DC=local")
        self.assertIn(soap.ACTION["delete"], xml)
        self.assertIn("objectReferenceProperty", xml)

    def test_modify_add_requires_values(self) -> None:
        with self.assertRaises(ValueError):
            soap.modify_xml("add", "cn")

    def test_modify_delete_without_values_clears_attribute(self) -> None:
        xml = soap.modify_xml("delete", "servicePrincipalName")
        self.assertIn('Operation="delete"', xml)
        self.assertNotIn("<ad:value", xml)
        self.assertIn(soap.PERMISSIVE_MODIFY_CONTROL, xml)

    def test_modify_replace_escapes_values(self) -> None:
        xml = soap.modify_xml("replace", "description", ["a<b&c"])
        self.assertIn("a&lt;b&amp;c", xml)

    def test_create_has_rdn_and_parent(self) -> None:
        xml = soap.add_request_xml(
            "OU=Staff,DC=corp,DC=local",
            "CN=Alice",
            [("objectClass", "xsd:string", ["user", "top"])],
        )
        self.assertIn("ad:relativeDistinguishedName", xml)
        self.assertIn("CN=Alice", xml)
        self.assertIn("ad:container-hierarchy-parent", xml)
        self.assertIn("OU=Staff,DC=corp,DC=local", xml)

    def test_create_uses_resourcefactory_action_and_endpoint(self) -> None:
        xml = soap.create_request(
            "dc01.corp.local",
            soap.add_request_xml("CN=Computers,DC=corp,DC=local", "CN=X", [("objectClass", "xsd:string", ["computer"])]),
        )
        self.assertIn("ws/2004/09/transfer/Create", xml)
        self.assertIn("Windows/ResourceFactory", xml)

    def test_adcap_targets_account_management(self) -> None:
        xml = soap.adcap_translate_name(
            "dc01.corp.local", ["CN=A,DC=corp,DC=local"], "DistinguishedName", "CanonicalName"
        )
        self.assertIn("CustomActions/AccountManagement/TranslateName", xml)
        self.assertIn("TranslateNameRequest", xml)
        self.assertIn("ca:Server", xml)
        self.assertIn("FormatOffered>DistinguishedName", xml)
        self.assertIn(
            "net.tcp://dc01.corp.local:9389/ActiveDirectoryWebServices/Windows/AccountManagement",
            xml,
        )


class ParserTests(unittest.TestCase):
    ENVELOPE = (
        '<s:Envelope xmlns:s="{s}" xmlns:a="{a}"><s:Body>{body}</s:Body></s:Envelope>'
    ).format(s=soap.NS["s"], a=soap.NS["wsa"], body="{body}")

    def envelope(self, body: str) -> str:
        return self.ENVELOPE.format(body=body)

    def test_parse_fault(self) -> None:
        xml = self.envelope(
            '<s:Fault><s:Code><s:Value>s:Receiver</s:Value>'
            '<s:Subcode><s:Value>ad:InvalidProperty</s:Value></s:Subcode></s:Code>'
            '<s:Reason><s:Text xml:lang="en">bad attribute</s:Text></s:Reason>'
            '</s:Fault>'
        )
        fault = soap.parse_fault(xml)
        self.assertIsInstance(fault, soap.ADWSInvalidPropertyError)

    def test_parse_fault_referral(self) -> None:
        xml = self.envelope(
            '<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code>'
            '<s:Reason><s:Text>referral</s:Text></s:Reason>'
            '<s:Detail><ad:value xmlns:ad="http://schemas.microsoft.com/2008/1/ActiveDirectory">ldap://dc02.corp.local/CN=A,DC=corp,DC=local</ad:value>'
            '</s:Detail></s:Fault>'
        )
        fault = soap.parse_fault(xml)
        self.assertIsInstance(fault, soap.ADWSReferralError)
        self.assertEqual(fault.referral_dc, "dc02.corp.local")

    def test_parse_enumerate(self) -> None:
        xml = self.envelope(
            '<wsen:EnumerateResponse xmlns:wsen="%s"><wsen:EnumerationContext>ctx</wsen:EnumerationContext>'
            '</wsen:EnumerateResponse>' % soap.NS["wsen"]
        )
        context, end = soap.parse_enumerate_response(xml)
        self.assertEqual(context, "ctx")
        self.assertFalse(end)

    def test_parse_pull_items_and_binary(self) -> None:
        sid = base64.b64encode(b"\x01\x02\x03\x04").decode()
        body = (
            '<wsen:PullResponse xmlns:wsen="%s" xmlns:addata="%s" xmlns:ad="%s" '
            'xmlns:xsi="%s"><wsen:EnumerationContext>ctx</wsen:EnumerationContext>'
            '<wsen:Items><addata:item>'
            '<addata:distinguishedName LdapSyntax="DSDNString">'
            '<ad:value xsi:type="xsd:string">CN=Alice,DC=corp,DC=local</ad:value>'
            '</addata:distinguishedName>'
            '<addata:objectSid LdapSyntax="Sid">'
            '<ad:value xsi:type="xsd:base64Binary">%s</ad:value></addata:objectSid>'
            '</addata:item></wsen:Items><wsen:EndOfSequence/>'
            '</wsen:PullResponse>'
        ) % (soap.NS["wsen"], soap.NS["addata"], soap.NS["ad"], soap.NS["xsi"], sid)
        items, context, end = soap.parse_pull_response(self.envelope(body))
        self.assertEqual(context, "ctx")
        self.assertTrue(end)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].dn, "CN=Alice,DC=corp,DC=local")
        self.assertEqual(items[0].attributes["objectSid"][0], b"\x01\x02\x03\x04")

    def test_parse_get_response(self) -> None:
        body = (
            '<da:BaseObjectSearchResponse xmlns:da="%s" xmlns:addata="%s" xmlns:ad="%s" '
            'xmlns:xsi="%s">'
            '<da:PartialAttribute><addata:distinguishedName LdapSyntax="DSDNString">'
            '<ad:value xsi:type="xsd:string">CN=John,DC=example,DC=com</ad:value>'
            '</addata:distinguishedName></da:PartialAttribute>'
            '<da:PartialAttribute><addata:cn LdapSyntax="UnicodeString">'
            '<ad:value xsi:type="xsd:string">John</ad:value></addata:cn>'
            '</da:PartialAttribute></da:BaseObjectSearchResponse>'
        ) % (soap.NS["da"], soap.NS["addata"], soap.NS["ad"], soap.NS["xsi"])
        item = soap.parse_get_response(self.envelope(body))
        self.assertEqual(item.dn, "CN=John,DC=example,DC=com")
        self.assertEqual(item.first("cn"), "John")

    def test_parse_translate(self) -> None:
        body = (
            '<ca:TranslateNameResponse xmlns:ca="%s" xmlns:sera="%s">'
            '<ca:NameTranslateResult><ca:ActiveDirectoryNameTranslateResult>'
            '<ca:Name>corp.local/Users/Alice</ca:Name><ca:Result>0</ca:Result>'
            '</ca:ActiveDirectoryNameTranslateResult></ca:NameTranslateResult>'
            '</ca:TranslateNameResponse>'
        ) % (soap.NS["ca"], soap.NS["sera"])
        results = soap.parse_translate_response(self.envelope(body))
        self.assertEqual(results, [("corp.local/Users/Alice", 0)])


class EmptyResponseTests(unittest.TestCase):
    ENVELOPE = (
        '<s:Envelope xmlns:s="%s"><s:Body>%s</s:Body></s:Envelope>'
    )

    def envelope(self, body: str) -> str:
        return self.ENVELOPE % (soap.NS["s"], body)

    def test_put_response_and_empty_body_are_success(self) -> None:
        wst = soap.NS["wst"]
        put = self.envelope(f'<wst:PutResponse xmlns:wst="{wst}"/>')
        self.assertTrue(
            soap.parse_empty(put, "ModifyResponse", allow_empty=True, response_names=("PutResponse",))
        )
        self.assertTrue(
            soap.parse_empty(
                self.envelope(""), "ModifyResponse", allow_empty=True, response_names=("PutResponse",)
            )
        )

    def test_adcap_still_requires_named_response(self) -> None:
        with self.assertRaises(soap.ADWSError):
            soap.parse_empty(self.envelope(""), "SetPasswordResponse")


if __name__ == "__main__":
    unittest.main()
