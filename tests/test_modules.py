"""Offline tests for the object, collection, DNS and CLI layers."""

from __future__ import annotations

import base64
import json
import os
import struct
import tempfile
import unittest
import unittest.mock
import uuid

from impacket.ldap import ldaptypes as l
from impacket.ldap.ldaptypes import LDAP_SID

from adwsome import cli, collect, dns, objects, soap


def sid_bytes(canonical: str) -> bytes:
    sid = LDAP_SID()
    sid.fromCanonical(canonical)
    return sid.getData()


def guid_bytes(value: int = 1) -> bytes:
    return uuid.UUID(int=value).bytes_le


def _sid(canonical: str) -> l.LDAP_SID:
    sid = l.LDAP_SID()
    sid.fromCanonical(canonical)
    return sid


def security_descriptor(ace_type: int, mask: int, object_type: uuid.UUID) -> bytes:
    obj_ace = l.ACCESS_ALLOWED_OBJECT_ACE()
    obj_ace["Mask"] = l.ACCESS_MASK()
    obj_ace["Mask"]["Mask"] = mask
    obj_ace["Flags"] = 1
    obj_ace["ObjectType"] = object_type.bytes_le
    obj_ace["InheritedObjectType"] = b""
    obj_ace["Sid"] = _sid("S-1-5-21-1111-2222-3333-1104")
    ace = l.ACE()
    ace["AceType"] = ace_type
    ace["AceFlags"] = 0
    ace["Ace"] = obj_ace
    acl = l.ACL()
    acl["AclRevision"] = 4
    acl["Sbz1"] = 0
    acl["Sbz2"] = 0
    acl.aces = [ace]
    acl["AceCount"] = 1
    sd = l.SR_SECURITY_DESCRIPTOR()
    sd["Revision"] = b"\x01"
    sd["Sbz1"] = b"\x00"
    sd["Control"] = 0x8004
    sd["OwnerSid"] = _sid("S-1-5-32-544")
    sd["GroupSid"] = _sid("S-1-5-32-544")
    sd["Sacl"] = b""
    sd["Dacl"] = acl
    return sd.getData()


class FakeConnection:
    domain = "corp.local"
    base_dn = "DC=corp,DC=local"
    configuration_dn = "CN=Configuration,DC=corp,DC=local"
    schema_dn = "CN=Schema,CN=Configuration,DC=corp,DC=local"
    fqdn = "dc01.corp.local"
    port = 9389
    ldap_port = 389

    def __init__(self) -> None:
        self.created: list[tuple] = []
        self.puts: list[tuple] = []
        self.gets: dict[str, soap.ObjectItem] = {}
        self.queries: dict[str, list[soap.ObjectItem]] = {}

    def refresh_naming_contexts(self) -> None:
        pass

    def resolve_dn(self, identity: str) -> str:
        return identity

    def create(self, parent: str, rdn: str, attributes) -> str:
        dn = f"{rdn},{parent}"
        self.created.append((dn, list(attributes)))
        self.gets[dn] = soap.ObjectItem(dn, b"", {})
        return dn

    def put(self, dn, operation, attribute, values=(), xsi_type=None):
        self.puts.append((dn, operation, attribute, list(values), xsi_type))
        return True

    def get(self, dn, attributes=("*",)):
        if dn not in self.gets:
            raise soap.ADWSError(f"no such object: {dn}")
        return self.gets[dn]

    def query(self, ldap_filter, attributes, *, base_dn=None, scope="Subtree", limit=0, page_size=256):
        for key, items in self.queries.items():
            if ldap_filter == key or (key.endswith("*") and ldap_filter.startswith(key[:-1])):
                return items
        return []


class ObjectTests(unittest.TestCase):
    def test_encode_password_uses_quoted_utf16le(self) -> None:
        encoded = base64.b64decode(objects.encode_password("Secret1!"))
        self.assertEqual(encoded, '"Secret1!"'.encode("utf-16-le"))

    def test_xsd_types(self) -> None:
        self.assertEqual(objects.xsd_type_for("userAccountControl", [512]), "xsd:int")
        self.assertEqual(objects.xsd_type_for("objectSid", [b"x"]), "xsd:base64Binary")
        self.assertEqual(objects.xsd_type_for("servicePrincipalName", ["HOST/x"]), "xsd:string")

    def test_create_user_builds_uac_and_password(self) -> None:
        conn = FakeConnection()
        dn = objects.create_user(conn, "alice", password="P@ssw0rd", enabled=True, ou="Staff")
        self.assertEqual(dn, "CN=alice,OU=Staff,DC=corp,DC=local")
        attrs = {a[0]: a for a in conn.created[0][1]}
        self.assertEqual(int(attrs["userAccountControl"][2][0]), 0x200 | 0x10000)
        self.assertEqual(attrs["userPrincipalName"][2][0], "alice@corp.local")
        self.assertEqual(base64.b64decode(attrs["unicodePwd"][2][0]), '"P@ssw0rd"'.encode("utf-16-le"))

    def test_create_computer_uses_machine_account(self) -> None:
        conn = FakeConnection()
        dn = objects.create_computer(conn, "WS01")
        attrs = {a[0]: a for a in conn.created[0][1]}
        self.assertEqual(dn, "CN=WS01,CN=Computers,DC=corp,DC=local")
        self.assertEqual(attrs["sAMAccountName"][2][0], "WS01$")
        self.assertEqual(int(attrs["userAccountControl"][2][0]), 0x1000)
        self.assertIn("HOST/WS01", attrs["servicePrincipalName"][2])

    def test_create_group_scope_and_security_bits(self) -> None:
        conn = FakeConnection()
        objects.create_group(conn, "Ops", scope="universal", security=False)
        attrs = {a[0]: a for a in conn.created[0][1]}
        self.assertEqual(int(attrs["groupType"][2][0]), 0x8)

        conn = FakeConnection()
        objects.create_group(conn, "Admins", scope="domain", security=True)
        attrs = {a[0]: a for a in conn.created[0][1]}
        self.assertEqual(int(attrs["groupType"][2][0]), -2147483644)  # signed 32-bit

    def test_allow_ace_sets_mask_and_sid(self) -> None:
        ace = objects._allow_ace(_sid("S-1-5-21-1111-2222-3333-1104"))
        self.assertEqual(ace["Ace"]["Mask"]["Mask"], 983551)
        self.assertEqual(
            LDAP_SID(data=ace["Ace"]["Sid"]).formatCanonical(),
            "S-1-5-21-1111-2222-3333-1104",
        )

    def test_set_enabled_preserves_other_uac_bits(self) -> None:
        conn = FakeConnection()
        conn.gets["CN=a,DC=corp,DC=local"] = soap.ObjectItem(
            "CN=a,DC=corp,DC=local", b"", {"userAccountControl": [0x202]}
        )
        objects.set_enabled(conn, "CN=a,DC=corp,DC=local", True)
        _dn, op, attr, values, _ = conn.puts[-1]
        self.assertEqual((op, attr, values), ("replace", "userAccountControl", [0x200]))

    def test_set_spn_add_remove_clear(self) -> None:
        conn = FakeConnection()
        dn = "CN=a,DC=corp,DC=local"
        conn.gets[dn] = soap.ObjectItem(dn, b"", {"servicePrincipalName": ["HOST/old"]})
        objects.set_spn(conn, dn, ["HOST/new"])
        self.assertEqual(conn.puts[-1][1:4], ("add", "servicePrincipalName", ["HOST/new"]))
        objects.set_spn(conn, dn, ["HOST/old"], remove=True)
        self.assertEqual(conn.puts[-1][1:4], ("delete", "servicePrincipalName", ["HOST/old"]))
        objects.set_spn(conn, dn, [], clear=True)
        self.assertEqual(conn.puts[-1][1:4], ("replace", "servicePrincipalName", []))


class DnsTests(unittest.TestCase):
    def test_record_header_is_24_bytes_and_ttl_is_big_endian(self) -> None:
        raw = dns._record(1, b"\x0a\x00\x00\x01", ttl=300, serial=9)
        self.assertEqual(len(raw), 28)
        self.assertEqual(struct.unpack_from("<H", raw, 0)[0], 4)
        self.assertEqual(struct.unpack_from("<H", raw, 2)[0], 1)
        self.assertEqual(struct.unpack_from(">I", raw, 12)[0], 300)
        self.assertEqual(dns._record_ip(raw), "10.0.0.1")
        meta = dns._record_meta(raw)
        self.assertEqual(meta["ttl"], 300)
        self.assertEqual(meta["type"], "A")

    def test_relative_name(self) -> None:
        self.assertEqual(dns._relative_name("www.corp.local", "corp.local")[0], "www")
        self.assertEqual(dns._relative_name("corp.local", "corp.local")[0], "@")


class CollectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = FakeConnection()
        domain_sid = sid_bytes("S-1-5-21-1111-2222-3333")
        user_sid = sid_bytes("S-1-5-21-1111-2222-3333-1104")
        group_sid = sid_bytes("S-1-5-21-1111-2222-3333-512")
        computer_sid = sid_bytes("S-1-5-21-1111-2222-3333-1105")
        self.domain_sid = "S-1-5-21-1111-2222-3333"
        self.user_dn = "CN=Alice,OU=Staff,DC=corp,DC=local"
        self.group_dn = "CN=Domain Admins,CN=Users,DC=corp,DC=local"
        self.ou_dn = "OU=Staff,DC=corp,DC=local"
        self.gpo_dn = "CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=corp,DC=local"

        self.conn.queries["(objectClass=domain)"] = [
            soap.ObjectItem(
                "DC=corp,DC=local", guid_bytes(10),
                {
                    "name": ["corp"],
                    "objectSid": [domain_sid],
                    "objectGUID": [guid_bytes(10)],
                    "msDS-Behavior-Version": [7],
                    "whenCreated": ["20240101000000.0Z"],
                },
            )
        ]
        self.conn.queries["(|(objectClass=user)*"] = [
            soap.ObjectItem(self.user_dn, guid_bytes(11), {
                "distinguishedName": [self.user_dn], "objectSid": [user_sid],
                "objectGUID": [guid_bytes(11)], "objectClass": ["user", "person"],
                "sAMAccountName": ["alice"],
            }),
            soap.ObjectItem(self.group_dn, guid_bytes(12), {
                "distinguishedName": [self.group_dn], "objectSid": [group_sid],
                "objectGUID": [guid_bytes(12)], "objectClass": ["group"],
                "sAMAccountName": ["Domain Admins"],
            }),
            soap.ObjectItem(self.ou_dn, guid_bytes(13), {
                "distinguishedName": [self.ou_dn], "objectGUID": [guid_bytes(13)],
                "objectClass": ["organizationalUnit"], "sAMAccountName": [],
            }),
            soap.ObjectItem(self.gpo_dn, guid_bytes(14), {
                "distinguishedName": [self.gpo_dn], "objectGUID": [guid_bytes(14)],
                "objectClass": ["groupPolicyContainer"], "sAMAccountName": [],
            }),
        ]
        self.conn.queries["(objectClass=trustedDomain)"] = [
            soap.ObjectItem(
                "CN=forest.local,CN=System,DC=corp,DC=local", b"",
                {
                    "trustPartner": ["forest.local"],
                    "securityIdentifier": [sid_bytes("S-1-5-21-9-9-9")],
                    "trustDirection": [3],
                    "trustType": [2],
                    "trustAttributes": [0x8],
                },
            )
        ]
        self.conn.queries["(objectClass=organizationalUnit)"] = [
            soap.ObjectItem(self.ou_dn, guid_bytes(13), {
                "distinguishedName": [self.ou_dn], "objectGUID": [guid_bytes(13)],
                "name": ["Staff"],
                "gPLink": ["[LDAP://CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=corp,DC=local;2]"],
            })
        ]
        self.conn.queries["(&(objectClass=container)*"] = []
        self.conn.queries["(objectClass=groupPolicyContainer)"] = [
            soap.ObjectItem(self.gpo_dn, guid_bytes(14), {
                "distinguishedName": [self.gpo_dn], "objectGUID": [guid_bytes(14)],
                "displayName": ["Default Domain Policy"],
                "gPCFileSysPath": ["\\\\corp.local\\SYSVOL\\corp.local\\Policies\\{11111111-1111-1111-1111-111111111111}"],
            })
        ]
        self.conn.queries["(objectClass=group)"] = [
            soap.ObjectItem(self.group_dn, guid_bytes(12), {
                "distinguishedName": [self.group_dn], "objectSid": [group_sid],
                "objectGUID": [guid_bytes(12)], "name": ["Domain Admins"],
                "member": [self.user_dn],
            })
        ]
        self.conn.queries["(&(objectCategory=person)*"] = [
            soap.ObjectItem(self.user_dn, guid_bytes(11), {
                "distinguishedName": [self.user_dn], "objectSid": [user_sid],
                "objectGUID": [guid_bytes(11)], "name": ["Alice"],
                "sAMAccountName": ["alice"], "userAccountControl": [512],
                "primaryGroupID": [513],
                "sIDHistory": [sid_bytes("S-1-5-21-1111-2222-3333-9999")],
            })
        ]
        self.conn.queries["(objectClass=computer)"] = [
            soap.ObjectItem("CN=WS01,CN=Computers,DC=corp,DC=local", guid_bytes(15), {
                "distinguishedName": ["CN=WS01,CN=Computers,DC=corp,DC=local"],
                "objectSid": [computer_sid], "objectGUID": [guid_bytes(15)],
                "name": ["WS01"], "sAMAccountName": ["WS01$"],
                "userAccountControl": [4096], "primaryGroupID": [515],
            })
        ]

    def test_collect_writes_bloodhound_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            counts = collect.collect(self.conn, tmp, prefix="test")
            self.assertEqual(counts["users"], 1)
            self.assertEqual(counts["computers"], 1)
            path = os.path.join(tmp, "test_users.json")
            with open(path, encoding="utf-8") as fh:
                payload = json.load(fh)
            self.assertEqual(payload["meta"]["type"], "users")
            self.assertEqual(payload["meta"]["version"], 6)
            user = payload["data"][0]
            self.assertIn("ObjectIdentifier", user)
            self.assertEqual(user["ObjectIdentifier"], "S-1-5-21-1111-2222-3333-1104")
            self.assertEqual(user["PrimaryGroupSID"], "S-1-5-21-1111-2222-3333-513")
            self.assertEqual(user["HasSIDHistory"], ["S-1-5-21-1111-2222-3333-9999"])

            with open(os.path.join(tmp, "test_ous.json"), encoding="utf-8") as fh:
                ous = json.load(fh)
            self.assertEqual(
                ous["data"][0]["Links"],
                [{"IsEnforced": True, "GUID": str(uuid.UUID(int=14)).upper()}],
            )

            with open(os.path.join(tmp, "test_domains.json"), encoding="utf-8") as fh:
                domains = json.load(fh)
            trust = domains["data"][0]["Trusts"][0]
            self.assertEqual(trust["TargetDomainName"], "FOREST.LOCAL")
            self.assertTrue(trust["IsTransitive"])
            self.assertEqual(trust["TrustDirection"], "Bidirectional")

            with open(os.path.join(tmp, "test_groups.json"), encoding="utf-8") as fh:
                groups = json.load(fh)
            self.assertEqual(
                groups["data"][0]["Members"],
                [{"ObjectIdentifier": "S-1-5-21-1111-2222-3333-1104", "ObjectType": "User"}],
            )

    def test_collect_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            collect.collect(self.conn, tmp, prefix="z", zip_output=True)
            self.assertTrue(os.path.exists(os.path.join(tmp, "zbloodhound.zip")))


class CollectorHelperTests(unittest.TestCase):
    def test_acl_protected_control_bit(self) -> None:
        item = soap.ObjectItem("CN=x", b"", {})
        self.assertFalse(collect._is_acl_protected(item))
        sd = objects._empty_sd()
        sd["Control"] = sd["Control"] | collect._SE_DACL_PROTECTED
        item.attributes["nTSecurityDescriptor"] = [sd.getData()]
        self.assertTrue(collect._is_acl_protected(item))

    def test_acl_object_guid_rights_and_deny_filtering(self) -> None:
        add_member = uuid.UUID("bf9679c0-0de6-11d0-a285-00aa003049e2")
        item = soap.ObjectItem(
            "CN=g,DC=corp,DC=local", b"", {"nTSecurityDescriptor": [security_descriptor(0x05, 0x20, add_member)]}
        )
        aces = collect._parse_acl(item, {}, "group")
        self.assertIn("AddMember", [a["RightName"] for a in aces])
        self.assertIn("Owns", [a["RightName"] for a in aces])

        denied = soap.ObjectItem(
            "CN=g,DC=corp,DC=local", b"", {"nTSecurityDescriptor": [security_descriptor(0x01, 0x20, add_member)]}
        )
        denied_aces = collect._parse_acl(denied, {}, "group")
        self.assertEqual([a for a in denied_aces if a["RightName"] != "Owns"], [])

    def test_acl_class_gating_and_invalid_rights(self) -> None:
        key_cred = uuid.UUID("5b47d60f-6090-40b2-9f37-2a4de88f3063")
        item = soap.ObjectItem(
            "CN=g,DC=corp,DC=local", b"",
            {"nTSecurityDescriptor": [security_descriptor(0x05, 0x20, key_cred)]},
        )
        aces = collect._parse_acl(item, {}, "group")
        self.assertNotIn("AddKeyCredentialLink", [a["RightName"] for a in aces])

        unknown_ext = uuid.UUID("11111111-2222-3333-4444-555555555555")
        item = soap.ObjectItem(
            "CN=g,DC=corp,DC=local", b"",
            {"nTSecurityDescriptor": [security_descriptor(0x05, 0x100, unknown_ext)]},
        )
        aces = collect._parse_acl(item, {}, "group")
        self.assertNotIn("ExtendedRight", [a["RightName"] for a in aces])

        item = soap.ObjectItem(
            "CN=g,DC=corp,DC=local", b"",
            {"nTSecurityDescriptor": [security_descriptor(0x05, 0x10000, uuid.UUID(int=0))]},
        )
        aces = collect._parse_acl(item, {}, "group")
        self.assertNotIn("Delete", [a["RightName"] for a in aces])

    def test_delegation_targets_are_typed_principals(self) -> None:
        sid = "S-1-5-21-1111-2222-3333-1105"
        item = soap.ObjectItem(
            "CN=alice,DC=corp,DC=local", b"",
            {"msDS-AllowedToDelegateTo": ["HOST/WS01.corp.local"]},
        )
        result = collect._delegation_targets(
            item, {"WS01.CORP.LOCAL": sid, "WS01": sid}, {sid: "Computer"}
        )
        self.assertEqual(
            result,
            [{"ObjectIdentifier": sid, "ObjectType": "Computer"}],
        )

    def test_contained_by_uses_parent_identifier(self) -> None:
        parent = "OU=Staff,DC=corp,DC=local"
        child = "CN=alice,OU=Staff,DC=corp,DC=local"
        result = collect._contained_by(
            child, {parent: "11111111-1111-1111-1111-111111111111"}, {parent: "OU"}
        )
        self.assertEqual(
            result,
            {
                "ObjectIdentifier": "11111111-1111-1111-1111-111111111111",
                "ObjectType": "OU",
            },
        )

    def test_gplink_parsing(self) -> None:
        gpo = "CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=corp,DC=local"
        item = soap.ObjectItem("OU=x", b"", {"gPLink": [f"[LDAP://{gpo};2]"]})
        self.assertEqual(
            collect._gplink_links(item, {gpo: "11111111-1111-1111-1111-111111111111"}),
            [{"IsEnforced": True, "GUID": "11111111-1111-1111-1111-111111111111"}],
        )


class CliParserTests(unittest.TestCase):
    def test_global_flags_after_module(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args([
            "query", "-dc", "dc01.corp.local", "-d", "CORP", "-u", "alice",
            "-p", "secret", "-f", "(objectClass=user)", "--attrs", "cn",
        ])
        self.assertEqual(args.module, "query")
        self.assertEqual(args.target, "dc01.corp.local")
        self.assertEqual(args.filter, "(objectClass=user)")
        self.assertEqual(args.password, "secret")

    def test_make_connection_kerberos_with_nt_hash(self) -> None:
        captured = {}

        class FakeConn:
            def __init__(self, target, creds, **kwargs):
                captured["creds"] = creds

            def root_dse(self):
                return {}

        parser = cli.build_parser()
        args = parser.parse_args([
            "info", "-dc", "dc01.corp.local", "-d", "CORP", "-u", "alice",
            "-k", "-H", "00112233445566778899aabbccddeeff",
        ])
        original = cli.ADWSConnection
        cli.ADWSConnection = FakeConn
        try:
            with unittest.mock.patch.object(cli.os, "environ", {}):
                cli.make_connection(args)
        finally:
            cli.ADWSConnection = original
        self.assertEqual(captured["creds"].auth, "kerberos")
        self.assertEqual(captured["creds"].nt_hash, "00112233445566778899aabbccddeeff")

    def test_make_connection_host_port_and_aes(self) -> None:
        captured = {}

        class FakeConn:
            def __init__(self, target, creds, **kwargs):
                captured["target"] = target
                captured["creds"] = creds
                captured["kwargs"] = kwargs

            def root_dse(self):
                return {}

        parser = cli.build_parser()
        args = parser.parse_args([
            "info", "-dc", "dc01.corp.local:9443", "-d", "CORP", "-u", "alice",
            "--aes-key", "00112233445566778899aabbccddeeff",
        ])
        original = cli.ADWSConnection
        cli.ADWSConnection = FakeConn
        try:
            with unittest.mock.patch.object(cli.os, "environ", {}):
                cli.make_connection(args)
        finally:
            cli.ADWSConnection = original
        self.assertEqual(captured["target"], "dc01.corp.local")
        self.assertEqual(captured["kwargs"]["port"], 9443)
        self.assertEqual(captured["creds"].auth, "kerberos")
        self.assertEqual(captured["creds"].aes_key, "00112233445566778899aabbccddeeff")
        self.assertEqual(args.port, 9443)

    def test_impacket_target_normalisation(self) -> None:
        argv = cli.normalize_argv(["CORP/alice:secret@dc01.corp.local", "info"])
        self.assertEqual(
            argv,
            ["-t", "dc01.corp.local", "-u", "alice", "-p", "secret", "-d", "CORP", "info"],
        )


if __name__ == "__main__":
    unittest.main()
