"""Offline tests for the ADWS connection orchestration layer."""

from __future__ import annotations

import unittest

from adwsome import soap
from adwsome.connection import ADWSConnection, Credentials

NS = (
    'xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration" '
    'xmlns:ad="http://schemas.microsoft.com/2008/1/ActiveDirectory" '
    'xmlns:addata="http://schemas.microsoft.com/2008/1/ActiveDirectory/Data" '
    'xmlns:da="http://schemas.microsoft.com/2006/11/IdentityManagement/DirectoryAccess"'
)


def envelope(body: str) -> str:
    return f"<s:Envelope {NS}><s:Body>{body}</s:Body></s:Envelope>"


def enumerate_response(context: str = "ctx-1", end: bool = False) -> str:
    eos = "<wsen:EndOfSequence/>" if end else ""
    return envelope(
        f"<wsen:EnumerateResponse><wsen:EnumerationContext>{context}</wsen:EnumerationContext>"
        f"{eos}</wsen:EnumerateResponse>"
    )


def pull_response(items: list[str], context: str = "ctx-1", end: bool = False) -> str:
    body = "".join(items)
    eos = "<wsen:EndOfSequence/>" if end else ""
    return envelope(
        f"<wsen:PullResponse><wsen:EnumerationContext>{context}</wsen:EnumerationContext>"
        f"<wsen:Items>{body}</wsen:Items>{eos}</wsen:PullResponse>"
    )


def item(dn: str, cn: str) -> str:
    return (
        "<wsen:item>"
        f"<addata:distinguishedName LdapSyntax=\"DSDNString\"><ad:value>{dn}</ad:value></addata:distinguishedName>"
        f"<addata:cn LdapSyntax=\"String\"><ad:value>{cn}</ad:value></addata:cn>"
        "</wsen:item>"
    )


def get_response(dn: str) -> str:
    return envelope(
        "<da:BaseObjectSearchResponse>"
        "<da:PartialAttribute>"
        f"<addata:distinguishedName LdapSyntax=\"DSDNString\"><ad:value>{dn}</ad:value></addata:distinguishedName>"
        "</da:PartialAttribute>"
        "</da:BaseObjectSearchResponse>"
    )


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
    def __init__(self, responses: list[str], *, port: int = 9389) -> None:
        super().__init__(
            "dc01.corp.local", Credentials("CORP.LOCAL", "alice", password="x"), port=port
        )
        self.fake_nmf = FakeNMF(responses)
        self.resources: list[str] = []

    def _new_channel(self, resource: str, *, anonymous: bool = False):
        self.resources.append(resource)
        return FakeSocket(), self.fake_nmf


class QueryTests(unittest.TestCase):
    def test_query_pulls_and_returns_items(self) -> None:
        conn = FakeConnection(
            [
                enumerate_response("ctx-1"),
                pull_response([item("CN=A,DC=corp,DC=local", "A")], "ctx-2", end=False),
                pull_response([item("CN=B,DC=corp,DC=local", "B")], "ctx-2", end=True),
            ]
        )
        items = conn.query("(objectClass=user)", ["cn"], base_dn="DC=corp,DC=local")
        self.assertEqual([i.dn for i in items], ["CN=A,DC=corp,DC=local", "CN=B,DC=corp,DC=local"])
        self.assertEqual([i.attributes["cn"] for i in items], [["A"], ["B"]])
        self.assertEqual(len(conn.fake_nmf.requests), 3)
        self.assertIn(soap.ACTION["enumerate"], conn.fake_nmf.requests[0])
        self.assertIn(soap.ACTION["pull"], conn.fake_nmf.requests[1])
        self.assertIn("ctx-1", conn.fake_nmf.requests[1])
        self.assertIn("ctx-2", conn.fake_nmf.requests[2])

    def test_query_limit_releases_context(self) -> None:
        conn = FakeConnection(
            [
                enumerate_response("ctx-1"),
                pull_response(
                    [item("CN=A,DC=corp,DC=local", "A"), item("CN=B,DC=corp,DC=local", "B")],
                    "ctx-2",
                    end=False,
                ),
                envelope(""),  # release response, ignored by query()
            ]
        )
        items = conn.query("(objectClass=user)", ["cn"], limit=1)
        self.assertEqual(len(items), 1)
        self.assertEqual(conn.fake_nmf.requests[-1].count(soap.ACTION["release"]), 1)

    def test_get_response_is_parsed(self) -> None:
        conn = FakeConnection([get_response("CN=A,DC=corp,DC=local")])
        item_obj = conn.get("CN=A,DC=corp,DC=local", ["distinguishedName"])
        self.assertEqual(item_obj.dn, "CN=A,DC=corp,DC=local")

    def test_custom_port_rewrites_endpoint(self) -> None:
        conn = FakeConnection([get_response("CN=A,DC=corp,DC=local")], port=9443)
        conn.get("CN=A,DC=corp,DC=local", ["cn"])
        self.assertIn(":9443/", conn.fake_nmf.requests[0])
        self.assertNotIn(":9389/", conn.fake_nmf.requests[0])

    def test_query_custom_port_applies_to_enumerate_and_pull(self) -> None:
        conn = FakeConnection(
            [
                enumerate_response("ctx-1"),
                pull_response([item("CN=A,DC=corp,DC=local", "A")], "ctx-1", end=True),
            ],
            port=9443,
        )
        conn.query("(objectClass=user)", ["cn"], base_dn="DC=corp,DC=local")
        self.assertEqual(len(conn.fake_nmf.requests), 2)
        for request in conn.fake_nmf.requests:
            self.assertIn(":9443/", request)
            self.assertNotIn(":9389/", request)


if __name__ == "__main__":
    unittest.main()
