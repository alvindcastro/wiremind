from unittest.mock import AsyncMock

import pytest

from wiremind.agents.dns_names import classify_name
from wiremind.agents.specialists import DNSAgent


@pytest.mark.parametrize("name", [
    # From the 2024 exercise capture. The old length rule flagged all of them.
    "_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.wiresharkworkshop.online",
    "DESKTOP-SKBR25F.wiresharkworkshop.online",
    "mobile.events.data.microsoft.com",
    "metadata.templates.cdn.office.net",
    # Random-looking parts that are normal
    "d3ag4hukkh62yn.cloudfront.net",
    "r3---sn-q4fl6n7sknle.googlevideo.com",
    "_ldap._tcp.a1b2c3d4-1234-4abc-9def-0123456789ab.domains._msdcs.corp.local",
    "prod-europe-west1-storage-frontend-cluster.example.com",
    "8.b.d.0.1.0.0.2.ip6.arpa",
    # Long but readable, and shapes that are not domains
    "thisisaverylongcompanyname.co.uk",
    "xn--80aaxitdbjk1c4b.xn--p1ai",
    "bbc.co.uk", "localhost", "WIN-9XK2QF7RTZP", "10.0.0.5", "", ".",
])
def test_normal_names_are_not_suspicious(name):
    assert classify_name(name) is None


@pytest.mark.parametrize("name, kind", [
    ("xjwqkzvbnmtr.com", "generated"),
    ("www.xjwqkzvbnmtr.com", "generated"),
    ("XJWQKZVBNMTR.co.uk.", "generated"),
    ("k3x9v7q2z8w1m4.net", "generated"),
    ("9f3ac27be1d04856.info", "generated"),
    ("mzxw6ytboi4dkmjsgq2tsnrwha3tmmzr.tunnel.example.com", "encoded"),
    ("4a6f686e20446f652c2070617373776f7264.example.com", "encoded"),
])
def test_random_names_are_suspicious(name, kind):
    assert classify_name(name) == kind


@pytest.mark.asyncio
async def test_each_suspicious_name_is_reported_once():
    def lookup(name, flow_id):
        return {"event": {"flow_id": flow_id, "questions": [{"name": name}], "rcode": "NOERROR"}}

    client = AsyncMock()
    client.get_dns.return_value = [
        lookup("xjwqkzvbnmtr.com", "flow-1"),
        lookup("XJWQKZVBNMTR.com", "flow-1"),  # the response repeats the question
        lookup("4a6f686e20446f652c2070617373776f7264.example.com", "flow-2"),
        lookup("mobile.events.data.microsoft.com", "flow-3"),
    ]
    findings = (await DNSAgent(client).run({"run_id": "run-1"}))["findings"]

    assert [(f["type"], f["flow_id"], f["mitre_refs"][0]["technique_id"]) for f in findings] == [
        ("DNS_DGA_SUSPICION", "flow-1", "T1568.002"),
        ("DNS_TUNNEL_SUSPICION", "flow-2", "T1071.004"),
    ]
