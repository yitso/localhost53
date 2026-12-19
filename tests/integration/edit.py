"""Change DNS policy through the authenticated editor in the gateway namespace."""
import http.client
import json
import pathlib
import sys

token = pathlib.Path(sys.argv[1]).read_text().strip()


def api(path, doc=None, status=200):
    conn = http.client.HTTPConnection("127.0.0.1", 8053, timeout=8)
    conn.request("GET" if doc is None else "POST", "/api/" + path,
                 None if doc is None else json.dumps(doc),
                 {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    response = conn.getresponse()
    body = response.read()
    conn.close()
    assert response.status == status, (response.status, body)
    return json.loads(body) if status == 200 else None


doc = api("config")
dns = doc["Config"]["dns"]
del dns["upstream"]
server = {"address": "198.51.100.10:5454", "type": "udp"}
dns["resolvers"] = [
    dict(server, name="local", egress="home"),
    dict(server, name="strict", egress="alt"),
    dict(server, name="flex", egress="alt", fallback="local"),
]
dns["default_resolver"] = "local"
dns["rules"] = [
    {"match": {"domain_suffix": ["split.test"]}, "resolver": "strict"},
    {"match": {"domain": ["backup.test"]}, "resolver": "flex"},
]
assert not api("config/validate", doc)["Restart"]
assert api("config/save", doc)["Revision"] != doc["Revision"]
api("config/save", doc, status=409)
assert api("status")["DNS"]["DefaultResolver"] == "local"
