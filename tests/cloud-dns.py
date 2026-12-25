"""lib/dns.nix's records, planned and applied by the real OpenTofu and Cloudflare provider
against a stand-in for Cloudflare's API on 127.0.0.1.

    python3 cloud-dns.py <main.tf.json> <the same, with adopt>     # tofu on PATH
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PLAIN, ADOPTING = (json.loads(Path(p).read_text()) for p in sys.argv[1:3])
COM, NET = "1" * 32, "2" * 32
ZONES = {COM: "example.com", NET: "example.net"}
TUNNEL = "00000000-0000-4000-8000-000000000020"
NOW = "2026-01-01T00:00:00Z"
failures: list[str] = []


def check(what: str, ok: bool, detail: object = "") -> None:
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {detail}"))
    if not ok:
        failures.append(what)


class Cloudflare:
    def __init__(self, records: list[dict]):
        self.records: dict[str, dict] = {}
        self.unknown: list[str] = []
        self.n = 0
        for r in records:
            self.add(r["zone"], {k: v for k, v in r.items() if k != "zone"})

    def add(self, zone: str, r: dict) -> dict:
        self.n += 1
        rid = f"{self.n:032x}"
        self.records[rid] = {"id": rid, "zone": zone}
        return self.put(rid, r)

    def put(self, rid: str, r: dict) -> dict:
        old = self.records[rid]
        d = r.get("data") or {}
        content = r.get("content") or (f"{d.get('weight')} {d.get('port')} {d.get('target')}" if d else "")
        new = {"ttl": 1, "proxied": False, "comment": None, "tags": [], "settings": {}, "meta": {}, "proxiable": False,
               "created_on": NOW, "modified_on": NOW, **{k: v for k, v in r.items() if v is not None}, "content": content}
        self.records[rid] = new | {"id": rid, "zone": old["zone"]}
        return self.show(rid)

    def show(self, rid: str) -> dict:
        return {k: v for k, v in self.records[rid].items() if k != "zone"}


def handler(cf: Cloudflare):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def answer(self, result: object, code: int = 200) -> None:
            body: dict = {"success": code == 200, "errors": [] if code == 200 else [{"code": 1, "message": "no"}], "messages": [], "result": result}
            if isinstance(result, list):
                body["result_info"] = {"page": 1, "per_page": 100, "count": len(result), "total_count": len(result), "total_pages": 1}
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def body(self) -> dict:
            return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "{}")

        def handle_any(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            page = int(q.get("page", ["1"])[0])
            if u.path == "/zones" and self.command == "GET":
                name = q.get("name", [""])[0]
                return self.answer([{"id": z, "name": n, "account": {"id": "0" * 32}} for z, n in ZONES.items() if n == name and page == 1])
            if m := re.fullmatch(r"/zones/(\w+)", u.path):
                return self.answer({"id": m[1], "name": ZONES[m[1]], "account": {"id": "0" * 32}})
            if m := re.fullmatch(r"/zones/(\w+)/dns_records", u.path):
                if self.command == "POST":
                    return self.answer(cf.add(m[1], self.body()))
                return self.answer([cf.show(i) for i, r in list(cf.records.items()) if r["zone"] == m[1] and page == 1])
            if m := re.fullmatch(r"/zones/(\w+)/dns_records/(\w+)", u.path):
                if self.command == "GET":
                    return self.answer(cf.show(m[2]))
                if self.command in ("PUT", "PATCH"):
                    return self.answer(cf.put(m[2], self.body()))
            if re.fullmatch(rf"/accounts/\w+/cfd_tunnel/{TUNNEL}", u.path) and self.command == "GET":
                return self.answer({"id": TUNNEL, "name": "by-hand", "account_tag": "0" * 32, "config_src": "local", "created_at": NOW, "status": "healthy", "tun_type": "cfd_tunnel", "remote_config": False, "metadata": {}, "connections": []})
            cf.unknown.append(f"{self.command} {self.path}")
            self.answer(None, 404)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    return H


class Site:
    """One site's working directory and the zones it is applied to."""

    def __init__(self, name: str, records: list[dict]):
        self.name, self.cf = name, Cloudflare(records)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.cf))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.work = Path(tempfile.mkdtemp(prefix=f"dns-{name}-"))

    def tofu(self, *args: str) -> str:
        env = dict(os.environ, HOME=str(self.work), TF_IN_AUTOMATION="1", TF_INPUT="0", CLOUDFLARE_API_TOKEN="x" * 40)
        p = subprocess.run(["tofu", *args], cwd=self.work, env=env, text=True, capture_output=True, check=False)
        if p.returncode != 0:
            raise SystemExit(f"tofu {args[0]} ({self.name}) failed:\n{p.stdout}\n{p.stderr}\nunanswered: {self.cf.unknown}")
        return p.stdout + p.stderr

    def plan(self, config: dict) -> tuple[dict[str, list[str]], str]:
        cfg = json.loads(json.dumps(config))
        cfg["provider"]["cloudflare"] = {"base_url": f"http://127.0.0.1:{self.server.server_port}"}
        (self.work / "main.tf.json").write_text(json.dumps(cfg))
        self.tofu("init", "-input=false")
        text = self.tofu("plan", "-input=false", "-no-color", "-out=plan.bin")
        out: dict[str, list[str]] = {}
        for rc in json.loads(self.tofu("show", "-json", "plan.bin"))["resource_changes"]:
            address = rc["address"].removeprefix("cloudflare_dns_record.").removesuffix("[0]")
            out.setdefault("+".join(rc["change"]["actions"]), []).append(address)
            if rc["change"].get("importing"):
                out.setdefault("import", []).append(address)
        return out, text

    def apply(self) -> None:
        self.tofu("apply", "-input=false", "-no-color", "plan.bin")


SITE_TXT = [k for k in PLAIN["resource"]["cloudflare_dns_record"] if k.startswith("example_com_txt")]
DKIM = "cluster__domainkey_example_net_txt_dkim1"
MAIL = {k for k in PLAIN["resource"]["cloudflare_dns_record"] if k.endswith("example_net") or "example_net_" in k}
GOOGLE = {"zone": NET, "name": "example.net", "type": "MX", "content": "smtp.google.com", "priority": 1}


def dns(ch: dict[str, list[str]], verb: str) -> set[str]:
    return {a for a in ch.get(verb, []) if "." not in a}


def empty() -> None:
    s = Site("empty", [])
    ch, _ = s.plan(PLAIN)
    check("empty: every record is made", dns(ch, "create") == set(PLAIN["resource"]["cloudflare_dns_record"]), ch)
    s.apply()
    by = {(r["name"], r["type"]): r for r in s.cf.records.values()}
    key = by[("cluster._domainkey.example.net", "TXT")]["content"]
    check("empty: a long key is quoted in parts of 255", key.count('"') == 4 and all(len(p) <= 255 for p in key.strip('"').split('" "')), key)
    check("empty: a template in a value is only text", '"site-verification=${not-a-template}"' in [r["content"] for r in s.cf.records.values()])
    check("empty: a public address is not proxied, a tunnel's name is",
          not by[("mail.example.net", "A")]["proxied"] and by[("www.example.com", "CNAME")]["proxied"])
    check("empty: each says whose it is", by[("example.net", "MX")]["comment"] == "site: mail", by[("example.net", "MX")])
    ch, text = s.plan(PLAIN)
    check("empty: applied again, there is nothing to do", set(ch) == {"no-op"}, text)
    # Someone adds an MX of their own beside ours: ours stays.
    s.cf.add(NET, {k: v for k, v in GOOGLE.items() if k != "zone"})
    ch, text = s.plan(PLAIN)
    check("ours: a foreign record that turns up later removes nothing", set(ch) == {"no-op"}, text)


def held() -> None:
    s = Site("held", [GOOGLE])
    ch, text = s.plan(PLAIN)
    check("held: with another server's MX there, only the mail server's DKIM key is made", dns(ch, "create") & MAIL == {DKIM}, ch)
    check("held: the other app's records are made", {"www_example_com", *SITE_TXT} <= dns(ch, "create"), ch)
    check("held: nothing is imported, changed or destroyed", not (dns(ch, "import") or dns(ch, "update") or dns(ch, "delete")), ch)
    check("held: the plan warns, naming the record and the app", "example.net MX (mail)" in " ".join(text.replace("│", " ").split()), text)
    ch, text = s.plan(ADOPTING)
    check("adopt: the MX is taken over in place, and the rest made", dns(ch, "import") == {"example_net_mx_" + mx()} == dns(ch, "update") and dns(ch, "create") >= MAIL - {"example_net_mx_" + mx()}, ch)
    s.apply()
    mxs = [r for r in s.cf.records.values() if r["type"] == "MX"]
    check("adopt: there is one MX, ours", [(r["content"], r["priority"]) for r in mxs] == [("mail.example.net", 10)], mxs)
    ch, text = s.plan(PLAIN)
    check("adopt: with `adopt` gone again there is nothing to do", set(ch) == {"no-op"}, text)


def mx() -> str:
    return next(k for k in MAIL if k.startswith("example_net_mx_")).removeprefix("example_net_mx_")


def several() -> None:
    s = Site("several", [GOOGLE, GOOGLE | {"content": "alt1.google.com"}])
    ch, _ = s.plan(ADOPTING)
    check("several: `adopt` with more than one there still makes nothing", dns(ch, "create") & MAIL == {DKIM} and not dns(ch, "import"), ch)


def by_hand() -> None:
    s = Site("by-hand", [
        {"zone": NET, "name": "mail.example.net", "type": "A", "content": "203.0.113.1"},
        {"zone": NET, "name": "example.net", "type": "TXT", "content": '"v=spf1 ip4:203.0.113.1 -all"'},
        {"zone": NET, "name": "example.net", "type": "TXT", "content": '"unrelated=1"'},
        {"zone": COM, "name": "www.example.com", "type": "CNAME", "content": f"{TUNNEL}.cfargotunnel.com", "proxied": True},
    ])
    ch, _ = s.plan(PLAIN)
    check("by hand: the same records are imported, not made twice",
          dns(ch, "import") == {"mail_example_net_a", "example_net_txt_spf1", "www_example_com"}, ch)
    check("by hand: the rest is made beside them", dns(ch, "create") >= MAIL - {"mail_example_net_a", "example_net_txt_spf1"}, ch)
    s.apply()
    check("by hand: another TXT at the name is left alone", '"unrelated=1"' in [r["content"] for r in s.cf.records.values()])


def moved() -> None:
    """A state from before records had a `count`: the address gains its [0], and that is all."""
    s = Site("moved", [])
    s.plan(PLAIN)
    s.apply()
    state = json.loads((s.work / "terraform.tfstate").read_text())
    for r in state["resources"]:
        if r["type"] == "cloudflare_dns_record":
            for i in r["instances"]:
                i.pop("index_key", None)
            r.pop("each", None)
    (s.work / "terraform.tfstate").write_text(json.dumps(state))
    ch, text = s.plan(PLAIN)
    check("moved: records an earlier release made are kept", set(ch) == {"no-op"}, text)


with ThreadPoolExecutor() as pool:
    for f in [pool.submit(f) for f in (empty, held, several, by_hand, moved)]:
        f.result()
if failures:
    sys.exit(f"{len(failures)} failed")
