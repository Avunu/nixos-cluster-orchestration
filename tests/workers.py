"""Both shared Workers, built by wrangler from what avc hands it and started locally.

    workers.py <cluster-workers package> <the flake's cloud.workers, as JSON>

Starting one runs its package's own check of the list: a row it refuses stops it here, as it
would stop the deploy.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from avc.flows import workers

code, accounts = Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text())
spec = accounts["default"]["workers"]
env = dict(os.environ, WRANGLER_SEND_METRICS="false", CI="1", NO_COLOR="1")
SECRET = os.urandom(16).hex()


def ask(url: str, data: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, headers or {}), timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


@contextmanager
def running(key: str, port: int, secrets: dict[str, str], spec: dict = spec):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "tenants.json").write_text(json.dumps(spec[key]["tenants"]))
        config = workers.config_for(spec[key], code, d / "tenants.json", "00000000-0000-0000-0000-000000000000")
        (d / "wrangler.json").write_text(json.dumps(config))
        (d / ".dev.vars").write_text("".join(f"{k}='{v}'\n" for k, v in secrets.items()))
        wrangler = [str(code / "bin/wrangler")]
        subprocess.run([*wrangler, "deploy", "--dry-run", "-c", "wrangler.json"], cwd=d, env=env, check=True)
        if "d1_databases" in config:
            subprocess.run([*wrangler, "d1", "migrations", "apply", "DB", "--local", "-c", "wrangler.json"], cwd=d, env=env, check=True)
        log = (d / "log").open("w+")
        p = subprocess.Popen([*wrangler, "dev", "-c", "wrangler.json", "--port", str(port), "--inspector-port", str(port + 1)], cwd=d, env=env, stdout=log, stderr=log, start_new_session=True)
        try:
            for _ in range(120):
                try:
                    ask(f"http://127.0.0.1:{port}/")
                    break
                except OSError:
                    if p.poll() is not None:
                        break
                    time.sleep(0.5)
            else:
                raise AssertionError("it did not start")
            yield f"http://127.0.0.1:{port}"
        except BaseException:
            log.flush()
            print((d / "log").read_text()[-6000:], file=sys.stderr)
            raise
        finally:
            os.killpg(p.pid, signal.SIGTERM)
            p.wait()


def check_relay(spec: dict, port: int) -> None:
    row = next(t["slug"] for t in spec["emailRelay"]["tenants"] if t["platform"] == "wordpress")
    with running("emailRelay", port, {workers.secret_name(row): json.dumps({"secret": SECRET})}, spec) as url:

        def verify(secret: str) -> int:
            # The relay's outbound contract (Avunu/cloudflare-email, docs/reference/outbound-contract.md).
            at, message = str(int(time.time())), "0123456789abcdef"
            signed = hmac.new(secret.encode(), f"send.{at}.{message}.".encode(), hashlib.sha256).hexdigest()
            return ask(
                f"{url}/send/{row}/verify",
                b"",
                {"X-Email-Relay-Id": message, "X-Email-Relay-Timestamp": at, "X-Email-Relay-Signature": f"v1={signed}"},
            )[0]

        assert verify(SECRET) == 200, "the app's own secret is refused"
        assert verify(os.urandom(16).hex()) == 401, "another secret is accepted"


check_relay(spec, 8791)
# A client's account, where the relay has no bucket.
assert not accounts["client"]["workers"]["emailRelay"]["config"]["r2_buckets"]
check_relay(accounts["client"]["workers"], 8793)

auth = spec["signIn"]
client = auth["tenants"][0]
with running("signIn", 8795, {"AUTH_SECRET": SECRET * 2, "TURNSTILE_SECRET_KEY": "1x0000000000000000000000000000000AA"}) as url:
    status, body = ask(f"{url}/.well-known/openid-configuration")
    assert status == 200 and json.loads(body)["issuer"] == auth["config"]["vars"]["ISSUER"], (status, body[:400])
print("both start, with the site's lists")
