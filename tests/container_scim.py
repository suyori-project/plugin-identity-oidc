"""Exercise the shipped SCIM adapter over Connect JSON with a disposable directory."""

import argparse
import base64
import fcntl
import json
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread


class Discovery(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/.well-known/openid-configuration":
            self.send_error(404)
            return
        issuer = f"http://127.0.0.1:{self.server.server_port}"
        payload = json.dumps(
            {
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/authorize",
                "token_endpoint": f"{issuer}/token",
                "jwks_uri": f"{issuer}/jwks",
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def connect(port, path, message):
    client = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request(
            "POST",
            path,
            json.dumps(message).encode(),
            {
                "Content-Type": "application/json",
                "Connect-Protocol-Version": "1",
            },
        )
        response = client.getresponse()
        assert response.status == 200, (path, response.status)
        return json.loads(response.read())
    finally:
        client.close()


class Plugin:
    def __init__(self, engine, image, directory, issuer):
        self.engine = engine
        self.image = image
        self.issuer = issuer
        self.state = directory / "state"
        self.state.mkdir(mode=0o700)
        self.auth = directory / "grant"
        self.auth.write_text(secrets.token_hex(32))
        # The parent is a private temporary directory. Only these two paths
        # are mounted, and the image always runs with its built-in UID.
        if engine == "docker":
            # Docker adds the harness's group to the image's non-root user.
            self.state.chmod(0o770)
            guard = self.state / "directory.json.lock"
            guard.touch()
            guard.chmod(0o660)
            self.auth.chmod(0o640)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]

    def command(self, *args):
        return subprocess.check_output([self.engine, *args], text=True).strip()

    @contextmanager
    def run(self):
        flags = (
            ["--userns=keep-id:uid=65532,gid=65532"]
            if self.engine == "podman"
            else [f"--group-add={self.state.stat().st_gid}"]
        )
        container = self.command(
            "run",
            "--detach",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--network=host",
            *flags,
            "-v",
            f"{self.state}:/state:rw",
            "-v",
            f"{self.auth}:/run/grant:ro",
            "-e",
            f"SUYORI_LISTEN_ADDR=127.0.0.1:{self.port}",
            "-e",
            f"OIDC_ISSUER_URL={self.issuer}",
            "-e",
            "OIDC_CLIENT_ID=provisioning",
            "-e",
            "SCIM_BEARER_TOKEN_FILE=file:///run/grant",
            "-e",
            "SCIM_STATE_FILE=/state/directory.json",
            self.image,
        )
        try:
            for _ in range(100):
                try:
                    self.health()
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError("Plugin failed to start")
            yield
        finally:
            self.command("rm", "--force", container)

    def health(self):
        return connect(self.port, "/suyori.plugin.v1.PluginService/HealthCheck", {})[
            "state"
        ]

    def scim(self, method, path, code=200, value=None, *, authorize=True):
        data = {"method": method, "path": "/scim/v2" + path}
        if authorize:
            data["headers"] = {"Authorization": "Bearer " + self.auth.read_text()}
        if value is not None:
            data["body"] = base64.b64encode(json.dumps(value).encode()).decode()
        result = connect(
            self.port, "/suyori.plugin.v1.IdentityPluginService/HandleScim", data
        )
        assert result["statusCode"] == code, (
            method,
            path.split("/")[1],
            result["statusCode"],
        )
        if code >= 400:
            assert not result.get("upsertedPrincipals")
            assert not result.get("deactivatedSubjects")
        if code == 204:
            assert not result.get("body")
            return {}, result
        headers = {k.lower(): v for k, v in result["headers"].items()}
        assert headers["content-type"] == "application/scim+json"
        body = json.loads(base64.b64decode(result["body"]))
        if code == 201:
            assert headers["location"] == "/scim/v2" + path + "/" + body["id"]
        if code >= 400:
            assert body["status"] == str(code)
        return body, result


def patch(*operations):
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": operations,
    }


def check(service):
    request = service.scim
    with service.run():
        assert service.health() == "HEALTH_STATE_HEALTHY"
        request("GET", "/Users", 401, authorize=False)
        alice = {
            "externalId": "first",
            "userName": "alpha",
            "id": "ignored",
            "groups": [{"display": "operators"}],
        }
        a, reply = request("POST", "/Users", 201, alice)
        assert a["id"] != "ignored" and not a["groups"]
        assert not reply["upsertedPrincipals"][0].get("groups")
        b, _ = request(
            "POST", "/Users", 201, {"userName": "beta", "externalId": "second"}
        )
        request("POST", "/Users", 409, {"userName": "gamma", "externalId": "first"})
        users, _ = request("GET", "/Users?count=1&startIndex=2")
        assert users["totalResults"] == 2 and users["itemsPerPage"] == 1
        filtered, _ = request("GET", "/Users?filter=userName%20eq%20%22alpha%22")
        assert filtered["Resources"] == [a]
        request("GET", "/Users?filter=unknown", 400)
        target = "/Users/" + a["id"]
        body, reply = request(
            "POST",
            "/Groups",
            201,
            {"displayName": "operators", "members": [{"value": a["id"]}]},
        )
        assert reply["upsertedPrincipals"][0]["groups"] == ["operators"]
        group = "/Groups/" + body["id"]
        request(
            "PATCH",
            target,
            400,
            patch(
                {"op": "replace", "path": "active", "value": False},
                {"op": "replace", "path": "externalId", "value": "second"},
            ),
        )
        request(
            "PATCH",
            group,
            400,
            patch(
                {"op": "replace", "path": "displayName", "value": "changed"},
                {"op": "remove", "path": "members[unsupported]"},
            ),
        )
        request(
            "PATCH",
            group,
            400,
            patch({"op": "add", "path": "members", "value": [{"value": "missing"}]}),
        )
        print(
            "Verified authentication, paging, stable identity, Group membership and atomic errors"
        )

    with service.run():
        restored, _ = request("GET", target)
        assert restored["active"] and restored["groups"] == [
            {"display": "operators", "value": body["id"]}
        ]
        change = {"op": "replace", "path": "members", "value": [{"value": b["id"]}]}
        _, reply = request("PATCH", group, 200, patch(change))
        members = {
            p["externalSubject"]: p.get("groups", [])
            for p in reply["upsertedPrincipals"]
        }
        assert members == {"first": [], "second": ["operators"]}
        with (service.state / "directory.json.lock").open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            request("DELETE", group, 503)
        assert request("GET", group)[0]["members"][0]["value"] == b["id"]
        _, reply = request("DELETE", group, 204)
        assert not reply["upsertedPrincipals"][0].get("groups")
        _, reply = request(
            "PATCH", target, 200, patch({"op": "replace", "value": {"active": False}})
        )
        assert reply["deactivatedSubjects"] == ["first"]
        assert not reply["upsertedPrincipals"][0].get("active")
        updated, _ = request("PUT", target, 200, {"userName": "renamed"})
        assert not updated["active"] and updated["externalId"] == "first"
        print(
            "Verified restart, group transfer, writer contention, deactivation and replacement"
        )

    snapshot = service.state / "directory.json"
    saved = service.state / "backup"
    snapshot.rename(saved)
    snapshot.write_text("{")
    with service.run():
        assert service.health() == "HEALTH_STATE_UNHEALTHY"
        request("GET", "/Users", 503)
        request("DELETE", target, 503)
        assert snapshot.read_text() == "{"
        saved.replace(snapshot)
        assert not request("GET", target)[0]["active"]
        _, reply = request("DELETE", target, 204)
        assert reply["deactivatedSubjects"] == ["first"]
        assert service.health() == "HEALTH_STATE_HEALTHY"
    with service.run():
        request("GET", target, 404)
        remaining, _ = request("GET", "/Users")
        assert remaining["totalResults"] == 1
        assert remaining["Resources"][0]["id"] == b["id"]
        print(
            "Verified unavailable state, unchanged snapshot, recovery and durable deletion"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("--engine", choices=("docker", "podman"), default="docker")
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory() as directory,
        HTTPServer(("127.0.0.1", 0), Discovery) as server,
    ):
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            check(
                Plugin(
                    args.engine,
                    args.image,
                    Path(directory),
                    f"http://127.0.0.1:{server.server_port}",
                )
            )
        finally:
            server.shutdown()
            worker.join()
