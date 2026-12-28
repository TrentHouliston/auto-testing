#!/usr/bin/env python3
"""Race V5 IAM and storage pool changes across two isolated RustFS servers."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
from threading import Barrier
import time
from urllib.parse import urlencode
from uuid import uuid4

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

if __package__:
    from .local_rustfs import HOST, stop_process
else:
    from local_rustfs import HOST, stop_process


API = "/rustfs/admin/v5/"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def new_credentials():
    return Credentials("user" + secrets.token_hex(8), secrets.token_hex(24))


def port(reserved):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        value = listener.getsockname()[1]
    if value in reserved:
        return port(reserved)
    reserved.update((value - 1, value, value + 1))
    return value


def signed(port_number, method, path, credentials, body=None, *, before_disconnect=None, deployment=None):
    payload = body
    if body is not None and not isinstance(body, bytes):
        payload = json.dumps(body, separators=(",", ":")).encode()
    request = AWSRequest(method=method, url=f"http://{HOST}:{port_number}{path}", data=payload)
    if deployment:
        request.headers["x-rustfs-expected-deployment-id"] = deployment
    if isinstance(body, dict):
        request.headers["Content-Type"] = "application/json"
    S3SigV4Auth(credentials, "s3", "us-east-1").add_auth(request)
    with closing(HTTPConnection(HOST, port_number, timeout=45)) as conn:
        conn.request(method, path, payload, dict(request.headers))
        if before_disconnect is not None:
            # Closing immediately after send can cancel the request before its
            # handler takes ownership. Observe the commit without reading the reply.
            before_disconnect()
            return None
        response = conn.getresponse()
        if deployment and response.status == 200:
            require(response.getheader("x-rustfs-deployment-id") == deployment, "Wrong deployment acknowledged the write")
        return response.status, response.read()


class Node:
    def __init__(self, root, admin, reserved):
        self.root, self.admin = root, admin
        self.data_port, self.admin_port = port(reserved), port(reserved)
        for i in range(4):
            (root / f"disk{i}").mkdir(parents=True)

    def call(self, method, path, body=None, *, expected=200, as_user=None, deployment=None, reason=None):
        status, payload = signed(self.admin_port, method, API + path, as_user or self.admin, body, deployment=deployment)
        require(status == expected, f"{method} {path.split('?')[0]} returned {status}, expected {expected}")
        if reason:
            require(json.loads(payload)["error"]["details"][0]["reason"] == reason, f"Expected {reason}")
        return json.loads(payload) if status == 200 else None

    def list_buckets(self, user, expected):
        status, _ = signed(self.data_port, "GET", "/", user)
        require(status == expected, f"ListBuckets returned {status}, expected {expected}")

    def start(self, binary, env, volumes, stack):
        settings = {
            **env, "HOME": str(self.root), "TMPDIR": str(self.root),
            "RUSTFS_ADDRESS": f"{HOST}:{self.data_port}",
            "RUSTFS_CONSOLE_ADDRESS": f"{HOST}:{self.admin_port}",
        }
        with (self.root / "server.log").open("ab") as log:
            process = subprocess.Popen([str(binary), "server", *volumes], cwd=self.root, env=settings,
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        stack.callback(stop_process, process)
        return process


@contextmanager
def running(binary, nodes, env):
    volumes = [f"http://{HOST}:{node.data_port}{node.root}/disk{{0...3}}" for node in nodes]
    with ExitStack() as stack:
        processes = [node.start(binary, env, volumes, stack) for node in nodes]
        pending = {p for node in nodes for p in (node.data_port, node.admin_port)}
        deadline = time.monotonic() + 120
        while pending:
            require(all(p.poll() is None for p in processes), "RustFS exited during startup")
            require(time.monotonic() < deadline, "Timed out waiting for both nodes")
            for number in list(pending):
                try:
                    with closing(HTTPConnection(HOST, number, timeout=1)) as conn:
                        conn.request("GET", "/health/ready")
                        if conn.getresponse().status == 200:
                            pending.remove(number)
                except (OSError, HTTPException):
                    pass
            if pending:
                time.sleep(0.2)
        yield


def race(nodes, requests, *, deployment=None, conflict="ETAG_MISMATCH"):
    barrier = Barrier(2)

    def submit(i):
        barrier.wait(timeout=10)
        return signed(nodes[i].admin_port, *requests[i][:2], nodes[i].admin, requests[i][2], deployment=deployment)

    with ThreadPoolExecutor(max_workers=2) as workers:
        responses = list(workers.map(submit, range(2)))
    statuses = [status for status, _ in responses]
    require(sorted(statuses) == [200, 409], f"Expected exactly one committed write, got {statuses}")
    winner = statuses.index(200)
    reason = json.loads(responses[1 - winner][1])["error"]["details"][0]["reason"]
    require(reason == conflict, f"Expected {conflict}, got {reason}")
    receipt = json.loads(responses[winner][1])
    method, path, body = requests[winner]
    replay = nodes[1 - winner].call(method, path.removeprefix(API), body, deployment=deployment)
    require(replay == receipt, "Peer replay changed the receipt")
    return winner, receipt


def policy(action):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [action], "Resource": ["*"]}]}


def check_login(node, user):
    offer = node.call("GET", "apiCapabilities", as_user=user)
    methods = {"BeginMfaChallenge", "GetAccount", "GetAccountAdminStatus", "CheckAccountPermissions"}
    require(methods.issubset(offer["methods"]), "Missing login or permission methods on the cluster")
    require(any(view["method"] == "GetAccount" and "SESSION" in view["views"]
                for view in offer.get("supportedViews", [])), "Missing account session view")
    checks = {"checks": [{"id": "list", "action": "s3:ListAllMyBuckets"}]}
    for credentials, owner in ((node.admin, True), (user, False)):
        challenge = node.call("POST", "account:beginMfaChallenge", as_user=credentials)
        require(challenge == {"required": False}, "Unexpected challenge for an account without MFA")
        session = node.call("GET", "account?view=SESSION", as_user=credentials)
        require(session["accessKey"] == credentials.access_key and session["isAdmin"] is owner, "Wrong caller session")
        status = node.call("GET", "account/adminStatus", as_user=credentials)
        require(status["isAdmin"] is owner, "Wrong caller admin status")
        result = node.call("POST", "account:checkPermissions", checks, as_user=credentials)["results"]
        decision = "ALLOWED" if owner else "DENIED"
        require(len(result) == 1 and result[0]["id"] == "list" and result[0]["decision"] == decision,
                "The permission check disagreed with the caller's access")


def exercise(nodes):
    left, right = nodes
    user = new_credentials()
    name = user.access_key
    path = "users/" + name
    target = "policies/reader"
    policy_query = f"policies?policyId=reader&requestId={uuid4()}"
    original = {"document": policy("s3:GetObject")}
    created = left.call("POST", policy_query, original)
    require(created == right.call("POST", policy_query, original), "CreatePolicy replay changed")
    right.call("POST", policy_query, {"document": policy("s3:PutObject")}, expected=409)
    document = right.call("GET", target)
    require(created["etag"] == document["etag"], "Peer returned a stale policy")
    updates = [
        ("PATCH", API + target + f"?updateMask=document&requestId={uuid4()}",
         {"name": target, "etag": document["etag"], "document": policy(action)})
        for action in ("s3:ListAllMyBuckets", "s3:ListBucket")
    ]
    winner, committed = race(nodes, updates)
    for node in nodes:
        observed = node.call("GET", target)
        require(observed["etag"] == committed["etag"] != document["etag"], "Policy write lost")
        require(observed["document"]["Statement"][0]["Action"] == updates[winner][2]["document"]["Statement"][0]["Action"],
                "Wrong policy document committed")
    print("PASS policy CAS and peer replay", flush=True)

    create = f"users?userId={name}&requestId={uuid4()}"
    created = right.call("POST", create, {"secretKey": user.secret_key})
    require(left.call("POST", create, {"secretKey": user.secret_key}) == created, "CreateUser replay changed")
    left.call("POST", create, {"secretKey": new_credentials().secret_key}, expected=409)
    current = left.call("GET", path + "?view=DETAIL")
    require(current["etag"] == created["etag"], "Peer returned a stale user")
    for node in nodes:
        check_login(node, user)
        node.list_buckets(node.admin, 200)
        node.list_buckets(user, 403)
        node.call("POST", policy_query, original, as_user=user, expected=403)
    print("PASS create replay and permission checks", flush=True)

    edits = [
        ("POST", API + path + ":setAccess",
         {"policies": [p], "etag": current["accessEtag"], "requestId": str(uuid4())})
        for p in ("policies/readonly", "policies/readwrite")
    ]
    winner, access = race(nodes, edits)
    for node in nodes:
        observed = node.call("GET", path + "?view=DETAIL")
        require(observed["accessEtag"] == access["accessEtag"] != current["accessEtag"], "Stale access revision")
        require(observed["policies"] == edits[winner][2]["policies"], "Wrong access policy committed")
        node.list_buckets(user, 200)
    right.call("DELETE", path + "?" + urlencode({"etag": current["etag"], "requestId": uuid4()}), expected=412)
    print("PASS direct policy CAS, data access and protected deletion", flush=True)

    new_user = Credentials(name, new_credentials().secret_key)
    reset = {"newSecretKey": new_user.secret_key, "etag": current["etag"], "requestId": str(uuid4())}

    def observe_commit():
        deadline = time.monotonic() + 30
        while right.call("GET", path)["etag"] == current["etag"]:
            require(time.monotonic() < deadline, "Disconnected reset never committed")
            time.sleep(0.1)

    signed(left.admin_port, "POST", API + path + ":resetSecret", left.admin, reset, before_disconnect=observe_commit)
    rotated = right.call("POST", path + ":resetSecret", reset)
    require(rotated["sessionsRevoked"] and rotated["etag"] != current["etag"], "Reset was not confirmed")
    left.call("POST", path + ":resetSecret", {**reset, "requestId": str(uuid4())}, expected=409)
    right.call("POST", path + ":resetSecret", {**reset, "newSecretKey": user.secret_key}, expected=409)
    for node in nodes:
        require(node.call("GET", path)["etag"] == rotated["etag"], "Reset applied more than once")
        node.list_buckets(user, 403)
        node.list_buckets(new_user, 200)
    print("PASS lost reset response, stale condition and immediate revocation", flush=True)
    return user, new_user, reset, rotated


def after_restart(nodes, old, current, reset, rotated):
    left, right = nodes
    path = "users/" + current.access_key
    for node in nodes:
        require(node.call("POST", path + ":resetSecret", reset) == rotated, "Reset receipt did not survive restart")
        node.list_buckets(old, 403)
        node.list_buckets(current, 200)
    user = right.call("GET", path + "?view=DETAIL")
    left.call("POST", path + ":setAccess", {"policies": [], "etag": user["accessEtag"], "requestId": str(uuid4())})
    for node in nodes:
        node.list_buckets(current, 403)
    deletion = path + "?" + urlencode({"etag": rotated["etag"], "requestId": uuid4()})
    require(right.call("DELETE", deletion) == {}, "Missing deletion receipt")
    left.call("GET", path, expected=404)
    replacement = left.call("POST", f"users?userId={current.access_key}&requestId={uuid4()}",
                            {"secretKey": new_credentials().secret_key})
    require(replacement["etag"] != rotated["etag"], "Recreated user kept its previous identity")
    require(left.call("DELETE", deletion) == {}, "Deletion receipt changed")
    right.call("DELETE", path + "?" + urlencode({"etag": rotated["etag"], "requestId": uuid4()}), expected=409)
    require(right.call("GET", path)["etag"] == replacement["etag"], "A stale delete removed the replacement")
    print("PASS cold restart, detach, recreation and stale delete", flush=True)


def exercise_pools(nodes):
    deployment = nodes[0].call("GET", "cluster")["deploymentId"]
    bucket = "drain-" + secrets.token_hex(6)
    status, _ = signed(nodes[0].data_port, "PUT", "/" + bucket, nodes[0].admin, b"")
    require(status == 200, "Failed to create the test bucket")
    objects = [(f"/{bucket}/object-{i:04d}", secrets.token_bytes(16384 + i)) for i in range(192)]

    def transfer(i, method):
        node = nodes[(i + (method == "GET")) % 2]
        key, data = objects[i]
        status, result = signed(node.data_port, method, key, node.admin, data if method == "PUT" else None)
        require(status == 200 and (method != "GET" or result == data), f"{method} object {i} failed")

    with ThreadPoolExecutor(max_workers=8) as workers:
        list(workers.map(lambda i: transfer(i, "PUT"), range(len(objects))))
    placement = [len(list((node.root / "disk0" / bucket).glob("object-*"))) for node in nodes]
    require(all(placement) and sum(placement) == len(objects), "Both pools must hold source data")

    def snapshot(node):
        view = node.call("GET", "pools?view=OPERATIONS")
        rows = sorted(view["pools"], key=lambda row: row["poolIndex"])
        require([row["poolIndex"] for row in rows] == [0, 1], "Unexpected pool indices")
        for row in rows:
            require((row["stripeWidth"], row["standardParity"], row["rrsParity"]) == (4, 2, 1), "Unexpected EC geometry")
        return view["snapshotEtag"], [row["name"] for row in rows]

    before, other = map(snapshot, nodes)
    require(before == other, "Pool snapshots differ across nodes")
    etag, names = before
    calls = []
    for i, name in enumerate(names):
        path = "decommissions?requestId=" + str(uuid4())
        body = {"pools": [name], "etag": etag}
        peer = nodes[1 - i]
        peer.call("POST", path, body, deployment=str(uuid4()), expected=412, reason="PRECONDITION_FAILED")
        peer.call("POST", path, body, deployment=deployment, expected=409, reason="DECOMMISSION_NOT_POOL_LEADER")
        calls.append(("POST", API + path, body))
    winner, started = race(nodes, calls, deployment=deployment, conflict="OPERATION_ABORTED")
    require(started["pools"] == [names[winner]], "Wrong target was admitted")
    print("PASS one admission, one conflict and cross-node replay", flush=True)
    peer = nodes[1 - winner]
    deadline = time.monotonic() + 300
    while True:
        records = peer.call("GET", "decommissions")["decommissions"]
        require(len(records) == 1 and records[0]["name"] == started["name"], "Unexpected run identity")
        phase = records[0]["progress"]["state"]
        if phase == "COMPLETE":
            break
        require(phase in ("QUEUED", "RUNNING") and time.monotonic() < deadline, f"Decommission stalled in {phase}")
        time.sleep(0.5)
    _, path, body = calls[winner]
    replay = peer.call("POST", path.removeprefix(API), body, deployment=deployment)
    require(replay == started, "A terminal replay changed the original receipt")
    with ThreadPoolExecutor(max_workers=8) as workers:
        list(workers.map(lambda i: transfer(i, "GET"), range(len(objects))))
    print("PASS completion and byte-for-byte read-back on the opposite node", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    parser.add_argument("--case", choices=("iam", "pools"), default="iam")
    args = parser.parse_args()
    binary = args.rustfs_bin.resolve(strict=True)
    credentials = new_credentials()
    reserved = set()
    with tempfile.TemporaryDirectory(prefix="rustfs-v5-") as directory:
        nodes = [Node(Path(directory).resolve() / f"node{i}", credentials, reserved) for i in range(2)]
        env = {
            "PATH": os.environ.get("PATH", os.defpath), "NO_PROXY": "*", "no_proxy": "*",
            "RUSTFS_ACCESS_KEY": credentials.access_key, "RUSTFS_SECRET_KEY": credentials.secret_key,
            "RUSTFS_IAM_MASTER_KEY": secrets.token_hex(32), "RUSTFS_RPC_SECRET": secrets.token_hex(32),
            "RUSTFS_ADMIN_LEGACY_ON_S3": "false", "RUSTFS_CONSOLE_ENABLE": "false",
            "RUSTFS_REGION": "us-east-1", "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
            "TOKIO_WORKER_THREADS": "2", "RUST_MIN_STACK": "16777216",
        }
        with running(binary, nodes, env):
            if args.case == "pools":
                exercise_pools(nodes)
            else:
                state = exercise(nodes)
        if args.case == "iam":
            with running(binary, nodes, env):
                after_restart(nodes, *state)
    print(json.dumps({"case": "admin.v5-distributed-" + args.case, "verdict": "pass"}))


if __name__ == "__main__":
    main()
