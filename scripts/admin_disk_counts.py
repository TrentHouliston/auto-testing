"""Check the Console's disk counts during a peer outage on a local 4x4 cluster."""

import argparse
from pathlib import Path
import secrets
import time
from urllib.parse import urlsplit

from .rolling_upgrade_rollback import LocalMultiProcessClusterController, NoResponseError


def check_info(info, expected_drives, offline):
    counts = tuple(info["backend"][key] for key in ("onlineDisks", "offlineDisks", "unknownDisks"))
    down_count = sum(urlsplit(drive).netloc == offline for drive in expected_drives)
    expected = (len(expected_drives) - down_count, down_count, 0)
    if not all(type(value) is int for value in counts) or counts != expected:
        raise ValueError(f"Expected disk counts {expected}, observed {counts}")

    servers = {}
    disks = {}
    for server in info["servers"]:
        host = server["endpoint"]
        if host in servers:
            raise ValueError(f"Duplicate server {host}")
        servers[host] = server["state"]
        for drive in server["drives"]:
            endpoint = drive["endpoint"]
            if urlsplit(endpoint).netloc != host or endpoint in disks:
                raise ValueError(f"Unexpected drive owner or duplicate endpoint: {endpoint}")
            disks[endpoint] = drive["state"]
    hosts = {urlsplit(endpoint).netloc for endpoint in expected_drives}
    if servers != {host: "offline" if host == offline else "online" for host in hosts}:
        raise ValueError(f"Unexpected server states: {servers}")
    expected_states = {drive: "offline" if urlsplit(drive).netloc == offline else "ok" for drive in expected_drives}
    if disks != expected_states:
        raise ValueError(f"Expected drive states {expected_states}, observed {disks}")
    return counts


def await_counts(cluster, phase, offline=None):
    expected_drives = set(cluster.volumes_arg.split())
    observers = [node for node in cluster.nodes if urlsplit(node.endpoint).netloc != offline]
    deadline = time.monotonic() + 120
    last_error = "no sample"
    while time.monotonic() < deadline:
        try:
            for node in observers:
                status, result = cluster.client(node.index).admin_request("GET", "info", query="include=inventory")
                if status != 200:
                    raise ValueError(f"{node.name}: admin info returned HTTP {status}")
                counts = check_info(result["info"], expected_drives, offline)
        except (KeyError, TypeError, ValueError, NoResponseError) as error:
            last_error = f"{node.name}: {error}"
            time.sleep(0.5)
        else:
            print(f"{phase}: {len(observers)} observers agree on {counts}", flush=True)
            return
    raise RuntimeError(f"{phase}: disk inventory did not converge: {last_error}")


def run(binary):
    cluster = LocalMultiProcessClusterController(binary, binary, secrets.token_hex(12), secrets.token_hex(24),
                                                 node_count=4, drives_per_node=4)
    try:
        cluster.bootstrap_old_cluster()
        await_counts(cluster, "healthy")
        peer = cluster.nodes[1]
        cluster.stop_node(peer.index)
        await_counts(cluster, "peer down", offline=urlsplit(peer.endpoint).netloc)
        cluster.start_node(peer.index)
        await_counts(cluster, "peer rejoined")
    finally:
        cluster.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", required=True, type=Path)
    run(parser.parse_args().rustfs_bin)
