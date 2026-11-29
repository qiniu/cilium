# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
"""Disposable IPv4 kind fixture; see README. Never invent/update Service status."""

import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time

cluster = os.environ["CLUSTER"]
mode = os.environ["MODE"]
assert mode in ("l2", "multi")
clients = os.environ["CLIENTS"].split(",")
assert len(clients) == 2 and len(set(clients)) == 2
nodes = [cluster + "-worker", cluster + "-control-plane"]
members = nodes if mode == "multi" else nodes[:1]
image = os.environ.get("PY_IMAGE", "python:3.13-slim")
duration = int(os.environ.get("DURATION", "10"))
assert duration >= 8
ns = f"vip-rate-{os.getpid()}"
k = ["kubectl", "--context", "kind-" + cluster]
p = k + ["-n", ns]
script = Path(__file__).with_name("traffic.py")
routes = []
out = Path(tempfile.mkdtemp())
print("artifacts", out, flush=True)


def run(cmd, data=None):
    return sp.check_output(cmd, input=data, text=True, timeout=180).strip()


def obj(cmd):
    return json.loads(run(cmd))


def apply(o):
    run(p + ["apply", "-f", "-"], json.dumps(o))


def wait(fn, why):
    for _ in range(90):
        if fn():
            return
        time.sleep(1)
    raise RuntimeError("timed out: " + why)


def pod(name, node):
    apply(
        dict(
            apiVersion="v1",
            kind="Pod",
            metadata=dict(
                name=name,
                labels={"vipq": "backend" if name != "internal" else "client"},
            ),
            spec=dict(
                nodeName=node,
                volumes=[dict(name="probe", configMap=dict(name="probe"))],
                containers=[
                    dict(
                        name="probe",
                        image=image,
                        imagePullPolicy="IfNotPresent",
                        command=["python", "/probe/traffic.py", "server"],
                        volumeMounts=[dict(name="probe", mountPath="/probe")],
                    )
                ],
            ),
        )
    )
    run(p + ["wait", "--for=condition=Ready", "pod/" + name, "--timeout=90s"])


ports = {"a": [18080, 18083], "b": [18081], "free": [18082]}
ids = {}


def svc(name, cap, shared_ip=None):
    annotations = {"metallb.io/allow-shared-ip": ns}
    if shared_ip:
        annotations["metallb.io/loadBalancerIPs"] = shared_ip
    if cap:
        annotations["qos.cilium.io/vip-ingress-bandwidth"] = f"{cap}M"
    apply(
        dict(
            apiVersion="v1",
            kind="Service",
            metadata=dict(
                name=name,
                annotations=annotations,
            ),
            spec=dict(
                type="LoadBalancer",
                externalTrafficPolicy="Cluster",
                selector={"vipq": "backend"},
                ports=[
                    dict(
                        name=f"upload-{port}",
                        protocol="UDP",
                        port=port,
                        targetPort=9000,
                    )
                    for port in ports[name]
                ],
            ),
        )
    )
    run(
        p
        + [
            "wait",
            "--for=jsonpath={.status.loadBalancer.ingress[0].ip}",
            "svc/" + name,
            "--timeout=120s",
        ]
    )
    s = obj(p + ["get", "svc", name, "-o", "json"])
    (out / (name + ".json")).write_text(json.dumps(s))
    ids[name] = hashlib.sha256(
        f"{ns}/{name}/{s['metadata']['uid']}".encode()
    ).hexdigest()
    assert not s["spec"].get("externalIPs")
    return s["status"]["loadBalancer"]["ingress"][0]["ip"]


def view(node):
    proc = sp.run(
        ["docker", "exec", node, "nft", "-j", "list", "table", "ip", "cilium_vip_qos"],
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)["nftables"]


def chain(service, local):
    return f"s_{ids[service]}_{local}"


def stats(node, service, cap):
    name = chain(service, cap * 125000 // len(members) if node in members else 0)
    rules = [
        x["rule"]["expr"] for x in view(node) if x.get("rule", {}).get("chain") == name
    ]
    d = {}
    for rule in rules:
        (count,) = [e["counter"]["bytes"] for e in rule if "counter" in e]
        d[next(key for key in ("return", "drop") if any(key in e for e in rule))] = (
            count
        )
    return d


def phase(tag, a_cap, backs):
    cap = {"a": a_cap, "b": 15, "free": 0}
    active = [v for v in cap if cap[v]]

    def converged():
        try:
            return all(
                "drop" in stats(n, v, cap[v]) for n in nodes for v in active
            ) and (
                a_cap
                or all(
                    not any(
                        x.get("chain", {})
                        .get("name", "")
                        .startswith(chain("a", 0)[:-1])
                        for x in view(n)
                    )
                    for n in nodes
                )
            )
        except sp.CalledProcessError:
            return False

    wait(converged, "controller-installed VIP buckets")
    for v in cap:
        wait(
            lambda: sum(
                len([e for e in s["endpoints"] if e["conditions"].get("ready")])
                for s in obj(
                    p
                    + [
                        "get",
                        "endpointslice",
                        "-l",
                        "kubernetes.io/service-name=" + v,
                        "-o",
                        "json",
                    ]
                )["items"]
            )
            == len(backs),
            "ready backends",
        )

    def sample():
        data = {}
        for n in nodes:
            for v in active:
                t = time.monotonic()
                counters = stats(n, v, cap[v])
                data[n, v] = (counters, (t + time.monotonic()) / 2)
        return data

    start = time.time() + 4
    jobs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
        for v in cap:
            for i, client in enumerate(clients):
                cmd = [
                    "docker",
                    "run",
                    "--rm",
                    "-i",
                    "--network",
                    "container:" + client,
                    "--entrypoint",
                    "python",
                    image,
                    "-",
                    "send",
                    vips[v],
                    str(ports[v][i % len(ports[v])]),
                    tag + v + str(i),
                    "20",
                    str(start),
                    str(duration),
                ]
                jobs.append(pool.submit(run, cmd, script.read_text()))
        jobs.append(
            pool.submit(
                run,
                p
                + [
                    "exec",
                    "internal",
                    "--",
                    "python",
                    "/probe/traffic.py",
                    "send",
                    vips["a"],
                    str(ports["a"][0]),
                    tag + "i",
                    "18",
                    str(start),
                    str(duration),
                ],
            )
        )
        time.sleep(max(0, start + 3 - time.time()))
        before = sample()
        time.sleep(max(0, start + 3 + duration - time.time()))
        after = sample()
        for j in jobs:
            print(j.result(), flush=True)
    time.sleep(0.6)
    received = [obj(p + ["exec", b, "--", "cat", "/tmp/vip-stats"]) for b in backs]
    (out / (tag + ".json")).write_text(json.dumps(received))
    (out / (tag + "-kernel.json")).write_text(
        json.dumps(
            {
                n: {v: {"before": before[n, v], "after": after[n, v]} for v in active}
                for n in nodes
            }
        )
    )

    def mbps(size):
        return size * 8 / 1e6 / duration

    for v, limit in cap.items():
        per_backend = [
            sum(s.get(tag + v + str(i), 0) for i in range(2)) for s in received
        ]
        rate = mbps(sum(per_backend))
        print(
            tag,
            v,
            "external UDP payload Mbps",
            round(rate, 2),
            "backend bytes",
            per_backend,
            flush=True,
        )
        assert min(per_backend) > 0, "backend never received test traffic"
        assert all(
            any(s.get(tag + v + str(i), 0) for s in received) for i in range(2)
        ), "missing client"
        expected = limit or 40
        assert 0.90 * expected <= rate <= 1.05 * expected, (tag, v, rate, expected)
        if limit:
            total = 0
            for n in nodes:
                now, t1 = after[n, v]
                old, t0 = before[n, v]
                passed = (
                    (now.get("return", 0) - old.get("return", 0)) * 8 / 1e6 / (t1 - t0)
                )
                drops = now["drop"] - old["drop"]
                print(
                    " ",
                    n,
                    "pass Mbps",
                    round(passed, 2),
                    "dropped bytes",
                    drops,
                    flush=True,
                )
                total += passed
                if n in members:
                    assert (
                        0.94 * limit / len(members)
                        <= passed
                        <= 1.06 * limit / len(members)
                        and drops > 0
                    )
            assert 0.94 * limit <= total <= 1.06 * limit
    internal = mbps(sum(s.get(tag + "i", 0) for s in received))
    print(tag, "internal", round(internal, 2), flush=True)
    assert 17 <= internal <= 19


run(k + ["create", "ns", ns])
vips = {}
try:
    apply(
        dict(
            apiVersion="v1",
            kind="ConfigMap",
            metadata=dict(name="probe"),
            data={"traffic.py": script.read_text()},
        )
    )
    pod("one", nodes[0])
    pod("internal", nodes[1])
    ip = svc("a", 10)
    vips = {"a": ip, "b": svc("b", 15, ip), "free": svc("free", 0, ip)}
    assert set(vips.values()) == {
        ip
    }, "all Services must publish the same actual LB address"
    print("published", vips, flush=True)
    if mode == "multi":
        # Deterministic two-next-hop fixture: only here steer the external
        # clients. The L2 case uses the advertised route without overrides.
        for c, n in zip(clients, nodes):
            hop = run(
                [
                    "docker",
                    "inspect",
                    "-f",
                    '{{(index .NetworkSettings.Networks "kind").IPAddress}}',
                    n,
                ]
            )
            for ip in set(vips.values()):
                run(["docker", "exec", c, "ip", "route", "add", ip + "/32", "via", hop])
                routes.append((c, ip))
    phase("one", 10, ["one"])
    pod("two", nodes[1])
    phase("two", 10, ["one", "two"])
    run(
        p
        + [
            "annotate",
            "svc",
            "a",
            "--overwrite",
            "qos.cilium.io/vip-ingress-bandwidth=20M",
        ]
    )
    phase("updated", 20, ["one", "two"])
    run(p + ["annotate", "svc", "a", "qos.cilium.io/vip-ingress-bandwidth-"])
    phase("removed", 0, ["one", "two"])
    print("VIP_QOS_PASS", mode, flush=True)
finally:
    for c, ip in routes:
        sp.run(["docker", "exec", c, "ip", "route", "del", ip + "/32"], check=False)
    run(k + ["delete", "ns", ns, "--wait=false"])
