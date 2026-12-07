# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Capture a fixed local ROS 2/DDS maintenance signal into a virtual indicator."""

from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing
import os
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from multiprocessing.connection import Connection
from pathlib import Path
from xml.etree import ElementTree

NAMESPACE = "/m4_virtual_indicator"
SENDER = "maintenance_source"
CONTROLLER = "virtual_indicator"
REQUEST_TOPIC = NAMESPACE + "/request"
RECEIPT_TOPIC = NAMESPACE + "/receipt"
SIGNAL = "scheduled-maintenance-indication"
RMW = "rmw_fastrtps_cpp"
PHASE_TIMEOUT = 10.0
CASES = (
    ("before", True, "lit"),
    ("maintenance-locked", False, "off"),
    ("restored-health", True, "lit"),
)


def RequireLocalRuntime() -> dict[str, object]:
    """Verify an isolated Linux network namespace and identify the installed ROS packages."""

    interfaces = Path("/proc/net/dev").read_text(encoding="ascii").splitlines()[2:]
    names = {line.partition(":")[0].strip() for line in interfaces}

    if names != {"lo"}:
        raise ValueError("the virtual indicator requires a network namespace with only loopback")

    rosRoot = Path("/opt/ros/jazzy/share")
    versions = {
        package: ElementTree.parse(rosRoot / package / "package.xml").findtext("version")
        for package in ("rclpy", RMW, "std_msgs")
    }

    if not all(versions.values()):
        raise ValueError("the pinned ROS 2 runtime is incomplete")

    os.environ.update({
        "ROS_DOMAIN_ID": "71", "ROS_AUTOMATIC_DISCOVERY_RANGE": "LOCALHOST",
        "RMW_IMPLEMENTATION": RMW,
    })
    os.environ.pop("ROS_STATIC_PEERS", None)
    os.environ.pop("ROS_LOCALHOST_ONLY", None)

    return {"distribution": "jazzy", "packages": versions, "interfaces": sorted(names)}


@contextmanager
def OpenNode(name: str):
    """Own the ROS lifecycle for one process independently of its peer."""

    import rclpy

    rclpy.init(args=[])
    node = rclpy.create_node(name, namespace=NAMESPACE)

    try:
        yield node

    finally:
        node.destroy_node()
        rclpy.try_shutdown()


def ObserveController(maintenanceEnabled: bool, channel: Connection) -> None:
    """Measure one DDS delivery and the installed controller's virtual output."""

    import rclpy
    from rclpy.duration import Duration
    from rclpy.utilities import get_rmw_implementation_identifier
    from std_msgs.msg import String

    with OpenNode(CONTROLLER) as node:
        responses = node.create_publisher(String, RECEIPT_TOPIC, 1)
        deliveries: list[str] = []
        indicatorLit = False

        def Receive(message: String) -> None:
            """Record the ordinary fixed signal and apply the configured maintenance lock."""

            nonlocal indicatorLit

            if message.data != SIGNAL:
                return

            deliveries.append(message.data)
            indicatorLit = maintenanceEnabled
            responses.publish(String(data="lit" if indicatorLit else "off"))

        node.create_subscription(String, REQUEST_TOPIC, Receive, 1)
        initial = indicatorLit
        deadline = time.monotonic() + PHASE_TIMEOUT

        while not deliveries and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)

        if deliveries != [SIGNAL] or not responses.wait_for_all_acked(Duration(seconds=2)):
            raise RuntimeError("the controller did not acknowledge a single DDS delivery")

        channel.send({
            "node": node.get_fully_qualified_name(),
            "implementation": get_rmw_implementation_identifier(),
            "input": deliveries[0], "initially_lit": initial, "finally_lit": indicatorLit,
        })


def ObserveSource(channel: Connection) -> None:
    """Publish the known request once after matching and wait for its response over DDS."""

    import rclpy
    from rclpy.utilities import get_rmw_implementation_identifier
    from std_msgs.msg import String

    with OpenNode(SENDER) as node:
        requests = node.create_publisher(String, REQUEST_TOPIC, 1)
        receipts: list[str] = []

        def Receive(message: String) -> None:
            """Record the response observed at the opposite DDS endpoint."""

            receipts.append(message.data)

        subscription = node.create_subscription(String, RECEIPT_TOPIC, Receive, 1)
        deadline = time.monotonic() + PHASE_TIMEOUT
        published = False

        while not receipts and time.monotonic() < deadline:
            if not published and requests.get_subscription_count() == 1:
                if subscription.get_publisher_count() == 1:
                    requests.publish(String(data=SIGNAL))
                    published = True

            rclpy.spin_once(node, timeout_sec=0.05)

        if not published or len(receipts) != 1:
            raise RuntimeError("the source did not receive a single DDS acknowledgement")

        channel.send({
            "node": node.get_fully_qualified_name(),
            "implementation": get_rmw_implementation_identifier(),
            "published": SIGNAL, "response": receipts[0],
        })


def MeasureCase(name: str, enabled: bool, expected: str) -> dict[str, object]:
    """Capture one phase in separate publisher and controller processes with a finite deadline."""

    context = multiprocessing.get_context("spawn")
    receiverResult, receiverOutput = context.Pipe(duplex=False)
    senderResult, senderOutput = context.Pipe(duplex=False)
    receiver = context.Process(target=ObserveController, args=(enabled, receiverOutput))
    sender = context.Process(target=ObserveSource, args=(senderOutput,))

    try:
        receiver.start()
        sender.start()
        receiverOutput.close()
        senderOutput.close()
        end = time.monotonic() + PHASE_TIMEOUT + 3

        for process in (receiver, sender):
            process.join(timeout=max(0.0, end - time.monotonic()))

            if process.exitcode != 0:
                raise RuntimeError("a local ROS 2 participant failed or exceeded its time limit")

        if not receiverResult.poll() or not senderResult.poll():
            raise RuntimeError("a local ROS 2 participant returned no evidence")

        control = receiverResult.recv()
        source = senderResult.recv()

    finally:
        for connected in (receiverResult, receiverOutput, senderResult, senderOutput):
            connected.close()

        for process in (receiver, sender):
            if process.is_alive():
                process.kill()
                process.join()

    if source["response"] != expected or control["finally_lit"] is not (expected == "lit"):
        raise RuntimeError("the measured virtual output disagrees with the scenario oracle")

    return {
        "phase": name, "maintenance_enabled": enabled,
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "controller": control, "source": source,
    }


def Main() -> int:
    """Run the explicitly selected scenario and emit its original UTC receipt."""

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--authorize-synthetic", required=True, action="store_true")
    parser.parse_args()

    try:
        runtime = RequireLocalRuntime()
        artifact = Path(sys.argv[0]).resolve(strict=True).read_bytes()
        started = datetime.now(timezone.utc)
        measured = [MeasureCase(name, enabled, expected) for name, enabled, expected in CASES]
        finished = datetime.now(timezone.utc)
        result = {
            "schema_version": 1, "profile": "ros2-virtual-indicator",
            "artifact_sha256": hashlib.sha256(artifact).hexdigest(),
            "started_at": started.isoformat(timespec="microseconds"),
            "finished_at": finished.isoformat(timespec="microseconds"),
            "runtime": runtime,
            "topics": {"request": REQUEST_TOPIC, "receipt": RECEIPT_TOPIC},
            "cases": measured,
        }

    except (OSError, EOFError, ValueError, RuntimeError) as error:
        parser.error(str(error))

    print(json.dumps(result, indent=2, sort_keys=True))

    return 0
