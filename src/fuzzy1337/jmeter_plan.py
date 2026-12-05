# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Review a finite saved JMeter plan without starting a workload."""

from __future__ import annotations

import re
from xml.etree import ElementTree

__all__ = ["MAX_JMETER_PLAN_BYTES", "ParseSavedJMeterPlan"]

MAX_JMETER_PLAN_BYTES = 64 * 1024
_MAX_THREADS = 10
_MAX_LOOPS = 20
_MAX_SAMPLERS = 8
_MAX_SAMPLES = 200
_INVALID_PLAN = "Saved JMeter plan is outside the static review profile"
_INTEGER = re.compile(r"[1-9][0-9]{0,4}")
_PATH = re.compile(r"/(?:[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?)?")
_DECLARATION = re.compile(r"<!(?:DOCTYPE|ENTITY)|<\?(?!xml[ \t\r\n])")
_PLAN_PROPERTIES = frozenset({
    "TestPlan.comments", "TestPlan.functional_mode", "TestPlan.tearDown_on_shutdown",
    "TestPlan.serialize_threadgroups", "TestPlan.user_defined_variables",
    "TestPlan.user_define_classpath",
})
_GROUP_PROPERTIES = frozenset({
    "ThreadGroup.num_threads", "ThreadGroup.ramp_time", "ThreadGroup.main_controller",
    "ThreadGroup.scheduler", "ThreadGroup.on_sample_error", "ThreadGroup.duration",
    "ThreadGroup.delay", "ThreadGroup.same_user_on_next_iteration",
})
_DISABLED_HTTP = (
    "HTTPSampler.follow_redirects", "HTTPSampler.auto_redirects", "HTTPSampler.image_parser",
)
_HTTP_PROPERTIES = frozenset({
    "HTTPsampler.Arguments", "HTTPSampler.domain", "HTTPSampler.port", "HTTPSampler.protocol",
    "HTTPSampler.method", "HTTPSampler.path", "HTTPSampler.implementation",
    "HTTPSampler.connect_timeout", "HTTPSampler.response_timeout", "HTTPSampler.use_keepalive",
    "HTTPSampler.DO_MULTIPART_POST", "HTTPSampler.postBodyRaw", "HTTPSampler.contentEncoding",
    *_DISABLED_HTTP,
})


def PlanChildren(element: ElementTree.Element) -> tuple[ElementTree.Element, ...]:
    """Require structural XML nodes to contain only children and whitespace.

    Args:
        element: Parsed container in the finite JMX grammar.

    Returns:
        Ordered original children without silently accepting mixed content.
    """

    children = tuple(element)

    if (element.text or "").strip() or any((child.tail or "").strip() for child in children):
        raise ValueError(_INVALID_PLAN)

    return children


def PlanTree(
    tree: ElementTree.Element,
) -> tuple[tuple[ElementTree.Element, ElementTree.Element], ...]:
    """Read the alternating component and child-tree pairs in an original JMX hash tree.

    Args:
        tree: Structural hashTree element from the fixed JMeter save format.

    Returns:
        Ordered pairs for the selected level.
    """

    children = PlanChildren(tree)

    if tree.tag != "hashTree" or tree.attrib or len(children) % 2:
        raise ValueError(_INVALID_PLAN)

    return tuple(zip(children[::2], children[1::2], strict=True))


def PlanProperties(element: ElementTree.Element,
                   allowed: frozenset[str]) -> dict[str, ElementTree.Element]:
    """Require a closed and duplicate-free property vocabulary for one component.

    Args:
        element: Original enabled component or nested selected element property.
        allowed: Exact property names consumed by this component's profile.

    Returns:
        Original property nodes indexed by canonical name.
    """

    result: dict[str, ElementTree.Element] = {}

    for child in PlanChildren(element):
        name = child.get("name", "")

        if name not in allowed or name in result:
            raise ValueError(_INVALID_PLAN)

        result[name] = child

    return result


def PlanComponent(element: ElementTree.Element, name: str, gui: str,
                  allowed: frozenset[str]) -> dict[str, ElementTree.Element]:
    """Verify one enabled built-in component and consume its declared properties.

    Args:
        element: Original plan component.
        name: Expected built-in test element name.
        gui: Expected metadata class when provided by the JMX serializer.
        allowed: Fixed property vocabulary for the component.

    Returns:
        Admitted original properties.
    """

    metadata = {"testclass", "guiclass", "testname", "enabled"}

    if (element.tag != name or set(element.attrib) - metadata
            or element.get("enabled", "true") != "true"
            or element.get("testclass", name) != name or element.get("guiclass", gui) != gui):
        raise ValueError(_INVALID_PLAN)

    return PlanProperties(element, allowed)


def PlanScalar(properties: dict[str, ElementTree.Element], name: str,
               tags: tuple[str, ...], default: str | None = None) -> str:
    """Require one literal scalar property in its supported XML representation.

    Args:
        properties: Already admitted property map.
        name: Canonical property to read.
        tags: Allowed literal value element names.
        default: Explicit profile default when omission is supported.

    Returns:
        Original literal, or the declared default.
    """

    element = properties.get(name)

    if element is None and default is not None:
        return default

    if (element is None or element.tag not in tags
            or set(element.attrib) != {"name"} or len(element)):
        raise ValueError(_INVALID_PLAN)

    return element.text or ""


def PlanNumber(properties: dict[str, ElementTree.Element], name: str,
               minimum: int, maximum: int) -> int:
    """Read a bounded positive decimal plan limit.

    Args:
        properties: Admitted original property map.
        name: Exact limit property.
        minimum: Inclusive lower bound.
        maximum: Inclusive upper bound.

    Returns:
        Canonical literal integer inside the bounds.
    """

    literal = PlanScalar(properties, name, ("stringProp", "intProp"))

    if _INTEGER.fullmatch(literal) is None or not minimum <= int(literal) <= maximum:
        raise ValueError(_INVALID_PLAN)

    return int(literal)


def PlanElementProperty(properties: dict[str, ElementTree.Element], name: str,
                        expected: str, gui: str) -> ElementTree.Element:
    """Verify the fixed original type of one nested property.

    Args:
        properties: Admitted original property map.
        name: Exact property key of the selected nested value.
        expected: Required JMeter nested value type.
        gui: Expected metadata class when provided by the JMX serializer.

    Returns:
        Original nested value to validate with its type-specific rules.
    """

    element = properties.get(name)
    metadata = {"name", "elementType", "guiclass", "testclass", "testname", "enabled"}

    if (element is None or element.tag != "elementProp" or set(element.attrib) - metadata
            or element.get("elementType") != expected
            or element.get("testclass", expected) != expected
            or element.get("enabled", "true") != "true" or element.get("guiclass", gui) != gui):
        raise ValueError(_INVALID_PLAN)

    return element


def RequireEmptyPlanArguments(properties: dict[str, ElementTree.Element], name: str,
                              gui: str) -> None:
    """Allow an absent or empty original Arguments container.

    Args:
        properties: Admitted plan or HTTP sampler properties.
        name: Exact empty-container property name.
        gui: Expected Arguments panel for the owning component.
    """

    if name not in properties:
        return

    arguments = PlanElementProperty(properties, name, "Arguments", gui)
    children = PlanChildren(arguments)

    if len(children) != 1 or children[0].tag != "collectionProp" or (
        children[0].attrib != {"name": "Arguments.arguments"} or PlanChildren(children[0])
    ):
        raise ValueError(_INVALID_PLAN)


def ReviewPlanHttp(sampler: ElementTree.Element) -> tuple[int, str]:
    """Verify one bounded built-in HTTP sampler without saving its destination path.

    Args:
        sampler: One original enabled HTTP sampler with an empty child tree.

    Returns:
        Local port for consistency checking and declared request method.
    """

    values = PlanComponent(sampler, "HTTPSamplerProxy", "HttpTestSampleGui", _HTTP_PROPERTIES)
    method = PlanScalar(values, "HTTPSampler.method", ("stringProp",))
    path = PlanScalar(values, "HTTPSampler.path", ("stringProp",))

    if (method not in {"GET", "HEAD"} or len(path) > 160 or _PATH.fullmatch(path) is None
            or PlanScalar(values, "HTTPSampler.domain", ("stringProp",)) != "127.0.0.1"
            or PlanScalar(values, "HTTPSampler.protocol", ("stringProp",)) != "http"
            or PlanScalar(values, "HTTPSampler.implementation", ("stringProp",)) != "HttpClient4"
            or any(PlanScalar(values, name, ("boolProp",)) != "false" for name in _DISABLED_HTTP)
            or any(PlanScalar(values, name, ("boolProp",), "false") != "false" for name in (
                "HTTPSampler.DO_MULTIPART_POST", "HTTPSampler.postBodyRaw",
            )) or PlanScalar(values, "HTTPSampler.contentEncoding", ("stringProp",), "")):
        raise ValueError(_INVALID_PLAN)

    if PlanScalar(values, "HTTPSampler.use_keepalive", ("boolProp",), "true") not in {
        "true", "false",
    }:
        raise ValueError(_INVALID_PLAN)

    RequireEmptyPlanArguments(values, "HTTPsampler.Arguments", "HTTPArgumentsPanel")
    PlanNumber(values, "HTTPSampler.connect_timeout", 1, 5000)
    PlanNumber(values, "HTTPSampler.response_timeout", 1, 5000)

    return PlanNumber(values, "HTTPSampler.port", 1, 65535), method


def ParseSavedJMeterPlan(raw: bytes) -> dict[str, object]:
    """Check a JMeter 5.6.3 plan's static structure and count configured samples.

    Args:
        raw: Exact pinned bytes of one explicitly selected original plan.

    Returns:
        Aggregate configuration facts without raw XML, names or destinations.

    Raises:
        ValueError: Invalid encoding, unsupported structure or a budget violation.
    """

    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_JMETER_PLAN_BYTES:
        raise ValueError(_INVALID_PLAN)

    try:
        source = raw.decode("utf-8")

        if _DECLARATION.search(source) is not None:
            raise ValueError(_INVALID_PLAN)

        root = ElementTree.fromstring(source)

    except (UnicodeError, ElementTree.ParseError):
        raise ValueError(_INVALID_PLAN) from None

    if root.tag != "jmeterTestPlan" or root.attrib != {
        "version": "1.2", "properties": "5.0", "jmeter": "5.6.3",
    }:
        raise ValueError(_INVALID_PLAN)

    (planTree,) = PlanChildren(root)
    ((plan, planChildren),) = PlanTree(planTree)
    planValues = PlanComponent(plan, "TestPlan", "TestPlanGui", _PLAN_PROPERTIES)

    if (PlanScalar(planValues, "TestPlan.user_define_classpath", ("stringProp",), "")
            or PlanScalar(planValues, "TestPlan.functional_mode", ("boolProp",), "false") != "false"
            or PlanScalar(planValues, "TestPlan.serialize_threadgroups", ("boolProp",), "false")
            != "false"
            or PlanScalar(planValues, "TestPlan.tearDown_on_shutdown", ("boolProp",), "true")
            not in {"true", "false"}):
        raise ValueError(_INVALID_PLAN)

    PlanScalar(planValues, "TestPlan.comments", ("stringProp",), "")
    RequireEmptyPlanArguments(planValues, "TestPlan.user_defined_variables", "ArgumentsPanel")
    ((group, groupChildren),) = PlanTree(planChildren)
    groupValues = PlanComponent(group, "ThreadGroup", "ThreadGroupGui", _GROUP_PROPERTIES)

    if (PlanScalar(groupValues, "ThreadGroup.scheduler", ("boolProp",), "false") != "false"
            or PlanScalar(groupValues, "ThreadGroup.on_sample_error", ("stringProp",), "continue")
            != "continue" or any(PlanScalar(groupValues, name, ("stringProp", "longProp"), "")
                                 not in {"", "0"} for name in (
                                     "ThreadGroup.duration", "ThreadGroup.delay",
                                 ))):
        raise ValueError(_INVALID_PLAN)

    sameUser = PlanScalar(groupValues, "ThreadGroup.same_user_on_next_iteration", ("boolProp",),
                          "true")

    if sameUser not in {"true", "false"}:
        raise ValueError(_INVALID_PLAN)

    loop = PlanElementProperty(groupValues, "ThreadGroup.main_controller", "LoopController",
                               "LoopControlPanel")
    loopValues = PlanProperties(loop, frozenset({"LoopController.loops",
                                                 "LoopController.continue_forever"}))

    if PlanScalar(loopValues, "LoopController.continue_forever", ("boolProp",)) != "false":
        raise ValueError(_INVALID_PLAN)

    threads = PlanNumber(groupValues, "ThreadGroup.num_threads", 1, _MAX_THREADS)
    rampUp = PlanNumber(groupValues, "ThreadGroup.ramp_time", 1, 30)
    loops = PlanNumber(loopValues, "LoopController.loops", 1, _MAX_LOOPS)
    entries = PlanTree(groupChildren)

    if not 2 <= len(entries) <= _MAX_SAMPLERS + 1 or any(PlanTree(tree) for _, tree in entries):
        raise ValueError(_INVALID_PLAN)

    timers = [entry for entry, _ in entries if entry.tag == "ConstantTimer"]

    if len(timers) != 1:
        raise ValueError(_INVALID_PLAN)

    timer = PlanComponent(timers[0], "ConstantTimer", "ConstantTimerGui",
                          frozenset({"ConstantTimer.delay"}))
    delay = PlanNumber(timer, "ConstantTimer.delay", 50, 5000)
    samplers = [ReviewPlanHttp(entry) for entry, _ in entries if entry.tag != "ConstantTimer"]
    samples = threads * loops * len(samplers)

    if len({port for port, _ in samplers}) != 1 or samples > _MAX_SAMPLES:
        raise ValueError(_INVALID_PLAN)

    return {
        "declared_jmeter_version": "5.6.3", "threads": threads, "iterations": loops,
        "ramp_up_seconds": rampUp, "pacing_ms": delay, "sampler_count": len(samplers),
        "configured_sample_count": samples, "declared_methods": [method for _, method in samplers],
    }
