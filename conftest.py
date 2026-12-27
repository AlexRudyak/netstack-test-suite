"""Root pytest configuration: custom CLI options and the session-scoped
fixtures every test module builds on (DUT config, target profile, the
live Ethernet interface, payload settings).

The options this surface shares with `netstack-cli run` are declared once
in src/cli/options.py and registered on both, so the two can't drift. The
options below are the ones genuinely local to pytest (or spelled
differently here) — see that module's docstring for why each is excluded.
src/runner.py is the canonical caller of this CLI surface for both front
ends, and emits the matching subprocess flags.

None of these options are `required=True`: tests_internal/ must be able
to run standalone (self-validation, no DUT involved) without supplying
any of them. Tests that actually need a DUT (everything under tests/)
request the `dut_config` fixture, which fails fast with a clear message
if the required values weren't supplied.
"""
from __future__ import annotations

import platform
from pathlib import Path

import pytest

from src.cli.options import register_pytest_options, shared_options
from src.collection_policy import skip_reason
from src.config import (
    DUTConfig,
    ProxyLeg,
    Role,
    random_ephemeral_port,
    resolve_leg_target,
    resolve_role,
)
from src.errors import NetstackError
from src.packet_engine.interface import NetworkInterface
from src.packet_engine.payloads import PayloadMode
from src.proxy.config import DEFAULT_BACKEND_PORT, ProxyConfig, ProxyMode
from src.reporting.collector import PacketEventLogWriter
from src.target_profiles import TargetProfile, get_profile, list_profiles


# Declared once in src/cli/options.py and registered on both this surface
# and `netstack-cli run`, so the two can't drift apart.
SHARED_OPTIONS = shared_options(
    role_choices=tuple(r.value for r in Role),
    payload_modes=tuple(m.value for m in PayloadMode),
    proxy_modes=tuple(m.value for m in ProxyMode),
    proxy_legs=tuple(leg.value for leg in ProxyLeg),
    backend_port=DEFAULT_BACKEND_PORT,
)


def selected_proxy_leg(config: pytest.Config) -> ProxyLeg | None:
    value = config.getoption("--proxy-leg")
    return ProxyLeg(value) if value else None


def effective_role(config: pytest.Config) -> Role:
    """The role this run plays — see `src.config.resolve_role`."""
    return resolve_role(selected_proxy_leg(config), Role(config.getoption("--role")))


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip tests that don't apply to the selected --role or topology, at
    collection time (before any fixture — including the privileged
    network_interface — is set up, which a function-scoped skip fixture
    can't guarantee).

    Role is declared per test with the `client` / `server` markers; a test
    with neither defaults to client-only. `internal` tests (tests_internal/)
    are never role-filtered.
    """
    role = effective_role(config).value
    proxy_mode = config.getoption("--proxy-mode")
    for item in items:
        reason = skip_reason(item, role=role, proxy_mode=proxy_mode)
        if reason:
            item.add_marker(pytest.mark.skip(reason=reason))


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("netstack")
    register_pytest_options(group, SHARED_OPTIONS)

    # pytest-only, or spelled differently here than on the CLI — see the
    # module docstring of src/cli/options.py for why each is not shared.
    group.addoption(
        "--target-stack",
        choices=list_profiles(),
        default=None,
        help="Behavioral profile to assert stack-characteristic checks against.",
    )
    group.addoption("--dut-ip", default=None, help="DUT IP address.")
    group.addoption("--dut-iface", default=None, help="Local Ethernet interface facing the DUT.")
    group.addoption("--payload-text", default=None, help="Custom payload as text (payload-mode=custom).")
    group.addoption("--payload-hex", default=None, help="Custom payload as hex (payload-mode=custom).")
    group.addoption("--payload-file", default=None, help="Custom payload loaded from a file (payload-mode=custom).")
    group.addoption(
        "--live-events-log",
        default=None,
        help="Path to append live PacketEvent JSON lines to, for GUI real-time plotting.",
    )
    group.addoption("--capture-pcap", default=None, help="Path to write the full run's pcap capture to.")
    group.addoption(
        "--no-packet-comments",
        action="store_true",
        default=False,
        help="Do not tag captured packets with their owning test (pcapng packet comments).",
    )
    group.addoption(
        "--debug-log",
        default=None,
        help="Enable debug mode: write a tshark-style per-packet debug log to this path.",
    )
    group.addoption(
        "--allowed-targets",
        action="append",
        default=[],
        help="CIDR range(s) authorized for vuln-marked tests. May be given multiple times.",
    )
    group.addoption(
        "--confirm-vuln-tests",
        action="store_true",
        default=False,
        help="Explicit confirmation required to run vuln-marked tests.",
    )


@pytest.fixture(scope="session")
def dut_config(pytestconfig: pytest.Config) -> DUTConfig:
    target_ip = pytestconfig.getoption("--dut-ip")
    iface = pytestconfig.getoption("--dut-iface")
    target_stack = pytestconfig.getoption("--target-stack")
    leg = selected_proxy_leg(pytestconfig)

    # A front leg retargets to the proxy's front address/port rather than
    # making the operator pass the same host twice (src.config's rule).
    target_ip, target_port = resolve_leg_target(
        leg,
        target_ip=target_ip,
        target_port=pytestconfig.getoption("--dut-port"),
        proxy_host=pytestconfig.getoption("--proxy-host"),
        proxy_port=pytestconfig.getoption("--proxy-port"),
    )

    # Still unspecified ⇒ one random ephemeral port for the whole session
    # (this fixture is session-scoped, so it's resolved exactly once).
    if target_port is None:
        target_port = random_ephemeral_port()

    config = DUTConfig(
        interface=iface,
        target_ip=target_ip,
        target_stack=target_stack,
        target_mac=pytestconfig.getoption("--dut-mac"),
        target_port=target_port,
        source_port=pytestconfig.getoption("--dut-source-port"),
        allowed_targets=tuple(pytestconfig.getoption("--allowed-targets")),
        role=effective_role(pytestconfig),
        proxy_leg=leg,
    )

    missing = config.missing_required()
    if missing:
        pytest.fail(
            "This test requires a DUT target, missing: "
            f"{', '.join(missing)}. (Running tests_internal/ alone needs none of these.)"
        )
    return config


@pytest.fixture(scope="session")
def selected_role(pytestconfig: pytest.Config) -> Role:
    return effective_role(pytestconfig)


@pytest.fixture(scope="session")
def proxy_config(pytestconfig: pytest.Config) -> ProxyConfig:
    """Topology for the proxy-DUT tests.

    Only reached by `proxy`-marked tests, which the collection hook already
    skips when --proxy-mode is absent.
    """
    raw_mode = pytestconfig.getoption("--proxy-mode")
    if not raw_mode:
        # The collection hook skips proxy-marked tests when --proxy-mode is
        # absent, so this is unreachable through the normal path — but the
        # guarantee rests on a marker on the test, not on anything here, and
        # ProxyMode(None) is an unhelpful way to find that out.
        pytest.fail(
            "--proxy-mode is required for proxy tests "
            f"({'|'.join(m.value for m in ProxyMode)}); see docs/proxy_testing.md."
        )
    backend_host = pytestconfig.getoption("--backend-host")
    if not backend_host:
        pytest.fail(
            "--backend-host is required for proxy tests: the origin address the DUT must "
            "reach, i.e. where the backend instance (`netstack-cli proxy-serve`) listens."
        )
    try:
        return ProxyConfig(
            mode=ProxyMode(raw_mode),
            backend_host=backend_host,
            backend_port=pytestconfig.getoption("--backend-port"),
            proxy_host=pytestconfig.getoption("--proxy-host"),
            proxy_port=pytestconfig.getoption("--proxy-port"),
        )
    except (NetstackError, ValueError) as exc:  # ValueError: the enum lookup
        pytest.fail(str(exc))


@pytest.fixture(scope="session")
def target_profile(dut_config: DUTConfig) -> TargetProfile:
    return get_profile(dut_config.target_stack)


@pytest.fixture(scope="session")
def confirm_vuln_tests(pytestconfig: pytest.Config) -> bool:
    return bool(pytestconfig.getoption("--confirm-vuln-tests"))


@pytest.fixture(autouse=True)
def enforce_vuln_authorization(request: pytest.FixtureRequest) -> None:
    """Every `vuln`-marked test passes the safety gate before its body runs.

    Driven by the marker rather than called by hand at the top of each test.
    The hand-called form was enforcement by convention: three of the four
    `vuln`-marked tests called `enforce_vuln_test_authorization` and the
    fourth (tests/icmp/test_icmp_errors.py) simply did not, so it fired
    malformed traffic at whatever `--dut-ip` named with neither the
    allow-list check nor the confirmation flag — and nothing in the suite
    could notice the omission, because a missing call looks like no call.

    Autouse so a new `@pytest.mark.vuln` test is covered the moment it is
    written; it is a no-op for every unmarked test, which is all of them
    except four.

    This is function-scoped, so the session-scoped `network_interface` — and
    with it `require_elevation` — is set up first: on an unelevated host the
    privilege error is what the operator sees, and the authorization error
    only after that is fixed. Both are setup errors, so an unauthorized test
    body never runs either way; the ordering only decides which blocker is
    reported first.
    """
    if request.node.get_closest_marker("vuln") is None:
        return

    from src.utils.safety import enforce_vuln_test_authorization

    enforce_vuln_test_authorization(
        request.getfixturevalue("dut_config"),
        confirmed=request.getfixturevalue("confirm_vuln_tests"),
    )


@pytest.fixture(scope="session")
def payload_settings(pytestconfig: pytest.Config) -> dict:
    from src.packet_engine.payloads import resolve_custom_source

    mode = PayloadMode(pytestconfig.getoption("--payload-mode"))
    custom = None
    if mode is PayloadMode.CUSTOM:
        custom = resolve_custom_source(
            text=pytestconfig.getoption("--payload-text"),
            hex_str=pytestconfig.getoption("--payload-hex"),
            file=pytestconfig.getoption("--payload-file"),
        )
        if custom is None:
            raise pytest.UsageError(
                "--payload-mode=custom requires one of --payload-text, --payload-hex, --payload-file"
            )
    return {"mode": mode, "size": pytestconfig.getoption("--payload-size"), "custom": custom}


@pytest.fixture(scope="session")
def network_interface(pytestconfig: pytest.Config, dut_config: DUTConfig):
    """Session-scoped: raw sockets are expensive to open/close, so this is
    opened once and reused across the whole run; individual tests layer
    their own sniff filters and cleanup on top. Flushes the run's pcap
    capture on session teardown.
    """
    from scapy.arch import get_if_addr

    from src.packet_engine.rst_guard import start_for_host
    from src.utils.permissions import require_elevation

    require_elevation()

    live_events_path = pytestconfig.getoption("--live-events-log")
    capture_path = pytestconfig.getoption("--capture-pcap")
    writer = PacketEventLogWriter(Path(live_events_path)) if live_events_path else None

    # See src/packet_engine/rst_guard.py: on Windows, the host's own
    # TCP/IP stack answers the DUT's replies with its own RST before the
    # test framework ever processes them, since these are raw L2 sends the
    # OS never opened a socket for. A no-op on every other host OS.
    rst_guard = start_for_host(get_if_addr(dut_config.interface))

    iface = NetworkInterface(
        dut_config.interface,
        capture_path=Path(capture_path) if capture_path else None,
        on_packet=writer,
        debug_logger=getattr(pytestconfig, "_netstack_debug_logger", None),
        packet_comments=not pytestconfig.getoption("--no-packet-comments"),
    )
    yield iface
    iface.close()
    if writer:
        writer.close()
    if rst_guard is not None:
        rst_guard.stop()


@pytest.fixture(scope="session")
def host_platform() -> str:
    return platform.system()


# --- Debug logging (opt-in via --debug-log) --------------------------------
# The DebugLogger is created once per session in pytest_configure, stashed on
# `config`, consumed by the network_interface fixture, and its test-boundary
# lines are written by _DebugBoundaryPlugin's hooks so packet lines sit
# inside the test that produced them.


class _DebugBoundaryPlugin:
    def __init__(self, logger) -> None:
        self._logger = logger

    def pytest_runtest_logstart(self, nodeid: str, location) -> None:
        self._logger.log_event(f">>> START {nodeid}")

    def pytest_runtest_logreport(self, report) -> None:
        if report.when in ("setup", "call", "teardown"):
            self._logger.log_event(
                f"    {report.when:<8} {report.nodeid} -> {report.outcome}"
            )

    def pytest_runtest_logfinish(self, nodeid: str, location) -> None:
        self._logger.log_event(f"<<< END   {nodeid}")


def pytest_configure(config: pytest.Config) -> None:
    debug_path = config.getoption("--debug-log")
    if not debug_path:
        return
    from src.utils.debug_log import DebugLogger

    logger = DebugLogger(Path(debug_path))
    config._netstack_debug_logger = logger  # type: ignore[attr-defined]
    config.pluginmanager.register(_DebugBoundaryPlugin(logger), name="netstack_debug_boundary")


def pytest_unconfigure(config: pytest.Config) -> None:
    logger = getattr(config, "_netstack_debug_logger", None)
    if logger is not None:
        logger.close()
        config._netstack_debug_logger = None  # type: ignore[attr-defined]
