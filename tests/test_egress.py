"""Egress guard: every tool container runs behind a firewall that the kernel configures per job."""

from __future__ import annotations

import asyncio
from typing import Any, ClassVar

import pytest
import yaml
from conftest import make_engine

from reconharness.core.manifest_collector import ManifestCollector
from reconharness.core.runner import PRIVATE_RANGES, EgressError, ProcessRunner, docker_argv
from reconharness.modules import DOCKER_DIR, MANIFEST_DIR
from reconharness.sdk import (
    Collector,
    CollectResult,
    EgressSpec,
    Entity,
    Mode,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    ParseResult,
    RunnerResult,
    ToolManifest,
)

SETUP_OK = "resolved www.example.com 203.0.113.7\nunresolved gone.example.com\nok iptables\n"
REPORT = "blocked_packets 3\nblocked_dest 198.51.100.9\nok\n"


class FakeDocker(ProcessRunner):
    """ProcessRunner with the docker CLI replaced, recording the order of everything it would run."""

    def __init__(self, setup: tuple[int, str] = (0, SETUP_OK), tool: Any = None, **kw: Any) -> None:
        super().__init__(egress_image="reconharness/egress:latest", **kw)
        self.setup, self.tool = setup, tool
        self.calls: list[tuple[str, Any]] = []

    async def _docker(self, *args: str, stdin: bytes | None = None, timeout: float = 60) -> tuple[int, str]:
        if args[0] == "run":
            self.calls.append(("guard", list(args)))
            return 0, "containerid\n"
        if args[-1] == "setup":
            self.calls.append(("setup", (stdin or b"").decode()))
            return self.setup
        self.calls.append(("report", args[2]))
        return 0, REPORT

    async def _exec(self, argv, env, timeout, max_output, container):  # noqa: ANN001
        self.calls.append(("tool", argv))
        if isinstance(self.tool, BaseException):
            raise self.tool
        return RunnerResult(exit_code=0, stdout=b"out", stderr="")

    async def _remove_container(self, container: str) -> None:
        self.calls.append(("remove", container))

    def steps(self) -> list[str]:
        return [c[0] for c in self.calls]


def _run(runner: ProcessRunner, spec: EgressSpec | None, **kw: Any):  # noqa: ANN202
    return runner.run(image=kw.pop("image", "reconharness/kali:latest"), binary=kw.pop("binary", None),
                      args=["nmap", "x"], egress=spec, **kw)


TARGETS = EgressSpec(profile="targets", hosts=["www.example.com", "gone.example.com"])


async def test_guard_is_in_place_before_the_tool_and_removed_after():
    r = FakeDocker(network="corp-net")
    res = await _run(r, TARGETS)
    assert r.steps() == ["guard", "setup", "tool", "report", "remove"]

    guard = r.calls[0][1]
    name = guard[guard.index("--name") + 1]
    assert name.startswith("rh-net-") and "--cap-drop=ALL" in guard and "--cap-add=NET_ADMIN" in guard
    assert guard[guard.index("--network") + 1] == "corp-net"  # the guard joins the configured network
    assert r.calls[1][1].splitlines() == ["profile targets", "private deny", "host www.example.com",
                                          "host gone.example.com"]

    tool = r.calls[2][1]
    assert tool[tool.index("--network") + 1] == f"container:{name}" and tool.count("--network") == 1
    assert "--cap-drop=ALL" in tool and "NET_ADMIN" not in " ".join(tool)  # the tool cannot touch the firewall
    assert r.calls[-1] == ("remove", name)

    assert res.stdout == b"out"
    assert res.egress == {"profile": "targets", "enforced": True, "private": "deny", "cidrs": [],
                          "allowed": {"www.example.com": ["203.0.113.7"]}, "refused_private": {},
                          "unresolved": ["gone.example.com"], "blocked_packets": 3, "blocked_dest": ["198.51.100.9"]}


async def test_tool_never_starts_when_the_firewall_cannot_be_installed():
    for setup in ((1, "error no usable iptables"), (0, "resolved a 203.0.113.7\n"), (0, ""), (-9, "timed out")):
        r = FakeDocker(setup=setup)
        with pytest.raises(EgressError):
            await _run(r, TARGETS)
        assert "tool" not in r.steps() and r.steps()[-1] == "remove"


async def test_tool_is_skipped_when_no_input_resolves():
    r = FakeDocker(setup=(0, "unresolved www.example.com\nunresolved gone.example.com\nok iptables\n"))
    res = await _run(r, TARGETS)
    assert "tool" not in r.steps() and r.steps()[-1] == "remove"
    assert res.exit_code == 0 and res.egress["skipped"] is True and res.egress["allowed"] == {}


async def test_names_pointing_at_private_addresses_are_refused_unless_in_scope():
    setup = (0, "resolved intranet.example.com 10.1.2.3\nresolved www.example.com 203.0.113.7\n"
                "resolved meta.example.com 169.254.169.254\nresolved cgn.example.com 100.64.0.9\nok iptables\n")
    res = await _run(FakeDocker(setup=setup), TARGETS)
    assert res.egress["allowed"] == {"www.example.com": ["203.0.113.7"]}
    assert set(res.egress["refused_private"]) == {"intranet.example.com", "meta.example.com", "cgn.example.com"}

    scoped = EgressSpec(profile="targets", hosts=["intranet.example.com"], cidrs=["10.1.0.0/16"])
    r = FakeDocker(setup=setup)
    res = await _run(r, scoped)
    assert "intranet.example.com" in res.egress["allowed"] and "cidr 10.1.0.0/16" in r.calls[1][1]

    lab = FakeDocker(setup=setup, egress_allow_private=True)
    res = await _run(lab, TARGETS)
    assert res.egress["refused_private"] == {} and "private allow" in lab.calls[1][1]


async def test_guard_is_removed_when_the_tool_fails_or_the_scan_is_cancelled():
    for failure in (RuntimeError("boom"), asyncio.CancelledError()):
        r = FakeDocker(tool=failure)
        with pytest.raises(type(failure)):
            await _run(r, TARGETS)
        assert r.steps()[-2:] == ["report", "remove"] and r.calls[-1][1].startswith("rh-net-")


async def test_suspicious_destinations_and_profiles_are_refused():
    for spec in (EgressSpec(profile="targets", hosts=["a.example.com; rm -rf /"]),
                 EgressSpec(profile="targets", hosts=["a.example.com\nprofile internet"]),
                 EgressSpec(profile="targets", cidrs=["10.0.0.0/8 host evil"]),
                 EgressSpec(profile="anything")):
        r = FakeDocker()
        with pytest.raises(EgressError):
            await _run(r, spec)
        assert r.calls == []


async def test_local_binaries_cannot_dodge_the_guard():
    r = FakeDocker()
    res = await _run(r, TARGETS, image=None, binary="python")
    assert res.exit_code == 126 and "cannot be enforced" in res.stderr and r.calls == []
    open_net = await _run(r, EgressSpec(profile="internet"), image=None, binary="no-such-binary-rh")
    assert open_net.exit_code == 127  # reached the normal "not installed" path: allowed, but flagged as unenforced


async def test_guard_off_runs_the_tool_directly_and_says_so():
    class Plain(FakeDocker):
        def __init__(self) -> None:
            ProcessRunner.__init__(self, network="corp-net")
            self.setup, self.tool, self.calls = (0, ""), None, []

    r = Plain()
    res = await _run(r, TARGETS)
    assert r.steps() == ["tool"] and res.egress == {"profile": "targets", "enforced": False}
    assert r.egress_mode == "off" and await r.egress_ready() is True
    tool = r.calls[0][1]
    assert tool[tool.index("--network") + 1] == "corp-net"


def test_docker_argv_prefers_the_guard_namespace():
    argv = docker_argv(image="x/y:1", args=[], input_dir=None, env=None, memory="1g", cpus=1, name="rh-1",
                       network="corp-net", network_container="rh-net-1")
    assert argv[argv.index("--network") + 1] == "container:rh-net-1" and "corp-net" not in argv


# ---- what each tool may reach ---------------------------------------------------
def _tools() -> dict[str, ToolManifest]:
    return {p.stem: ToolManifest.model_validate(yaml.safe_load(p.read_text())) for p in MANIFEST_DIR.glob("*.yaml")}


def test_every_bundled_tool_declares_its_network_access():
    tools = _tools()
    assert all(t.egress is not None for t in tools.values())
    profiles = {name: t.egress for name, t in tools.items()}
    # anything that touches the target may reach the target and nothing else
    for name in ("httpx", "whatweb", "wafw00f", "nmap", "sslscan", "nikto", "nuclei", "ffuf"):
        assert profiles[name] == "targets", name
    assert profiles["dnsx"] == profiles["dnsrecon"] == "dns"
    for name, t in tools.items():
        if t.mode == Mode.ACTIVE:
            assert t.egress == "targets", name
        if t.egress == "internet":
            # amass and subjack carry their own public resolvers and cannot be pointed at another one;
            # each manifest says why it is on this profile
            assert t.mode == Mode.PASSIVE or name in ("amass", "subjack"), name


def test_default_profile_follows_the_mode():
    base = _tools()["nmap"].model_dump(mode="json")
    base.pop("egress")
    assert ToolManifest.model_validate({**base, "mode": "passive"}).egress_profile == "internet"
    assert ToolManifest.model_validate({**base, "mode": "light"}).egress_profile == "targets"
    assert ToolManifest.model_validate({**base, "mode": "active"}).egress_profile == "targets"
    with pytest.raises(ValueError):
        ToolManifest.model_validate({**base, "egress": "everything"})


def test_egress_spec_is_built_from_the_jobs_own_inputs():
    c = ManifestCollector(_tools()["nuclei"])
    spec = c.egress_spec([Entity(type="url", value="https://www.example.com/"),
                          Entity(type="url", value="http://app.example.com:8080/"),
                          Entity(type="ip", value="203.0.113.7"), Entity(type="cidr", value="198.51.100.0/24")],
                         ["192.0.2.0/24"])
    assert spec.profile == "targets"
    assert spec.hosts == ["203.0.113.7", "app.example.com", "www.example.com"]
    assert spec.cidrs == ["192.0.2.0/24", "198.51.100.0/24"]


def test_guard_script_denies_by_default():
    script = (DOCKER_DIR / "egress" / "egress.sh").read_text()
    assert "-P OUTPUT DROP" in script and "ip6tables -w -P OUTPUT DROP" in script
    assert "refusing to run without an IPv6 firewall" in script
    v4 = script.split('PRIVATE4="', 1)[1].split('"', 1)[0].split()
    v6 = script.split('PRIVATE6="', 1)[1].split('"', 1)[0].split()
    assert tuple(v4 + v6) == PRIVATE_RANGES  # the kernel's report and the firewall agree on what is private
    assert script.index("-j RH_BLOCK; done") < script.index('internet) "$IPT" -w -A OUTPUT -j ACCEPT')  # private first


# ---- kernel ---------------------------------------------------------------------
async def test_tool_is_not_ready_until_the_guard_image_exists():
    class Runner:
        def __init__(self, ready: bool) -> None:
            self.ready = ready

        async def image_present(self, image: str) -> bool:
            return True

        async def egress_ready(self) -> bool:
            return self.ready

    c = ManifestCollector(_tools()["nmap"])
    assert (await c.health(Runner(True))).ok
    health = await c.health(Runner(False))
    assert not health.ok and "egress guard" in health.detail


class GuardedTool(Collector):
    manifest: ClassVar[ModuleManifest] = ModuleManifest(id="guarded", name="g", kind=ModuleKind.COLLECTOR)
    consumes: ClassVar[set[str]] = {"domain"}
    produces: ClassVar[set[str]] = {"subdomain"}
    mode: ClassVar[Mode] = Mode.PASSIVE

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        return CollectResult(parsed=ParseResult(entities=[Entity(type="subdomain", value="www.example.com")]),
                             egress={"profile": "targets", "enforced": True, "blocked_packets": 2,
                                     "blocked_dest": ["198.51.100.9"]})


async def test_audit_log_records_what_the_guard_allowed_and_blocked(tmp_path):
    eng = make_engine(tmp_path, [GuardedTool()])
    scan = eng.create_scan("example.com", "passive")
    await eng.run_scan(scan.id)
    entries = eng.audit.entries(scan.id)
    started = next(e for e in entries if e.action == "scan.started")
    assert started.detail["egress"] == "unknown"  # the test runner has no guard; a real one says enforce or off
    done = next(e for e in entries if e.action == "job.finished")
    assert done.detail["egress"]["blocked_dest"] == ["198.51.100.9"] and done.detail["egress"]["enforced"] is True
    assert eng.audit.verify().ok
