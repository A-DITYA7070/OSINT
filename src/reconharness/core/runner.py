"""Runs tool processes. Docker by default, with hardening flags on every container.

Only this file starts processes. Commands are always argv lists, never shell strings.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import re
import shutil
import tempfile
import uuid
from pathlib import Path
from typing import Any

from reconharness.sdk.module import EgressSpec, RunnerResult

_SAFE_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,200}$")
_SAFE_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,100}$")
_SAFE_DEST = re.compile(r"^[A-Za-z0-9._:/-]{1,255}$")  # hostnames, addresses and CIDR ranges
_PROFILES = ("internet", "dns", "targets")
# Ranges the guard refuses unless private addresses are allowed or the range is in scope.
# Must stay identical to PRIVATE4 / PRIVATE6 in modules/docker/egress/egress.sh (a test checks it).
PRIVATE_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
                  "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/3", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
_PRIVATE_NETS = [ipaddress.ip_network(c) for c in PRIVATE_RANGES]


class EgressError(RuntimeError):
    """The egress guard could not be put in place. The tool is never started without it."""


def docker_argv(
    *,
    image: str,
    args: list[str],
    input_dir: str | None,
    env: dict[str, str] | None,
    output_dir: str | None = None,
    memory: str,
    cpus: float,
    name: str,
    network: str | None = None,
    network_container: str | None = None,
) -> list[str]:
    if not _SAFE_IMAGE.match(image):
        raise ValueError(f"refusing suspicious image reference: {image!r}")
    argv = [
        "docker", "run", "--rm", "--name", name,
        "--label", "reconharness=tool",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "256",
        "--memory", memory,
        "--cpus", str(cpus),
        "--tmpfs", "/tmp:rw,size=256m",  # noqa: S108 - inside the container
        "-e", "HOME=/tmp",
    ]
    if network_container:
        # share the egress guard's network namespace: its firewall applies, and with every
        # capability dropped this container cannot change it
        argv += ["--network", f"container:{network_container}"]
    elif network:
        argv += ["--network", network]
    for k in env or {}:
        if not _SAFE_ENV.match(k):
            raise ValueError(f"bad environment variable name {k!r}")
        # name only: docker copies the value from its own environment, so secrets never
        # appear in the process list or in `docker inspect` of the CLI invocation
        argv += ["-e", k]
    if input_dir:
        argv += ["-v", f"{input_dir}:/input:ro"]
    if output_dir:
        argv += ["-v", f"{output_dir}:/output:rw"]
    argv.append(image)
    argv.extend(args)
    return argv


def _collect_files(folder: Path, budget: int) -> dict[str, bytes]:
    """Read regular files the tool wrote (top level only, no symlinks), within a size budget."""
    out: dict[str, bytes] = {}
    for f in sorted(folder.iterdir()):
        if f.is_symlink() or not f.is_file():
            continue
        size = f.stat().st_size
        if size > budget:
            continue
        out[f.name] = f.read_bytes()
        budget -= size
    return out


class ProcessRunner:
    """Implements sdk.Runner using the local Docker CLI or a local binary."""

    def __init__(self, docker_bin: str = "docker", network: str | None = None, *,
                 egress_image: str | None = None, egress_allow_private: bool = False) -> None:
        self.docker_bin = docker_bin
        self.network = network
        self.egress_image = egress_image  # None: egress is not enforced
        self.egress_allow_private = egress_allow_private
        self._egress_ready = False

    @property
    def egress_mode(self) -> str:
        return "enforce" if self.egress_image else "off"

    async def egress_ready(self) -> bool:
        """True when egress is off, or the guard image is there to enforce it."""
        if not self.egress_image or self._egress_ready:
            return True
        self._egress_ready = await self.image_present(self.egress_image)
        return self._egress_ready

    def docker_available(self) -> bool:
        return shutil.which(self.docker_bin) is not None

    async def image_present(self, image: str) -> bool:
        if not self.docker_available():
            return False
        proc = await asyncio.create_subprocess_exec(
            self.docker_bin, "image", "inspect", image,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        return await proc.wait() == 0

    async def build(self, image: str, context: Path, no_cache: bool = False) -> bool:
        if not _SAFE_IMAGE.match(image):
            raise ValueError(f"refusing suspicious image reference: {image!r}")
        args = [self.docker_bin, "build", "--pull", "-t", image, str(context)]
        if no_cache:
            args.insert(2, "--no-cache")
        proc = await asyncio.create_subprocess_exec(*args)
        return await proc.wait() == 0

    async def pull(self, image: str) -> bool:
        proc = await asyncio.create_subprocess_exec(self.docker_bin, "pull", image)
        return await proc.wait() == 0

    async def run(
        self,
        *,
        image: str | None,
        binary: str | None,
        args: list[str],
        input_files: dict[str, bytes] | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 600,
        memory: str = "512m",
        cpus: float = 1.0,
        max_output: int = 50_000_000,
        egress: EgressSpec | None = None,
    ) -> RunnerResult:
        guard: str | None = None
        report: dict[str, Any] | None = None
        if egress is not None and self.egress_image:
            if image:
                guard, report = await self._start_guard(egress, timeout)
                if egress.profile == "targets" and not report["allowed"] and not egress.cidrs:
                    # nothing the job was given resolves: there is nowhere the tool may connect
                    await asyncio.shield(self._remove_container(guard))
                    return RunnerResult(exit_code=0, stdout=b"", stderr="no input resolved to an address",
                                        egress={**report, "skipped": True})
            elif egress.profile != "internet":
                return RunnerResult(exit_code=126, stdout=b"", egress={"profile": egress.profile, "enforced": False},
                                    stderr=f"egress '{egress.profile}' cannot be enforced for a local binary; "
                                           "run the tool in Docker or set egress: off")
            else:
                report = {"profile": egress.profile, "enforced": False}
        elif egress is not None:
            report = {"profile": egress.profile, "enforced": False}
        try:
            result = await self._run(image=image, binary=binary, args=args, input_files=input_files, env=env,
                                     timeout=timeout, memory=memory, cpus=cpus, max_output=max_output, guard=guard)
        finally:
            if guard:
                report = {**(report or {}), **await asyncio.shield(self._finish_guard(guard))}
        result.egress = report
        return result

    async def _docker(self, *args: str, stdin: bytes | None = None, timeout: float = 60) -> tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            self.docker_bin, *args, stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(stdin), timeout=timeout)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            return -9, "timed out"
        return proc.returncode or 0, out.decode(errors="replace")

    async def _start_guard(self, spec: EgressSpec, timeout: int) -> tuple[str, dict[str, Any]]:
        """Start the container that owns the tool's network namespace and install its firewall.

        Fails closed: any problem raises EgressError and the tool is not started.
        """
        if spec.profile not in _PROFILES:
            raise EgressError(f"unknown egress profile {spec.profile!r}")
        for dest in (*spec.hosts, *spec.cidrs):
            if not _SAFE_DEST.match(dest):
                raise EgressError(f"refusing suspicious destination {dest!r}")
        assert self.egress_image
        if not _SAFE_IMAGE.match(self.egress_image):
            raise EgressError(f"refusing suspicious image reference: {self.egress_image!r}")
        name = f"rh-net-{uuid.uuid4().hex[:10]}"
        argv = ["run", "-d", "--rm", "--name", name, "--label", "reconharness=egress",
                "--cap-drop=ALL", "--cap-add=NET_ADMIN", "--security-opt", "no-new-privileges",
                "--pids-limit", "512", "--memory", "128m",
                "--tmpfs", "/tmp:rw,size=16m", "--tmpfs", "/run:rw,size=1m"]  # noqa: S108 - inside the container
        if self.network:
            argv += ["--network", self.network]
        # the guard outlives the tool by a margin, then exits on its own if nobody removes it
        argv += [self.egress_image, "sleep", str(timeout + 300)]
        code, out = await self._docker(*argv)
        if code != 0:
            raise EgressError(f"could not start the egress guard: {out.strip()[-300:]}")
        policy = [f"profile {spec.profile}", f"private {'allow' if self.egress_allow_private else 'deny'}",
                  *(f"cidr {c}" for c in spec.cidrs), *(f"host {h}" for h in spec.hosts)]
        try:
            code, out = await self._docker("exec", "-i", name, "/egress.sh", "setup",
                                           stdin=("\n".join(policy) + "\n").encode(), timeout=300)
        except BaseException:
            await asyncio.shield(self._remove_container(name))
            raise
        lines = [ln.split() for ln in out.splitlines() if ln.strip()]
        if code != 0 or not lines or lines[-1][0] != "ok":
            await asyncio.shield(self._remove_container(name))
            raise EgressError(f"egress guard setup failed: {out.strip()[-300:]}")
        allowed: dict[str, list[str]] = {}
        refused: dict[str, list[str]] = {}  # resolved to a private address the firewall will not let through
        nets = [ipaddress.ip_network(c, strict=False) for c in spec.cidrs]
        for ln in lines:
            if ln[0] == "resolved" and len(ln) == 3:
                try:
                    addr = ipaddress.ip_address(ln[2])
                except ValueError:
                    continue
                private = any(addr in n for n in _PRIVATE_NETS if n.version == addr.version)
                in_scope = any(addr in n for n in nets if n.version == addr.version)
                reachable = self.egress_allow_private or not private or in_scope
                (allowed if reachable else refused).setdefault(ln[1], []).append(ln[2])
        return name, {"profile": spec.profile, "enforced": True, "private": "allow" if self.egress_allow_private
                      else "deny", "allowed": allowed, "refused_private": refused, "cidrs": spec.cidrs,
                      "unresolved": [ln[1] for ln in lines if ln[0] == "unresolved" and len(ln) == 2]}

    async def _finish_guard(self, name: str) -> dict[str, Any]:
        """Read what the firewall blocked, then remove the guard."""
        out: dict[str, Any] = {"blocked_packets": None, "blocked_dest": []}
        try:
            code, text = await self._docker("exec", name, "/egress.sh", "report", timeout=20)
            if code == 0:
                for ln in (x.split() for x in text.splitlines()):
                    if len(ln) == 2 and ln[0] == "blocked_packets" and ln[1].isdigit():
                        out["blocked_packets"] = int(ln[1])
                    elif len(ln) == 2 and ln[0] == "blocked_dest":
                        out["blocked_dest"].append(ln[1])
        finally:
            await self._remove_container(name)
        return out

    async def _run(
        self,
        *,
        image: str | None,
        binary: str | None,
        args: list[str],
        input_files: dict[str, bytes] | None,
        env: dict[str, str] | None,
        timeout: int,
        memory: str,
        cpus: float,
        max_output: int,
        guard: str | None,
    ) -> RunnerResult:
        workdir = tempfile.mkdtemp(prefix="rh-in-")
        outdir: str | None = None
        if any("{{output_dir}}" in a for a in args):
            outdir = tempfile.mkdtemp(prefix="rh-out-")
            os.chmod(outdir, 0o777)  # noqa: S103 - short-lived; the container runs as an unprivileged user
        try:
            for fname, data in (input_files or {}).items():
                if "/" in fname or "\\" in fname or fname.startswith("."):
                    raise ValueError(f"bad input file name {fname!r}")
                Path(workdir, fname).write_bytes(data)
                os.chmod(Path(workdir, fname), 0o644)
            if input_files:
                # mkdtemp gives 0700; with --cap-drop=ALL not even container root can read that.
                # Inputs are target names only (secrets travel by env), so world-readable is fine.
                os.chmod(workdir, 0o755)  # noqa: S103
            name = f"rh-{uuid.uuid4().hex[:10]}"
            if image:
                in_args = [a.replace("{{input_dir}}", "/input").replace("{{output_dir}}", "/output") for a in args]
                argv = docker_argv(image=image, args=in_args, input_dir=workdir if input_files else None,
                                   env=env, output_dir=outdir, memory=memory, cpus=cpus, name=name,
                                   network=self.network, network_container=guard)
                argv[0] = self.docker_bin
                child_env = {**os.environ, **env} if env else None
            elif binary:
                exe = shutil.which(binary)
                if not exe:
                    return RunnerResult(exit_code=127, stdout=b"", stderr=f"{binary} not installed")
                argv = [exe, *[a.replace("{{input_dir}}", workdir).replace("{{output_dir}}", outdir or "")
                               for a in args]]
                child_env = {**os.environ, **(env or {})}
            else:
                raise ValueError("need image or binary")
            result = await self._exec(argv, child_env, timeout, max_output, name if image else None)
            if outdir:
                result.files = _collect_files(Path(outdir), max_output)
            return result
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            if outdir:
                shutil.rmtree(outdir, ignore_errors=True)

    async def _exec(
        self, argv: list[str], env: dict[str, str] | None, timeout: int, max_output: int, container: str | None
    ) -> RunnerResult:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env
        )
        out = bytearray()
        truncated = False

        async def read_stdout() -> None:
            nonlocal truncated
            assert proc.stdout
            while chunk := await proc.stdout.read(65536):
                if len(out) + len(chunk) > max_output:
                    out.extend(chunk[: max_output - len(out)])
                    truncated = True
                    proc.kill()
                    break
                out.extend(chunk)

        async def read_stderr() -> bytes:
            assert proc.stderr
            tail = b""
            while chunk := await proc.stderr.read(65536):  # keep only the tail; never buffer it all
                tail = (tail + chunk)[-8000:]
            return tail

        timed_out = False
        clean_exit = False
        try:
            _, err = await asyncio.wait_for(asyncio.gather(read_stdout(), read_stderr()), timeout=timeout)
            code = await proc.wait()
            clean_exit = not truncated
        except TimeoutError:
            timed_out = True
            code, err = -9, b"timed out"
        finally:
            # Timeout, output cap or cancellation (scan cancelled, time budget hit): killing the
            # docker CLI does not stop the container, so remove it too. Otherwise a cancelled
            # scan would keep sending traffic to the target.
            if not clean_exit:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                if container:
                    await asyncio.shield(self._remove_container(container))
        return RunnerResult(exit_code=code, stdout=bytes(out), stderr=err.decode(errors="replace"),
                            truncated=truncated, timed_out=timed_out)

    async def _remove_container(self, container: str) -> None:
        kill = await asyncio.create_subprocess_exec(
            self.docker_bin, "rm", "-f", container,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await kill.wait()
