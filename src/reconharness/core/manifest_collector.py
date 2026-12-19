"""Turns a declarative ToolManifest (YAML) into a working Collector."""

from __future__ import annotations

import re
from typing import Any, ClassVar

from reconharness.sdk.entity_types import host_of
from reconharness.sdk.manifest import ToolManifest
from reconharness.sdk.models import CollectResult, Entity
from reconharness.sdk.module import (
    Collector,
    EgressSpec,
    Health,
    ModuleContext,
    ModuleKind,
    ModuleManifest,
    Runner,
)


class ManifestCollector(Collector):
    manifest: ClassVar[ModuleManifest]  # set per instance below

    def __init__(self, tool: ToolManifest) -> None:
        self.tool = tool
        # instance attributes shadow the ClassVars declared on Collector
        self.manifest = ModuleManifest(  # type: ignore[misc]
            id=tool.id, name=tool.name, kind=ModuleKind.COLLECTOR, version=tool.version,
            description=tool.description, secrets=tool.secrets, enabled=tool.enabled,
        )
        self.consumes = tool.input.types  # type: ignore[misc]
        self.produces = set(tool.produces)  # type: ignore[misc]
        self.mode = tool.mode  # type: ignore[misc]
        self.batch = tool.input.batch  # type: ignore[misc]
        self.batch_size = tool.input.batch_size  # type: ignore[misc]
        self.concurrency = tool.limits.concurrency  # type: ignore[misc]
        self.parser = tool.output.format  # type: ignore[misc]
        self.mapping = tool.output.map  # type: ignore[misc]
        self._match = re.compile(tool.input.match) if tool.input.match else None

    def accepts(self, entity: Entity) -> bool:
        return self._match is None or self._match.search(entity.value) is not None

    def build_args(self, inputs: list[Entity]) -> tuple[list[str], dict[str, bytes]]:
        files: dict[str, bytes] = {}
        if self.tool.input.batch:
            files["targets.txt"] = ("\n".join(e.value for e in inputs) + "\n").encode()
            args = [a.replace("{{input_file}}", "{{input_dir}}/targets.txt") for a in self.tool.command]
        else:
            if len(inputs) != 1:
                raise ValueError(f"{self.id} takes exactly one input")
            # values were normalised and validated by the entity registry; argv means no shell
            args = [a.replace("{{target}}", inputs[0].value) for a in self.tool.command]
        return args, files

    def egress_spec(self, inputs: list[Entity], scope_cidrs: list[str]) -> EgressSpec:
        """The network destinations this job needs: the hosts it was handed, nothing else.

        Inputs reach a collector only after the policy gate found them in scope, so this list is the
        in-scope set by construction.
        """
        hosts: set[str] = set()
        cidrs = set(scope_cidrs)
        for e in inputs:
            if e.type == "ip":
                hosts.add(e.value)
            elif e.type == "cidr":
                cidrs.add(e.value)
            else:
                host = host_of(e.type, e.value)
                if host:
                    hosts.add(host)
        return EgressSpec(profile=self.tool.egress_profile, hosts=sorted(hosts), cidrs=sorted(cidrs))

    async def collect(self, inputs: list[Entity], ctx: ModuleContext) -> CollectResult:
        args, files = self.build_args(inputs)
        env = {k: ctx.secrets[k] for k in self.tool.secrets if k in ctx.secrets}
        res = await ctx.runner.run(
            image=self.tool.runtime.image, binary=self.tool.runtime.binary, args=args, input_files=files,
            env=env, timeout=self.tool.limits.timeout, memory=self.tool.limits.memory, cpus=self.tool.limits.cpus,
            egress=self.egress_spec(inputs, ctx.scan.scope_cidrs),
        )
        refused = (res.egress or {}).get("refused_private") or {}
        if refused:
            ctx.log(f"{self.id}: not contacted, resolves to a private address: {', '.join(sorted(refused)[:8])} "
                    "(add the range with --cidr, or set egress_allow_private for internal tests)")
        blocked = (res.egress or {}).get("blocked_packets") or 0
        if blocked:
            where = ", ".join((res.egress or {}).get("blocked_dest", [])[:8])
            ctx.log(f"{self.id}: egress guard blocked {blocked} packet(s)" + (f" to {where}" if where else ""))
        if res.timed_out:
            ctx.log(f"{self.id}: timed out after {self.tool.limits.timeout}s, keeping partial output")
        if res.truncated:
            ctx.log(f"{self.id}: output truncated at size cap")
        raw = res.stdout
        if self.tool.output.file:
            raw = res.files.get(self.tool.output.file, b"")
            if not raw and res.exit_code == 0:
                ctx.log(f"{self.id}: expected output file {self.tool.output.file} was not written")
        return CollectResult(raw=raw, content_type="text/plain", exit_code=res.exit_code, stderr=res.stderr,
                             egress=res.egress)

    async def health(self, runner: Runner | None = None) -> Health:
        image_present = getattr(runner, "image_present", None)
        if self.tool.runtime.type == "docker":
            if runner is None or image_present is None:
                return Health(ok=False, detail="no runner")
            if not await image_present(self.tool.runtime.image):
                return Health(ok=False, detail=f"image not pulled: {self.tool.runtime.image}")
            egress_ready = getattr(runner, "egress_ready", None)
            if egress_ready is not None and not await egress_ready():
                return Health(ok=False, detail="egress guard image not built")
            return Health(ok=True, detail=self.tool.runtime.image or "")
        import shutil

        ok = shutil.which(self.tool.runtime.binary or "") is not None
        return Health(ok=ok, detail=(self.tool.runtime.binary or "") if ok else f"{self.tool.runtime.binary} not found")

    def describe(self) -> dict[str, Any]:
        return self.tool.model_dump()
