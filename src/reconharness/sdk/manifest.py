"""Declarative tool manifests: add a CLI tool without writing Python.

A YAML file following ToolManifest is turned into a Collector by the kernel's
ManifestCollector. The command is an argv list (never a shell string), so target
values can't inject commands.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from reconharness.sdk.models import Mode

_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")
PLACEHOLDERS = {"{{target}}", "{{input_file}}", "{{output_dir}}"}


class RuntimeSpec(BaseModel):
    type: Literal["docker", "binary"] = "docker"
    image: str | None = None
    binary: str | None = None
    build: str | None = None  # name of a bundled Dockerfile folder (e.g. "kali") used to build `image` locally

    @model_validator(mode="after")
    def _check(self) -> RuntimeSpec:
        if self.type == "docker" and not self.image:
            raise ValueError("docker runtime needs image")
        if self.type == "binary" and not self.binary:
            raise ValueError("binary runtime needs binary")
        return self


class InputSpec(BaseModel):
    type: str | list[str]

    @property
    def types(self) -> set[str]:
        return {self.type} if isinstance(self.type, str) else set(self.type)
    batch: bool = False
    batch_size: int = 500
    match: str | None = None  # only inputs whose value matches this regex are sent to the tool

    @field_validator("match")
    @classmethod
    def _match(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                re.compile(v)
            except re.error as exc:
                raise ValueError(f"input.match is not a valid regex: {exc}") from exc
        return v


class OutputSpec(BaseModel):
    format: str = "jsonl"  # id of a registered parser: jsonl, json, lines, regex, or a tool-specific one
    file: str | None = None  # read this file from {{output_dir}} instead of stdout
    map: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("format")
    @classmethod
    def _format(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("output.format must be a parser id")
        return v

    @field_validator("file")
    @classmethod
    def _file(cls, v: str | None) -> str | None:
        if v is not None and (not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", v) or v.startswith(".")):
            raise ValueError("output.file must be a plain file name")
        return v


class Limits(BaseModel):
    timeout: int = 600
    memory: str = "512m"
    cpus: float = 1.0
    concurrency: int = 2


class ToolManifest(BaseModel):
    id: str
    name: str
    version: str = "0.1.0"
    description: str = ""
    category: str = "misc"
    mode: Mode = Mode.PASSIVE
    runtime: RuntimeSpec
    input: InputSpec
    produces: list[str]
    command: list[str]
    output: OutputSpec
    secrets: list[str] = Field(default_factory=list)
    limits: Limits = Field(default_factory=Limits)
    enabled: bool = True
    # What the tool's container may reach on the network (enforced by the egress guard):
    #   internet: any public address          dns: port 53 only
    #   targets:  only the addresses of the in-scope hosts this job was given
    # Left out: passive tools get internet, everything else gets targets.
    egress: Literal["internet", "dns", "targets"] | None = None
    license: str | None = None
    homepage: str | None = None

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("id must be lowercase letters, digits, - or _")
        return v

    @property
    def egress_profile(self) -> str:
        return self.egress or ("internet" if self.mode == Mode.PASSIVE else "targets")

    @model_validator(mode="after")
    def _placeholders(self) -> ToolManifest:
        joined = " ".join(self.command)
        found = set(re.findall(r"\{\{[^}]+\}\}", joined))
        unknown = found - PLACEHOLDERS
        if unknown:
            raise ValueError(f"unknown placeholders in command: {sorted(unknown)}")
        if self.input.batch and "{{input_file}}" not in found:
            raise ValueError("batch tools must read {{input_file}}")
        if not self.input.batch and "{{target}}" not in found:
            raise ValueError("single-input tools must use {{target}}")
        if self.output.file and "{{output_dir}}" not in found:
            raise ValueError("output.file needs {{output_dir}} in the command")
        return self
