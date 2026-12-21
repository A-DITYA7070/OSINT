"""Policy / scope engine. Enforced in code: no prompt or module can bypass it."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from reconharness.sdk.entity_types import host_of, normalize_cidr, normalize_hostname
from reconharness.sdk.models import Entity, Mode, Scope


class PolicyDenied(Exception):
    pass


@dataclass
class ScopeRules:
    domains: list[str] = field(default_factory=list)  # root domains; subdomains are included
    cidrs: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)  # hostnames (and their subdomains) to leave out

    def __post_init__(self) -> None:
        self.domains = [normalize_hostname(d) for d in self.domains]
        self.exclude = [normalize_hostname(d) for d in self.exclude]
        self._nets = [ipaddress.ip_network(normalize_cidr(c)) for c in self.cidrs]

    @staticmethod
    def _under(host: str, root: str) -> bool:
        return host == root or host.endswith("." + root)

    def classify_host(self, host: str) -> Scope:
        if any(self._under(host, ex) for ex in self.exclude):
            return Scope.OUT
        if any(self._under(host, d) for d in self.domains):
            return Scope.IN
        return Scope.OUT

    def classify_ip(self, ip: str) -> Scope:
        addr = ipaddress.ip_address(ip)
        if any(addr in net for net in self._nets):
            return Scope.IN
        # An IP resolved from an in-scope host may be shared (CDN, cloud). Never expand it
        # unless the CIDR is explicitly in scope.
        return Scope.UNKNOWN

    def classify(self, entity: Entity) -> Scope:
        if entity.type == "ip":
            return self.classify_ip(entity.value)
        if entity.type == "cidr":
            net = ipaddress.ip_network(entity.value)
            return Scope.IN if any(net.subnet_of(n) for n in self._nets if n.version == net.version) else Scope.OUT  # type: ignore[arg-type]
        if entity.type == "repository":
            # A repository is the target's own only when the collector matched its owner to an in-scope
            # domain. Anything else (someone else's code that mentions the target) is listed, never scanned.
            return Scope.IN if entity.attrs.get("ownership") == "target" else Scope.OUT
        host = host_of(entity.type, entity.value)
        if host is None:
            # a secret found in a repository: only in-scope repositories are ever scanned
            return Scope.IN if entity.type == "secret" else Scope.UNKNOWN
        try:
            ipaddress.ip_address(host)
            return self.classify_ip(host)
        except ValueError:
            return self.classify_host(host)


@dataclass
class Policy:
    scope: ScopeRules
    max_mode: Mode = Mode.PASSIVE

    @staticmethod
    def check_start(max_mode: Mode, *, authorized: bool, active_opt_in: bool, allow_active: bool = True) -> None:
        """Gate applied when a scan is created, whichever interface asks.

        Anything that sends traffic to the target needs the operator's statement that they are
        authorised. Active scanning needs a second, separate decision made for this one scan.
        """
        if max_mode == Mode.PASSIVE:
            return
        if not authorized:
            raise PolicyDenied(f"{max_mode.value} scans send traffic to the target; "
                               "confirm you are authorised to assess it")
        if max_mode == Mode.ACTIVE:
            if not allow_active:
                raise PolicyDenied("active scanning is switched off in this installation (allow_active: false)")
            if not active_opt_in:
                raise PolicyDenied("active scanning (port, vulnerability and content scans) must be switched on "
                                   "for this scan")

    def check_module(self, module_id: str, mode: Mode) -> None:
        if not self.max_mode.allows(mode):
            raise PolicyDenied(f"module {module_id} is {mode.value}; scan allows up to {self.max_mode.value}")

    def may_expand(self, entity: Entity) -> bool:
        """Only in-scope entities trigger further modules."""
        return entity.scope == Scope.IN

    def check_input(self, module_id: str, mode: Mode, entity: Entity) -> None:
        self.check_module(module_id, mode)
        if entity.scope != Scope.IN:
            raise PolicyDenied(f"{entity.key} is not in scope")
