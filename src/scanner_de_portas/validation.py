from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from scanner_de_portas.models import TargetInfo


class ValidationError(ValueError):
    """Raised when user input violates scan safety rules."""


LOCALHOST_NAMES = {"localhost"}
MAX_CIDR_HOSTS_WITHOUT_CONFIRMATION = 256
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS_WITHOUT_CONFIRMATION = 10.0
MAX_TIMEOUT_SECONDS_ABSOLUTE = 60.0
MAX_CONCURRENCY = 1_000
MAX_RETRIES = 5


def expand_targets(
    targets: Iterable[str],
    *,
    confirm_authorized: bool,
    allow_large_scan: bool,
) -> list[TargetInfo]:
    expanded: list[TargetInfo] = []
    seen: set[str] = set()

    for raw_target in targets:
        target = raw_target.strip()
        if not target:
            raise ValidationError("Alvo vazio informado.")

        target_infos = _expand_one_target(
            target,
            confirm_authorized=confirm_authorized,
            allow_large_scan=allow_large_scan,
        )
        for info in target_infos:
            dedupe_key = f"{info.target}|{info.resolved_ip}"
            if dedupe_key not in seen:
                expanded.append(info)
                seen.add(dedupe_key)

    if not expanded:
        raise ValidationError("Informe ao menos um alvo.")

    return expanded


def validate_timeout(timeout: float, *, allow_slow_scan: bool) -> float:
    if timeout < MIN_TIMEOUT_SECONDS:
        raise ValidationError(f"Timeout minimo permitido: {MIN_TIMEOUT_SECONDS}s.")
    if timeout > MAX_TIMEOUT_SECONDS_ABSOLUTE:
        raise ValidationError(f"Timeout maximo absoluto: {MAX_TIMEOUT_SECONDS_ABSOLUTE}s.")
    if timeout > MAX_TIMEOUT_SECONDS_WITHOUT_CONFIRMATION and not allow_slow_scan:
        raise ValidationError(
            "Timeout acima de 10s exige --allow-slow-scan para evitar scans lentos acidentais."
        )
    return timeout


def validate_banner_timeout(banner_timeout: float, *, connect_timeout: float) -> float:
    if banner_timeout < MIN_TIMEOUT_SECONDS:
        raise ValidationError(f"Timeout de banner minimo permitido: {MIN_TIMEOUT_SECONDS}s.")
    if banner_timeout > connect_timeout:
        raise ValidationError("Timeout de banner deve ser menor ou igual ao timeout de conexao.")
    return banner_timeout


def validate_concurrency(concurrency: int) -> int:
    if concurrency < 1:
        raise ValidationError("Concorrencia deve ser maior que zero.")
    if concurrency > MAX_CONCURRENCY:
        raise ValidationError(f"Concorrencia maxima permitida: {MAX_CONCURRENCY}.")
    return concurrency


def validate_retries(retries: int) -> int:
    if retries < 0:
        raise ValidationError("Retries nao pode ser negativo.")
    if retries > MAX_RETRIES:
        raise ValidationError(f"Retries maximo permitido: {MAX_RETRIES}.")
    return retries


def ensure_full_range_allowed(port_count: int, *, allow_full_range: bool) -> None:
    if port_count >= 65_535 and not allow_full_range:
        raise ValidationError("Scan de todas as portas exige --allow-full-range.")


def effective_concurrency(concurrency: int, *, total_checks: int) -> int:
    if total_checks > 50_000 and concurrency > 500:
        return 500
    return concurrency


def _expand_one_target(
    target: str,
    *,
    confirm_authorized: bool,
    allow_large_scan: bool,
) -> list[TargetInfo]:
    if "/" in target:
        return _expand_network(target, confirm_authorized, allow_large_scan)

    ip = _parse_ip_or_none(target)
    if not confirm_authorized and not _is_local_target(target, ip):
        raise ValidationError(f"Alvo {target!r} exige --confirm-authorized por nao ser localhost.")

    return [TargetInfo(target=target, original=target, resolved_ip=str(ip) if ip else None)]


def _expand_network(
    target: str,
    confirm_authorized: bool,
    allow_large_scan: bool,
) -> list[TargetInfo]:
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValidationError(f"CIDR invalido: {target!r}.") from exc

    if network.prefixlen == 0:
        raise ValidationError("Faixas globais como 0.0.0.0/0 e ::/0 sao bloqueadas.")

    if not confirm_authorized and not network.is_loopback:
        raise ValidationError(f"CIDR {target!r} exige --confirm-authorized.")

    host_count = _usable_host_count(network)
    if host_count > MAX_CIDR_HOSTS_WITHOUT_CONFIRMATION and not allow_large_scan:
        raise ValidationError(
            f"CIDR {target!r} contem {host_count} hosts uteis; use --allow-large-scan."
        )

    return [
        TargetInfo(target=str(address), original=target, resolved_ip=str(address))
        for address in network.hosts()
    ]


def _usable_host_count(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    if network.version == 4 and network.prefixlen < 31:
        return max(network.num_addresses - 2, 0)
    return network.num_addresses


def _parse_ip_or_none(target: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(target)
    except ValueError:
        return None


def _is_local_target(
    target: str,
    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
) -> bool:
    if target.lower() in LOCALHOST_NAMES:
        return True
    return parsed_ip.is_loopback if parsed_ip else False
