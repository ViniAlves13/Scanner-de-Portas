from __future__ import annotations


class PortParseError(ValueError):
    """Raised when a port specification is invalid."""


QUICK_PORTS: tuple[int, ...] = (21, 22, 25, 53, 80, 110, 143, 443, 445, 3389, 8080)

DEFAULT_PORTS: tuple[int, ...] = (
    20,
    21,
    22,
    23,
    25,
    53,
    67,
    68,
    80,
    110,
    123,
    135,
    139,
    143,
    161,
    389,
    443,
    445,
    465,
    587,
    636,
    993,
    995,
    1433,
    1521,
    2049,
    2375,
    2376,
    3000,
    3306,
    3389,
    5432,
    5900,
    5985,
    5986,
    6379,
    8000,
    8080,
    8443,
    9000,
    9200,
    9300,
    11211,
    27017,
)

PROFILES = {"quick", "default", "full"}
MIN_PORT = 1
MAX_PORT = 65_535


def parse_ports(spec: str) -> list[int]:
    normalized = spec.strip()
    if not normalized:
        raise PortParseError("Informe ao menos uma porta.")

    ports: set[int] = set()
    for chunk in normalized.split(","):
        part = chunk.strip()
        if not part:
            raise PortParseError("A lista de portas contem um item vazio.")

        if "-" in part:
            ports.update(_parse_range(part))
        else:
            ports.add(_parse_single_port(part))

    return sorted(ports)


def ports_for_profile(profile: str) -> list[int]:
    if profile == "quick":
        return list(QUICK_PORTS)
    if profile == "default":
        return list(DEFAULT_PORTS)
    if profile == "full":
        return list(range(MIN_PORT, MAX_PORT + 1))
    raise PortParseError(f"Perfil desconhecido: {profile!r}. Use quick, default ou full.")


def has_full_port_range(ports: list[int]) -> bool:
    return len(ports) == MAX_PORT and ports[0] == MIN_PORT and ports[-1] == MAX_PORT


def _parse_range(part: str) -> range:
    pieces = part.split("-")
    if len(pieces) != 2:
        raise PortParseError(f"Intervalo de portas invalido: {part!r}.")

    start = _parse_single_port(pieces[0].strip())
    end = _parse_single_port(pieces[1].strip())
    if start > end:
        raise PortParseError(f"Intervalo invertido: {part!r}.")

    return range(start, end + 1)


def _parse_single_port(value: str) -> int:
    if not value.isdigit():
        raise PortParseError(f"Porta invalida: {value!r}.")

    port = int(value)
    if port < MIN_PORT or port > MAX_PORT:
        raise PortParseError(f"Porta fora do intervalo permitido: {port}.")

    return port
