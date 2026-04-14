from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from scanner_de_portas.exporters import ExportFormat, detect_export_format, export_results
from scanner_de_portas.models import ScanResult
from scanner_de_portas.ports import (
    PortParseError,
    has_full_port_range,
    parse_ports,
    ports_for_profile,
)
from scanner_de_portas.render import render_results, render_summary
from scanner_de_portas.scanner import scan_targets
from scanner_de_portas.validation import (
    ValidationError,
    effective_concurrency,
    ensure_full_range_allowed,
    expand_targets,
    validate_banner_timeout,
    validate_concurrency,
    validate_retries,
    validate_timeout,
)

console = Console()
app = typer.Typer(
    help="Scanner TCP para redes autorizadas.",
    no_args_is_help=True,
)


@app.callback()
def callback() -> None:
    """Scanner TCP para redes autorizadas."""


@app.command()
def scan(
    targets: Annotated[list[str], typer.Argument(help="Host, IP ou CIDR autorizado.")],
    ports: Annotated[
        str | None,
        typer.Option("--ports", "-p", help="Portas: 80, 22,80,443, 1-1024."),
    ] = None,
    profile: Annotated[
        str,
        typer.Option("--profile", help="Perfil de portas: quick, default ou full."),
    ] = "default",
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Timeout por conexao em segundos."),
    ] = 1.0,
    banner_timeout: Annotated[
        float | None,
        typer.Option("--banner-timeout", help="Timeout para captura de banner."),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", help="Numero maximo de conexoes simultaneas."),
    ] = 100,
    retries: Annotated[
        int,
        typer.Option("--retries", help="Tentativas extras para estados inconclusivos."),
    ] = 0,
    confirm_authorized: Annotated[
        bool,
        typer.Option(
            "--confirm-authorized",
            help="Confirma que os alvos fora de localhost sao autorizados.",
        ),
    ] = False,
    allow_large_scan: Annotated[
        bool,
        typer.Option("--allow-large-scan", help="Permite CIDRs acima de 256 hosts uteis."),
    ] = False,
    allow_full_range: Annotated[
        bool,
        typer.Option("--allow-full-range", help="Permite scan de todas as portas TCP."),
    ] = False,
    allow_slow_scan: Annotated[
        bool,
        typer.Option("--allow-slow-scan", help="Permite timeout acima de 10 segundos."),
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Arquivo de saida JSON ou CSV."),
    ] = None,
    output_format: Annotated[
        ExportFormat | None,
        typer.Option("--format", help="Formato de exportacao: json ou csv."),
    ] = None,
    show_closed: Annotated[
        bool,
        typer.Option("--show-closed", help="Exibe portas fechadas mesmo em scans grandes."),
    ] = False,
) -> None:
    try:
        selected_ports = parse_ports(ports) if ports else ports_for_profile(profile)
        validate_scan_options(
            selected_ports=selected_ports,
            timeout=timeout,
            banner_timeout=banner_timeout,
            concurrency=concurrency,
            retries=retries,
            allow_full_range=allow_full_range,
            allow_slow_scan=allow_slow_scan,
        )
        normalized_timeout = validate_timeout(timeout, allow_slow_scan=allow_slow_scan)
        normalized_banner_timeout = validate_banner_timeout(
            banner_timeout if banner_timeout is not None else min(0.5, normalized_timeout),
            connect_timeout=normalized_timeout,
        )
        normalized_concurrency = validate_concurrency(concurrency)
        normalized_retries = validate_retries(retries)
        target_infos = expand_targets(
            targets,
            confirm_authorized=confirm_authorized,
            allow_large_scan=allow_large_scan,
        )
    except (PortParseError, ValidationError) as exc:
        console.print(f"[red]Erro:[/red] {exc}")
        raise typer.Exit(2) from exc

    total_checks = len(target_infos) * len(selected_ports)
    adjusted_concurrency = effective_concurrency(normalized_concurrency, total_checks=total_checks)
    if adjusted_concurrency != normalized_concurrency:
        console.print(
            "[yellow]Concorrencia reduzida automaticamente para 500 em scan grande.[/yellow]"
        )

    console.print(
        f"[bold]Iniciando scan[/bold]: {len(target_infos)} alvo(s), "
        f"{len(selected_ports)} porta(s), {adjusted_concurrency} conexoes simultaneas."
    )

    collected_results: list[ScanResult] = []
    try:
        results = asyncio.run(
            scan_targets(
                target_infos,
                selected_ports,
                timeout=normalized_timeout,
                banner_timeout=normalized_banner_timeout,
                concurrency=adjusted_concurrency,
                retries=normalized_retries,
                on_result=collected_results.append,
            )
        )
    except KeyboardInterrupt:
        console.print("[yellow]Scan interrompido. Exibindo resultados parciais.[/yellow]")
        results = collected_results

    render_results(console, results, show_closed=show_closed)
    render_summary(console, results)

    if output:
        try:
            export_format = detect_export_format(output, output_format)
            export_results(output, results, export_format)
        except ValueError as exc:
            console.print(f"[red]Erro ao exportar:[/red] {exc}")
            raise typer.Exit(2) from exc
        console.print(f"[green]Resultados salvos em:[/green] {output}")


def validate_scan_options(
    *,
    selected_ports: list[int],
    timeout: float,
    banner_timeout: float | None,
    concurrency: int,
    retries: int,
    allow_full_range: bool,
    allow_slow_scan: bool,
) -> None:
    ensure_full_range_allowed(len(selected_ports), allow_full_range=allow_full_range)
    if has_full_port_range(selected_ports):
        ensure_full_range_allowed(65_535, allow_full_range=allow_full_range)
    validate_timeout(timeout, allow_slow_scan=allow_slow_scan)
    validate_banner_timeout(
        banner_timeout if banner_timeout is not None else min(0.5, timeout),
        connect_timeout=timeout,
    )
    validate_concurrency(concurrency)
    validate_retries(retries)


def main() -> None:
    app()
