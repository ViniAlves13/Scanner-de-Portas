from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence

from rich.console import Console
from rich.table import Table

from scanner_de_portas.models import ScanResult, ScanState


def render_results(console: Console, results: Sequence[ScanResult], *, show_closed: bool) -> None:
    if not results:
        console.print("[yellow]Nenhum resultado para exibir.[/yellow]")
        return

    visible_results = list(results)
    hidden_closed = 0
    if not show_closed and len(results) > 100:
        visible_results = [result for result in results if result.state != ScanState.CLOSED]
        hidden_closed = len(results) - len(visible_results)

    table = Table(title="Resultados do scan")
    table.add_column("Target")
    table.add_column("IP")
    table.add_column("Porta", justify="right")
    table.add_column("Estado")
    table.add_column("Latencia")
    table.add_column("Servico")
    table.add_column("Banner")
    table.add_column("Erro")

    for result in visible_results:
        table.add_row(
            result.target,
            result.resolved_ip or "-",
            str(result.port),
            _style_state(result.state),
            f"{result.latency_ms:.2f} ms" if result.latency_ms is not None else "-",
            result.service_guess or "-",
            result.banner or "-",
            result.error or "-",
        )

    console.print(table)
    if hidden_closed:
        console.print(
            f"[dim]{hidden_closed} portas fechadas foram ocultadas. "
            "Use --show-closed para exibir tudo.[/dim]"
        )


def render_summary(console: Console, results: Sequence[ScanResult]) -> None:
    grouped: dict[str, Counter[str]] = defaultdict(Counter)
    for result in results:
        grouped[result.target][result.state.value] += 1

    table = Table(title="Resumo por host")
    table.add_column("Target")
    table.add_column("Open", justify="right")
    table.add_column("Closed", justify="right")
    table.add_column("Timeout", justify="right")
    table.add_column("Unreachable", justify="right")
    table.add_column("Error", justify="right")

    for target, counts in sorted(grouped.items()):
        table.add_row(
            target,
            str(counts[ScanState.OPEN.value]),
            str(counts[ScanState.CLOSED.value]),
            str(counts[ScanState.FILTERED_OR_TIMEOUT.value]),
            str(counts[ScanState.UNREACHABLE.value]),
            str(counts[ScanState.ERROR.value]),
        )

    console.print(table)


def _style_state(state: ScanState) -> str:
    if state == ScanState.OPEN:
        return "[green]open[/green]"
    if state == ScanState.CLOSED:
        return "[dim]closed[/dim]"
    if state == ScanState.FILTERED_OR_TIMEOUT:
        return "[yellow]filtered_or_timeout[/yellow]"
    if state == ScanState.UNREACHABLE:
        return "[red]unreachable[/red]"
    return "[red]error[/red]"
