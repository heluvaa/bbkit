"""BBKit CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from typer import Context

from . import __version__
from .finding import Finding, Severity, evaluate, suggest_severity, verdict
from .gates import Gate, Verdict
from .report import GateFailure, build_report, gate_table
from .store import Store

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Bug bounty findings tracker with mandatory gate enforcement.")
console = Console()


def _db(ctx: Context) -> str:
    """Resolve the database path from the root callback context."""
    obj = ctx.obj or {}
    return obj.get("db", "bbkit.db")


def _version_cb(value: bool) -> None:
    if value:
        console.print(f"BBKit [bold cyan]{__version__}[/]")
        raise typer.Exit()


@app.callback()
def main(
    ctx: Context,
    version: bool = typer.Option(False, "--version", "-V", callback=_version_cb,
                                 is_eager=True, help="Show version."),
    db: str = typer.Option("bbkit.db", "--db", envvar="BBKIT_DB",
                           help="Path to the findings database."),
) -> None:
    """BBKit - no finding becomes a report until it clears four gates."""
    ctx.obj = {"db": db}


@app.command()
def gates() -> None:
    """Explain the four gates."""
    table = Table(title="The Four Gates", show_lines=True)
    table.add_column("#", justify="right", style="bold cyan")
    table.add_column("Gate", style="bold")
    table.add_column("Question")
    table.add_column("Proof required", overflow="fold")
    for g in Gate:
        table.add_row(str(g.number), g.value, g.question, g.proof_required)
    console.print(table)
    console.print(Panel(
        "A finding that fails [bold]one[/] gate is filed as [yellow]INFO[/], "
        "never as a report draft.\nA downgraded truthful finding costs nothing. "
        "An inflated one costs credibility.",
        border_style="cyan",
    ))


@app.command()
def add(
    ctx: Context,
    title: str = typer.Argument(..., help="Finding title."),
    asset: str = typer.Option(..., "--asset", "-a", help="Endpoint or asset URL."),
    vuln_class: str = typer.Option("", "--class", "-c", help="Vulnerability class."),
    request: str = typer.Option("", "--request", "-r", help="Raw request sent."),
    status_code: int | None = typer.Option(None, "--status", "-s",
                                              help="Literal status code observed."),
    headers: str = typer.Option("", "--headers", help="Response headers (raw)."),
    body: str = typer.Option("", "--body", help="Response body (raw or excerpt)."),
    body_file: str | None = typer.Option(None, "--body-file",
                                            help="Read the response body from a file."),
    leaks: str = typer.Option("", "--leaks", help="What data leaks, named literally."),
    impact: str = typer.Option("", "--impact", help="'Attacker can X' sentence."),
    impact_proof: str = typer.Option("", "--impact-proof",
                                     help="Request that proves the impact."),
    program: str = typer.Option("", "--program", "-p", help="Program name."),
    scope_asset: str = typer.Option("", "--scope-asset",
                                    help="Exact scope asset identifier."),
    bounty_eligible: bool = typer.Option(False, "--bounty-eligible",
                                         help="Asset is marked bounty-eligible."),
    requires_auth: bool = typer.Option(False, "--requires-auth",
                                       help="The path needs a session."),
    auth_role: str = typer.Option("", "--auth-role",
                                  help="Exact account/role needed."),
    notes: str = typer.Option("", "--notes"),
) -> None:
    """Record a finding and immediately evaluate the four gates."""
    if body_file:
        p = Path(body_file)
        if not p.is_file():
            console.print(f"[red]body file not found: {p}[/]")
            raise typer.Exit(1) from None
        body = p.read_text(encoding="utf-8", errors="replace")

    f = Finding(
        title=title, asset=asset, vuln_class=vuln_class, request=request,
        status_code=status_code, response_headers=headers, response_body=body,
        leaks=leaks, impact=impact, impact_proof=impact_proof, program=program,
        scope_asset=scope_asset, bounty_eligible=bounty_eligible,
        requires_auth=requires_auth, auth_role=auth_role, notes=notes,
    )
    with Store(_db(ctx)) as store:
        fid = store.add(f)
    console.print(f"[green]recorded[/] finding #{fid}")
    _print_gates(f)


def _print_gates(f: Finding) -> None:
    table = Table(title=f"Gate evaluation - {f.title}", show_lines=True)
    table.add_column("#", justify="right", style="bold")
    table.add_column("Gate", style="bold")
    table.add_column("Result", justify="center")
    table.add_column("Reason", overflow="fold")
    for row in gate_table(f):
        mark = "[green]PASS[/]" if row["passed"] else "[red]FAIL[/]"
        table.add_row(str(row["gate"]), row["name"], mark, row["reason"])
    console.print(table)

    ev = evaluate(f)
    v = verdict(f)
    sev = suggest_severity(f)
    if v is Verdict.REPORTABLE:
        console.print(Panel(
            f"[bold green]REPORTABLE[/] - severity [bold]{sev.value.upper()}[/]\n"
            f"Generate the draft with: [cyan]bbkit report <id>[/]",
            border_style="green",
        ))
    else:
        failed = ", ".join(f"gate {g.number}" for g in ev.failed)
        console.print(Panel(
            f"[yellow]NOT REPORTABLE[/] - fails {failed}\n"
            "Filed as INFO. A report draft cannot be generated until every gate passes.",
            border_style="yellow",
        ))


@app.command("list")
def list_findings(
    ctx: Context,
    asset: str | None = typer.Option(None, "--asset", "-a"),
    program: str | None = typer.Option(None, "--program", "-p"),
    only: str | None = typer.Option(None, "--only",
                                       help="Filter: reportable | info | incomplete."),
    severity: str | None = typer.Option(None, "--severity"),
) -> None:
    """List recorded findings."""
    vf = Verdict(only) if only else None
    sf = Severity(severity) if severity else None
    with Store(_db(ctx)) as store:
        rows = store.list(asset=asset, program=program,
                          verdict_filter=vf, severity=sf)
    if not rows:
        console.print("[yellow]no findings match[/]")
        return
    table = Table(title=f"Findings ({len(rows)})")
    table.add_column("ID", justify="right", style="dim")
    table.add_column("Verdict")
    table.add_column("Sev")
    table.add_column("Title", overflow="fold")
    table.add_column("Asset", overflow="fold")
    for r in rows:
        vcolor = {"reportable": "green", "info": "yellow",
                  "incomplete": "dim"}.get(r["verdict"], "white")
        table.add_row(
            str(r["id"]),
            f"[{vcolor}]{r['verdict']}[/]",
            r["severity"],
            r["title"],
            r["asset"],
        )
    console.print(table)


@app.command()
def stats(
    ctx: Context,
) -> None:
    """Signal ratio and verdict breakdown."""
    with Store(_db(ctx)) as store:
        s = store.stats()
    if not s["total"]:
        console.print("[yellow]database is empty[/]")
        return
    console.print(Panel(
        f"[bold]Total findings:[/] {s['total']}\n"
        f"[bold green]Reportable:[/]     {s['reportable']}\n"
        f"[bold yellow]Info:[/]           {s['info']}\n"
        f"[bold dim]Incomplete:[/]     {s['incomplete']}\n\n"
        f"[bold]Signal ratio:[/]  {s['signal_ratio']:.1%} "
        f"[dim](reportable / total)[/]",
        title="BBKit stats",
        border_style="cyan",
    ))
    if s["by_severity"]:
        t = Table(title="By severity")
        t.add_column("Severity", style="bold")
        t.add_column("Count", justify="right")
        for sev in ("critical", "high", "medium", "low", "info"):
            if sev in s["by_severity"]:
                t.add_row(sev, str(s["by_severity"][sev]))
        console.print(t)


@app.command()
def gate(
    ctx: Context,
    finding_id: int = typer.Argument(..., help="Finding ID."),
) -> None:
    """Re-evaluate the four gates for a stored finding."""
    with Store(_db(ctx)) as store:
        f = store.get(finding_id)
        if f is None:
            console.print(f"[red]finding #{finding_id} not found[/]")
            raise typer.Exit(1) from None
        new_verdict = store.recheck(finding_id)
    _print_gates(f)
    console.print(f"[dim]stored verdict updated to: {new_verdict.value}[/]")


@app.command()
def report(
    ctx: Context,
    finding_id: int = typer.Argument(..., help="Finding ID."),
    out: str | None = typer.Option(None, "--out", "-o",
                                      help="Write the report to this path."),
) -> None:
    """Generate a report draft - refuses unless all four gates pass."""
    with Store(_db(ctx)) as store:
        f = store.get(finding_id)
        if f is None:
            console.print(f"[red]finding #{finding_id} not found[/]")
            raise typer.Exit(1) from None

    try:
        text = build_report(f)
    except GateFailure as exc:
        console.print(Panel(
            f"[bold red]REFUSED[/]\n\n{exc}\n\n"
            "Fix the failing gates first, then re-run.\n"
            f"Inspect with: [cyan]bbkit gate {finding_id}[/]",
            border_style="red",
            title="No report draft produced",
        ))
        raise typer.Exit(2) from None

    if out:
        p = Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        console.print(f"[green]wrote[/] {p}")
    else:
        console.print(Markdown(text))


@app.command()
def export(
    ctx: Context,
    path: str = typer.Argument("findings.json", help="Output JSON path."),
) -> None:
    """Export every finding with its gate evaluation."""
    with Store(_db(ctx)) as store:
        p = store.export(path)
    console.print(f"[green]exported[/] {p}")


@app.command()
def show(
    ctx: Context,
    finding_id: int = typer.Argument(..., help="Finding ID."),
) -> None:
    """Show a stored finding as JSON."""
    with Store(_db(ctx)) as store:
        row = store.row(finding_id)
    if row is None:
        console.print(f"[red]finding #{finding_id} not found[/]")
        raise typer.Exit(1) from None
    console.print_json(json.dumps(row))


if __name__ == "__main__":
    sys.exit(app())
