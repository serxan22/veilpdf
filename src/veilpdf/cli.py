"""Rich + Click CLI for VeilPDF: sanitize, restore, audit, and interactive demo."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from reportlab.lib.colors import black
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas as rl_canvas
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from veilpdf import __version__
from veilpdf.auditor import audit_pdf
from veilpdf.detector import PIIDetector
from veilpdf.models import RedactionStyle
from veilpdf.pdf_engine import sanitize_pdf
from veilpdf.vault import TokenVault

console = Console()


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="VeilPDF")
def app() -> None:
    """100% local PDF sanitizer, fake-redaction leak auditor, and reversible AI vault."""


@app.command()
@click.argument("input_pdf", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Output redacted PDF path (default: <stem>.safe.pdf).",
)
@click.option(
    "--text-out",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Export sanitized plain text ready to paste into ChatGPT/Claude.",
)
@click.option(
    "--vault",
    "vault_out",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Save reversible token mapping to a .veil file.",
)
@click.option(
    "--passphrase",
    default=None,
    help="Encrypt the .veil vault with AES-256-GCM using this passphrase.",
)
@click.option(
    "--style",
    type=click.Choice(["token", "black"], case_sensitive=False),
    default="token",
    show_default=True,
    help="Visual redaction style: 'token' ([IBAN_1] pill) or 'black' (solid bar).",
)
@click.option(
    "--include-amounts",
    is_flag=True,
    default=False,
    help="Also redact currency amounts (e.g., $12,500, 4500 AZN).",
)
@click.option(
    "--redact",
    multiple=True,
    help="Extra literal string to always redact (repeatable).",
)
@click.option(
    "--allow",
    multiple=True,
    help="Exact value to never redact / allowlist (repeatable).",
)
@click.option(
    "--keep-annotations",
    is_flag=True,
    default=False,
    help="Keep PDF annotations instead of stripping them.",
)
def sanitize(
    input_pdf: Path,
    output: Path | None,
    text_out: Path | None,
    vault_out: Path | None,
    passphrase: str | None,
    style: str,
    include_amounts: bool,
    redact: tuple[str, ...],
    allow: tuple[str, ...],
    keep_annotations: bool,
) -> None:
    """Sanitize a PDF locally, scrub sensitive bytes, strip metadata, and export safe text."""
    out_pdf = output or input_pdf.with_name(f"{input_pdf.stem}.safe.pdf")
    out_txt = text_out or input_pdf.with_name(f"{input_pdf.stem}.safe.txt")
    out_vault = vault_out or input_pdf.with_name(f"{input_pdf.stem}.veil")

    detector = PIIDetector(
        include_amounts=include_amounts,
        always_redact=list(redact),
        never_redact=list(allow),
    )

    report, _ = sanitize_pdf(
        input_pdf,
        out_pdf,
        output_text_path=out_txt,
        vault_path=out_vault,
        passphrase=passphrase,
        style=RedactionStyle(style.lower()),
        detector=detector,
        strip_annotations=not keep_annotations,
    )

    table = Table(title="VeilPDF Sanitization Summary", show_header=True, header_style="bold cyan")
    table.add_column("Metric", style="bold")
    table.add_column("Value")
    table.add_row("Pages Processed", str(report.pages_processed))
    table.add_row("Total PII Spans Scrubbed", str(report.total_matches))
    table.add_row("Unique Entities Vaulted", str(report.unique_entities))
    table.add_row("Metadata Fields Stripped", str(report.metadata_fields_stripped))
    table.add_row("Annotations Stripped", str(report.annotations_stripped))
    table.add_row(
        "Zero-Leak Self-Check",
        "[bold green]VERIFIED PASS[/bold green]"
        if report.verified_zero_leaks
        else "[bold red]WARNING: REVIEW OUTPUT[/bold red]",
    )
    table.add_row("Sanitized PDF", str(report.output_pdf_path))
    table.add_row("Safe AI Prompt Text", str(report.output_text_path))
    table.add_row(
        "Reversible Vault",
        f"{report.vault_path} ({'AES-256-GCM encrypted' if passphrase else 'local plaintext JSON'})",
    )
    console.print(table)

    if report.entity_counts:
        ent_table = Table(title="Detected Entities", show_header=True, header_style="bold magenta")
        ent_table.add_column("Type")
        ent_table.add_column("Count", justify="right")
        for etype, count in sorted(report.entity_counts.items()):
            ent_table.add_row(etype, str(count))
        console.print(ent_table)


@app.command()
@click.argument("input_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "-v",
    "--vault",
    "vault_file",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Path to the .veil vault file.",
)
@click.option(
    "--passphrase",
    default=None,
    help="Passphrase if the .veil vault is encrypted.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write restored text to a file instead of stdout.",
)
def restore(
    input_file: Path,
    vault_file: Path,
    passphrase: str | None,
    output: Path | None,
) -> None:
    """Restore VeilPDF placeholder tokens in an AI response back to original values locally."""
    try:
        vault = TokenVault.load(vault_file, passphrase=passphrase)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(1)

    ai_text = input_file.read_text(encoding="utf-8")
    restored, count = vault.restore_text(ai_text)

    if output:
        output.write_text(restored, encoding="utf-8")
        console.print(
            f"[bold green]Restored {count} token(s)[/bold green] and saved to [cyan]{output}[/cyan]."
        )
    else:
        console.print(
            Panel(
                restored,
                title=f"Restored Output ({count} token(s) replaced)",
                border_style="green",
            )
        )


@app.command()
@click.argument("pdf_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    default=False,
    help="Emit machine-readable JSON audit report.",
)
def audit(pdf_path: Path, json_output: bool) -> None:
    """Audit any PDF for fake black-box redactions, exposed PII, and metadata leaks."""
    report = audit_pdf(pdf_path)

    if json_output:
        click.echo(json.dumps(report.model_dump(), indent=2, ensure_ascii=False))
        sys.exit(0 if report.passed else 1)

    status_label = (
        "[bold green]PASS[/bold green]" if report.passed else "[bold red]FAIL[/bold red]"
    )
    score_color = (
        "green" if report.privacy_score >= 90 else ("yellow" if report.privacy_score >= 60 else "red")
    )

    console.print(
        Panel(
            f"File: [bold]{report.file_path}[/bold]\n"
            f"Pages Scanned: {report.pages_scanned}\n"
            f"Status: {status_label}   |   Privacy Score: [bold {score_color}]{report.privacy_score}/100[/bold {score_color}]",
            title="VeilPDF Security Audit",
            border_style="green" if report.passed else "red",
        )
    )

    if report.fake_redaction_leaks:
        t = Table(
            title="CRITICAL: Fake Black-Box Redaction Leaks",
            header_style="bold red",
        )
        t.add_column("Page", justify="right")
        t.add_column("Leaked Text (Preview)")
        t.add_column("Overlap")
        for leak in report.fake_redaction_leaks:
            t.add_row(str(leak.page), leak.text, f"{int(leak.overlap_ratio * 100)}%")
        console.print(t)

    if report.exposed_pii:
        t = Table(title="Exposed PII in Selectable Text", header_style="bold yellow")
        t.add_column("Page", justify="right")
        t.add_column("Entity")
        t.add_column("Preview")
        t.add_column("Rule")
        for finding in report.exposed_pii:
            t.add_row(
                str(finding.page),
                finding.entity_type.value,
                finding.masked_preview,
                finding.rule,
            )
        console.print(t)

    if report.metadata_exposed:
        t = Table(title="Exposed Document Metadata", header_style="bold cyan")
        t.add_column("Field")
        t.add_column("Value")
        for k, v in sorted(report.metadata_exposed.items()):
            t.add_row(k, v)
        console.print(t)

    if report.warnings:
        for warn in report.warnings:
            console.print(f"[yellow]![/yellow] {warn}")
    else:
        console.print("[bold green]No leaks, exposed PII, or metadata issues detected.[/bold green]")

    sys.exit(0 if report.passed else 1)


@app.command()
@click.option(
    "--out-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("demo_output"),
    show_default=True,
    help="Directory where demo files will be written.",
)
def demo(out_dir: Path) -> None:
    """Run an end-to-end offline demo: fake-redaction trap -> audit -> sanitize -> restore."""
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_pdf = out_dir / "sample_contract.pdf"
    fake_pdf = out_dir / "badly_redacted_contract.pdf"
    safe_pdf = out_dir / "sample_contract.safe.pdf"
    safe_txt = out_dir / "sample_contract.safe.txt"
    vault_file = out_dir / "sample_contract.veil"

    lines = [
        "SERVICE AGREEMENT #2026-09",
        "Client: Elvin Mammadov",
        "FIN: 5K9M2LP",
        "VOEN: 1402345671",
        "Email: elvin.mammadov@example.az",
        "Phone: +994 50 555 12 34",
        "IBAN: AZ21NABZ00000000137010001944",
        "Fee: 4500 AZN payable within 10 business days.",
    ]

    c = rl_canvas.Canvas(str(raw_pdf), pagesize=A4)
    c.setAuthor("Legal Dept - Internal")
    c.setTitle("Confidential Service Agreement")
    y = 780
    c.setFont("Helvetica", 11)
    for line in lines:
        c.drawString(50, y, line)
        y -= 24
    c.save()

    c2 = rl_canvas.Canvas(str(fake_pdf), pagesize=A4)
    y = 780
    c2.setFont("Helvetica", 11)
    for line in lines:
        c2.drawString(50, y, line)
        if line.startswith("IBAN:"):
            c2.setFillColor(black)
            c2.rect(82, y - 3, 210, 15, stroke=0, fill=1)
        y -= 24
    c2.save()

    console.print("[bold cyan]1. Auditing a fake black-box redacted PDF...[/bold cyan]")
    fake_audit = audit_pdf(fake_pdf)
    console.print(
        f"   Fake Redaction Leaks caught: [bold red]{len(fake_audit.fake_redaction_leaks)}[/bold red] "
        f"| Privacy Score: [bold red]{fake_audit.privacy_score}/100[/bold red]"
    )

    console.print("\n[bold cyan]2. Sanitizing with VeilPDF (AES-256-GCM vault)...[/bold cyan]")
    report, vault = sanitize_pdf(
        raw_pdf,
        safe_pdf,
        output_text_path=safe_txt,
        vault_path=vault_file,
        passphrase="demo-passphrase",
        detector=PIIDetector(include_amounts=True),
    )
    console.print(
        f"   Scrubbed [bold green]{report.total_matches}[/bold green] PII spans, "
        f"stripped [bold green]{report.metadata_fields_stripped}[/bold green] metadata fields."
    )

    console.print("\n[bold cyan]3. Auditing the VeilPDF output...[/bold cyan]")
    clean_audit = audit_pdf(safe_pdf)
    console.print(
        f"   Fake Leaks: [bold green]{len(clean_audit.fake_redaction_leaks)}[/bold green] "
        f"| Exposed PII: [bold green]{len(clean_audit.exposed_pii)}[/bold green] "
        f"| Privacy Score: [bold green]{clean_audit.privacy_score}/100[/bold green]"
    )

    console.print("\n[bold cyan]4. Simulating ChatGPT/Claude reply & local restore...[/bold cyan]")
    ai_reply = (
        "Summary: [PERSON_1] (FIN [AZ_FIN_1]) must receive [AMOUNT_1] to account [IBAN_1]. "
        "Contact [EMAIL_1] or [PHONE_1] for invoice confirmation."
    )
    restored, count = vault.restore_text(ai_reply)
    console.print(Panel(ai_reply, title="AI Reply (Safe Tokens Only)", border_style="yellow"))
    console.print(Panel(restored, title=f"Restored Locally ({count} tokens)", border_style="green"))


if __name__ == "__main__":
    app()
