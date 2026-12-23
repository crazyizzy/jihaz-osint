"""Command line interface for JIHĀZ (``python -m jihaz`` / ``osint`` / ``jihaz``).

Subcommands: run, runway, modules, cases (list/show/delete/wipe/export), db
(search/stats), ai, graph, tor (status/start/stop), tools, external, version.
With no subcommand the interactive rich TUI starts.

Exit codes: 0 ok/partial, 1 failed, 2 scope/usage/validation errors.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import sys
from typing import Any, Sequence

from rich.box import SQUARE
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from . import __app_name__, __version__
from .config import Config, load_config
from .net import HttpClient, HttpError, TorUnavailable
from .orchestrator import Orchestrator, OrchestratorError
from .scope import ScopeNotConfirmed
from .util import PathSafetyError, strip_ansi, truncate
from .runway import collect_seed_form

CRIMSON = "bold #a855f7"
ARTERIAL = "#581c87"
ALERT = "bold #c084fc"
STEEL = "#6e6e78"
WHITE = "bold #ffffff"

MAX_SECTION_LINES = 30
MAX_ERROR_LINES = 20
_ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_OPTION_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")


# -- safe text helpers ----------------------------------------------------------
def safe_text(value: Any, limit: int | None = None) -> str:
    """ANSI/control-free single-line text; optionally truncated."""
    raw = "" if value is None else str(value)
    raw = raw.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    text = strip_ansi(raw)
    return truncate(text, limit) if limit else text


def safe_text_block(value: Any) -> str:
    """ANSI/control-free multi-line text (newlines and tabs preserved)."""
    text = _ANSI_RE.sub("", "" if value is None else str(value))
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)


def brief_to_dict(brief: Any) -> dict[str, Any] | None:
    """Serialize an AIBrief-like object for JSON / TUI display."""
    if brief is None:
        return None
    if dataclasses.is_dataclass(brief) and not isinstance(brief, type):
        return dataclasses.asdict(brief)
    if isinstance(brief, dict):
        return brief
    if hasattr(brief, "to_dict"):
        try:
            data = brief.to_dict()
            if isinstance(data, dict):
                return data
        except Exception:  # noqa: BLE001
            pass
    return {"text": str(brief)}


def _emit_json(payload: Any) -> None:
    """Write pure JSON to stdout (never through rich)."""
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
    sys.stdout.flush()


def _fail(message: Any, *, code: int) -> int:
    print(f"[!] {safe_text(message)}", file=sys.stderr)
    return code


def outcome_payload(outcome: dict[str, Any]) -> dict[str, Any]:
    """JSON payload for run/external (case, result, entities, dossier_path, brief, inserted)."""
    result = outcome.get("result")
    result_dict: Any = result
    if hasattr(result, "to_dict"):
        result_dict = result.to_dict()
    return {
        "case": outcome.get("case"),
        "result": result_dict,
        "entities": outcome.get("entities", []),
        "dossier_path": outcome.get("dossier_path"),
        "brief": brief_to_dict(outcome.get("brief")),
        "inserted": outcome.get("inserted", 0),
    }


def _print_table(
    console: Console,
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    title: str | None = None,
) -> None:
    table = Table(box=SQUARE, border_style=ARTERIAL, expand=True, title=title)
    for column in columns:
        table.add_column(str(column), overflow="fold")
    for row in rows:
        table.add_row(*[Text(safe_text(cell, 160)) for cell in row])
    console.print(table)


# -- outcome rendering ----------------------------------------------------------
def _brief_notes(brief: Any, *, include_error: bool = True) -> list[str]:
    """Safe display lines for brief.error / brief.warnings / brief.unverified."""
    notes: list[str] = []
    if include_error:
        error = getattr(brief, "error", "")
        if error:
            notes.append(f"AI WARNING :: {safe_text(error, 400)}")
    warnings = getattr(brief, "warnings", None)
    if warnings:
        items = list(warnings) if isinstance(warnings, (list, tuple)) else [warnings]
        for item in items[:10]:
            notes.append(f"AI WARNING :: {safe_text(item, 400)}")
        if len(items) > 10:
            notes.append(f"AI WARNING :: … {len(items) - 10} more warning(s) not shown")
    unverified = getattr(brief, "unverified", None)
    if unverified:
        if isinstance(unverified, (list, tuple)):
            for item in list(unverified)[:10]:
                notes.append(f"AI UNVERIFIED :: {safe_text(item, 300)}")
            if len(unverified) > 10:
                notes.append(f"AI UNVERIFIED :: … {len(unverified) - 10} more item(s) not shown")
        elif isinstance(unverified, str):
            notes.append(f"AI UNVERIFIED :: {safe_text(unverified, 300)}")
        else:
            notes.append(
                "AI UNVERIFIED :: model-generated text has not been verified against stored evidence"
            )
    return notes


def _print_brief(
    console: Console,
    brief: Any,
    *,
    case_name: str,
    dossier_path: str | None = None,
    dossier_error: str = "",
) -> None:
    """Render an AIBrief (text, exact model, warnings) without markup interpretation."""
    if getattr(brief, "ok", False) and getattr(brief, "text", ""):
        console.print(Text(f"AI BRIEF :: {safe_text(case_name)}", style=CRIMSON))
        console.print(
            Text(
                "MODEL-GENERATED — NOT VERIFIED FACT: check every claim against the stored evidence.",
                style=ALERT,
            )
        )
        panel = Panel(
            Text(safe_text_block(brief.text)),
            title=Text("AI INTELLIGENCE BRIEF (MODEL-GENERATED)", style=CRIMSON),
            border_style="#a855f7",
        )
        console.print(panel)
        console.print(
            Text(
                f"MODEL :: {safe_text(getattr(brief, 'model', '') or 'unknown')}   "
                f"CHUNKS :: {getattr(brief, 'chunks', 0)}   "
                f"USED CHARS :: {getattr(brief, 'used_chars', 0)}   "
                f"DROPPED CHARS :: {getattr(brief, 'dropped_chars', 0)}",
                style=STEEL,
            )
        )
        for line in _brief_notes(brief, include_error=True):
            style = ALERT if line.startswith("AI WARNING") else "bold yellow"
            console.print(Text(line, style=style))
        if dossier_path:
            console.print(Text(f"[✓] DOSSIER UPDATED :: {dossier_path}", style=WHITE))
        elif dossier_error:
            console.print(Text(f"[!] DOSSIER NOT UPDATED :: {safe_text(dossier_error, 300)}", style=ALERT))
    else:
        console.print(
            Text(
                f"[!] AI SYNTHESIS FAILED :: "
                f"{safe_text(getattr(brief, 'error', '') or 'unknown error', 400)}",
                style=ALERT,
            )
        )
        for line in _brief_notes(brief, include_error=False):
            console.print(Text(line, style="bold yellow"))
        if dossier_path:
            console.print(Text(f"[✓] DOSSIER :: {dossier_path}", style=STEEL))


def print_ai_outcome(console: Console, outcome: dict[str, Any]) -> None:
    """Render an AI brief / failure safely (never as markup)."""
    brief = outcome.get("brief")
    case = outcome.get("case") or {}
    console.rule("AI INTELLIGENCE BRIEF", style=CRIMSON)
    if brief is None:
        console.print(
            Text(
                f"[!] AI brief unavailable :: {safe_text(outcome.get('ai_error') or 'unknown error', 300)}",
                style=ALERT,
            )
        )
        return
    _print_brief(
        console,
        brief,
        case_name=str(case.get("name", "")),
        dossier_path=outcome.get("dossier_path"),
        dossier_error=str(outcome.get("dossier_error") or ""),
    )


def print_run_outcome(console: Console, outcome: dict[str, Any], *, title: str = "MODULE RUN COMPLETE") -> None:
    """Render a module/external run outcome safely."""
    result = outcome.get("result")
    case = outcome.get("case") or {}
    console.rule(title, style=CRIMSON)
    console.print(Text(f"CASE     :: {safe_text(case.get('name', ''))}", style=WHITE))
    console.print(Text(f"TARGET   :: {safe_text(getattr(result, 'target', ''))}", style=WHITE))
    console.print(
        Text(
            f"STATUS   :: {safe_text(getattr(result, 'status', '')).upper()}   "
            f"RISK :: {safe_text(getattr(result, 'risk', '')).upper()}   "
            f"DURATION :: {getattr(result, 'duration_ms', 0)} ms",
            style=WHITE,
        )
    )
    if case.get("scope_note"):
        console.print(Text(f"SCOPE    :: {safe_text(case.get('scope_note'), 300)}", style=STEEL))
    if case.get("authorized"):
        console.print(Text("AUTH     :: operator-confirmed authorization recorded for this case", style=STEEL))
    sections = getattr(result, "sections", {}) or {}
    for name, items in sections.items():
        lines = list(items or [])
        console.print(Text(f"[{safe_text(name)}]", style=ALERT))
        if not lines:
            console.print(Text("  (none)", style=STEEL))
            continue
        for item in lines[:MAX_SECTION_LINES]:
            console.print(Text("  " + safe_text(item, 400)))
        if len(lines) > MAX_SECTION_LINES:
            console.print(
                Text(f"  … {len(lines) - MAX_SECTION_LINES} more line(s) (see dossier or --json)", style=STEEL)
            )
    findings = list(getattr(result, "findings", []) or [])
    counts: dict[str, int] = {}
    for finding in findings:
        etype = safe_text(getattr(finding, "etype", "other"))
        counts[etype] = counts.get(etype, 0) + 1
    if counts:
        summary = ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
        console.print(
            Text(f"FINDINGS :: {summary}   NEW IN DB :: {outcome.get('inserted', 0)}", style=WHITE)
        )
    else:
        console.print(Text(f"FINDINGS :: none   NEW IN DB :: {outcome.get('inserted', 0)}", style=STEEL))
    errors = list(getattr(result, "errors", []) or [])
    for message in errors[:MAX_ERROR_LINES]:
        console.print(Text(f"[!] {safe_text(message, 400)}", style=ALERT))
    if len(errors) > MAX_ERROR_LINES:
        console.print(Text(f"[!] … {len(errors) - MAX_ERROR_LINES} more error(s)", style=ALERT))
    if outcome.get("dossier_path"):
        console.print(Text(f"[✓] DOSSIER :: {outcome['dossier_path']}", style=WHITE))
    elif outcome.get("dossier_error"):
        console.print(
            Text(f"[!] DOSSIER NOT WRITTEN :: {safe_text(outcome['dossier_error'], 300)}", style=ALERT)
        )
    brief = outcome.get("brief")
    if brief is not None:
        _print_brief(console, brief, case_name=str(case.get("name", "")))
    elif outcome.get("ai_error"):
        console.print(Text(f"[!] AI BRIEF UNAVAILABLE :: {safe_text(outcome['ai_error'], 300)}", style=ALERT))


# -- shared helpers -------------------------------------------------------------
def parse_options(items: Sequence[str] | None) -> dict[str, str]:
    """Parse repeated ``KEY=VALUE`` options strictly."""
    options: dict[str, str] = {}
    for raw in items or []:
        text = str(raw)
        if "=" not in text:
            raise ValueError(f"invalid --option {raw!r}; expected KEY=VALUE")
        key, value = text.split("=", 1)
        key = key.strip()
        if not _OPTION_KEY_RE.match(key):
            raise ValueError(f"invalid option name {key!r}")
        options[key] = value
    return options


def _config_path(args: argparse.Namespace) -> str | None:
    return getattr(args, "config", None)


def _make_orchestrator(config: Config, *, json_mode: bool = False) -> tuple[Orchestrator, Console | None]:
    console = None if json_mode else Console()
    try:
        orch = Orchestrator(config, console=console)
    except Exception as exc:  # noqa: BLE001
        raise OrchestratorError(f"failed to initialise workstation: {type(exc).__name__}: {exc}") from exc
    return orch, console


def _discovery_warning(console: Console | None, *, json_mode: bool = False) -> None:
    """Print module discovery problems as a warning (never to stdout JSON)."""
    message = ""
    try:
        from .modules import discover_modules, discovery_errors

        discover_modules()
        errors = discovery_errors()
        if errors:
            message = "module discovery issues: " + "; ".join(str(err) for err in errors)
    except Exception as exc:  # noqa: BLE001
        message = f"module registry unavailable: {type(exc).__name__}: {exc}"
    if not message:
        return
    if json_mode or console is None:
        print(f"[!] {safe_text(message)}", file=sys.stderr)
    else:
        console.print(Text(f"[!] {safe_text(message)}", style="bold yellow"))


def _module_dict(module: Any) -> dict[str, Any]:
    return {
        "key": module.key,
        "name": module.name,
        "category": module.category,
        "description": module.description,
        "target_label": module.target_label,
        "needs_target": bool(module.needs_target),
        "order": module.order,
        "options": dict(module.option_help or {}),
    }


# -- run ------------------------------------------------------------------------
def _cmd_run(args: argparse.Namespace) -> int:
    json_mode = bool(args.json)
    config = load_config(_config_path(args))
    try:
        options = parse_options(args.option)
        if args.tor:
            config.tor_enabled = True
        orch, console = _make_orchestrator(config, json_mode=json_mode)
    except (ValueError, OrchestratorError) as exc:
        return _fail(str(exc), code=2 if isinstance(exc, ValueError) else 1)
    try:
        _discovery_warning(console, json_mode=json_mode)
        if args.tor:
            orch.start_tor()
        outcome = orch.run_module(
            args.module,
            args.target,
            options=options,
            authorized=bool(args.authorized),
            assume_yes=bool(args.authorized),
            interaction="json" if json_mode else "cli",
            ai=bool(args.ai),
            requested_model=args.model,
            write_report=not args.no_report,
            case_name=args.case_name,
        )
    except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError) as exc:
        return _fail(str(exc), code=2)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    finally:
        orch.close()
    if json_mode:
        _emit_json(outcome_payload(outcome))
    else:
        print_run_outcome(console, outcome, title="MODULE RUN COMPLETE")
    return 1 if getattr(outcome["result"], "status", "") == "failed" else 0


def runway_payload(outcome: dict[str, Any]) -> dict[str, Any]:
    """Machine-readable payload for a runway run."""
    results = outcome.get("results") or []
    serialized = [r.to_dict() if hasattr(r, "to_dict") else r for r in results]
    return {
        "case": outcome.get("case"),
        "seeds": outcome.get("seeds", []),
        "steps": outcome.get("steps", []),
        "results": serialized,
        "entities": outcome.get("entities", []),
        "runs": outcome.get("runs", []),
        "dossier_path": outcome.get("dossier_path"),
        "brief": brief_to_dict(outcome.get("brief")),
        "inserted": outcome.get("inserted", 0),
        "ai_suggestions": outcome.get("ai_suggestions", []),
        "skipped": outcome.get("skipped", []),
    }


def print_runway_outcome(console: Console, outcome: dict[str, Any]) -> None:
    """Render a runway outcome safely."""
    case = outcome.get("case") or {}
    console.rule("RUNWAY COMPLETE", style=CRIMSON)
    console.print(Text(f"CASE :: {safe_text(case.get('name', ''))}   {safe_text(case.get('path', ''))}", style=WHITE))
    steps = outcome.get("steps") or []
    if steps:
        _print_table(
            console,
            ["MODULE", "TARGET", "STATUS", "DEPTH", "SOURCE", "FINDINGS"],
            [[s.get("module", ""), s.get("target", ""), s.get("status", ""), s.get("depth", ""), s.get("source", ""), s.get("findings", "")] for s in steps],
            title="RUNWAY STEPS",
        )
    for line in outcome.get("skipped") or []:
        console.print(Text(f"[!] {safe_text(line, 300)}", style=ALERT))
    for item in outcome.get("ai_suggestions") or []:
        console.print(
            Text(
                f"AI STEP {safe_text(item.get('status', ''))} :: {safe_text(item.get('module', ''))} "
                f"{safe_text(item.get('target', ''))} — {safe_text(item.get('reason', ''), 200)}",
                style=STEEL,
            )
        )
    if outcome.get("dossier_path"):
        console.print(Text(f"[✓] DOSSIER :: {outcome['dossier_path']}", style=WHITE))
    elif outcome.get("dossier_error"):
        console.print(Text(f"[!] DOSSIER NOT WRITTEN :: {safe_text(outcome['dossier_error'], 300)}", style=ALERT))
    if outcome.get("brief") is not None:
        print_ai_outcome(console, outcome)


def _cmd_runway(args: argparse.Namespace) -> int:
    json_mode = bool(args.json)
    config = load_config(_config_path(args))
    if args.tor:
        config.tor_enabled = True
    ai_reasoning = bool(args.ai_reasoning) and not json_mode and sys.stdin.isatty()
    seeds = [safe_text(s) for s in (args.seeds or []) if str(s).strip()]
    if not seeds:
        if json_mode or not sys.stdin.isatty():
            return _fail("runway requires at least one seed (or run interactively for the form)", code=2)
        console = Console()
        console.print(Panel(Text("Fill in the information you have; leave fields blank to skip."), title=Text("RUNWAY SEED FORM", style=CRIMSON), border_style="#a855f7"))
        seeds = collect_seed_form(lambda prompt: input(f"{prompt}: ").strip())
        if not seeds:
            return _fail("no seeds entered", code=2)
    try:
        orch, console = _make_orchestrator(config, json_mode=json_mode)
    except (ValueError, OrchestratorError) as exc:
        return _fail(str(exc), code=2 if isinstance(exc, ValueError) else 1)
    try:
        _discovery_warning(console, json_mode=json_mode)
        if args.dry_run:
            plan = orch.plan_runway(seeds, max_depth=args.max_depth)
            if json_mode:
                _emit_json({"seeds": seeds, "steps": plan})
            else:
                _print_table(
                    console,
                    ["MODULE", "TARGET", "REASON", "DEPTH", "SOURCE"],
                    [[p["module"], p["target"], p["reason"], p["depth"], p["source"]] for p in plan],
                    title="RUNWAY PLAN (dry run — nothing executed)",
                )
            return 0
        if args.tor:
            orch.start_tor()

        def approve(message: str) -> bool:
            try:
                answer = input(f"\n{message} [y/N]: ")
            except (EOFError, KeyboardInterrupt):
                return False
            return answer.strip().lower() in {"y", "yes"}

        def progress(message: str) -> None:
            line = f"[*] {safe_text(message)}"
            if json_mode:
                print(line, file=sys.stderr)
            else:
                console.print(Text(line, style=STEEL))

        outcome = orch.run_runway(
            seeds,
            authorized=bool(args.authorized),
            assume_yes=bool(args.authorized),
            interaction="json" if json_mode else "cli",
            max_runs=args.max_runs,
            max_depth=args.max_depth,
            time_limit=args.time_limit,
            ai=bool(args.ai),
            ai_reasoning=ai_reasoning,
            max_ai_rounds=args.ai_rounds,
            max_ai_suggestions=args.ai_suggestions,
            requested_model=args.model,
            write_report=not args.no_report,
            case_name=args.case_name,
            approver=approve if ai_reasoning else None,
            progress=progress,
        )
    except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError) as exc:
        return _fail(str(exc), code=2)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    finally:
        orch.close()
    if json_mode:
        _emit_json(runway_payload(outcome))
    else:
        print_runway_outcome(console, outcome)
    return 1 if str((outcome.get("case") or {}).get("status", "")) == "failed" else 0


# -- modules --------------------------------------------------------------------
def _cmd_modules(args: argparse.Namespace) -> int:
    json_mode = bool(args.json)
    console = None if json_mode else Console()
    try:
        from .modules import discovery_errors, list_modules

        modules = list_modules()
        errors = list(str(err) for err in discovery_errors())
    except Exception as exc:  # noqa: BLE001
        modules = []
        errors = [f"registry unavailable: {type(exc).__name__}: {exc}"]
    if json_mode:
        for error in errors:
            print(f"[!] {safe_text(error)}", file=sys.stderr)
        _emit_json([_module_dict(module) for module in modules])
        return 0
    assert console is not None
    console.print(Text(f"JIHĀZ MODULES :: {len(modules)} registered", style=CRIMSON))
    for error in errors:
        console.print(Text(f"[!] {safe_text(error, 400)}", style="bold yellow"))
    known = ("identity", "infrastructure", "specialized")
    for category in known:
        rows = [m for m in modules if (m.category or "other") == category]
        if not rows:
            continue
        _print_table(
            console,
            ["KEY", "TARGET", "NAME", "OPTIONS", "DESCRIPTION"],
            [
                [
                    m.key,
                    m.target_label,
                    m.name,
                    ", ".join(sorted((m.option_help or {}).keys())) or "-",
                    m.description,
                ]
                for m in rows
            ],
            title=category.upper(),
        )
    others = [m for m in modules if (m.category or "other") not in known]
    if others:
        _print_table(
            console,
            ["KEY", "CATEGORY", "TARGET", "NAME", "DESCRIPTION"],
            [[m.key, m.category, m.target_label, m.name, m.description] for m in others],
            title="OTHER",
        )
    if not modules:
        console.print(Text("No modules discovered — see the warnings above.", style=STEEL))
    return 0


# -- cases ----------------------------------------------------------------------
def _print_case_bundle(console: Console, bundle: dict[str, Any]) -> None:
    case = bundle.get("case") or {}
    entities = bundle.get("entities") or []
    runs = bundle.get("runs") or []
    console.rule("CASE FILE", style=CRIMSON)
    console.print(Text(f"CASE     :: {safe_text(case.get('name', ''))}", style=WHITE))
    meta = [
        ("MODULE", case.get("module", "")),
        ("TARGET", case.get("target", "")),
        ("CREATED", case.get("created_at", "")),
        ("STATUS", case.get("status", "")),
        ("AUTHORIZED", "yes" if case.get("authorized") else "no"),
        ("SCOPE", case.get("scope_note", "")),
        ("PATH", case.get("path", "")),
    ]
    for label, value in meta:
        console.print(Text(f"{label:<10} :: {safe_text(value, 300)}", style=STEEL))
    console.print(Text(f"ENTITIES :: {len(entities)}   RUNS :: {len(runs)}", style=WHITE))
    if entities:
        rows = [
            [
                row.get("ts", ""),
                row.get("etype", ""),
                row.get("val", ""),
                row.get("src", ""),
                row.get("confidence", ""),
                row.get("detail", ""),
            ]
            for row in entities[:200]
        ]
        _print_table(console, ["TIME", "TYPE", "VALUE", "SOURCE", "CONF", "DETAIL"], rows, title="ENTITIES")
        if len(entities) > 200:
            console.print(
                Text(f"… {len(entities) - 200} more entities (use --json or 'cases export')", style=STEEL)
            )
    if runs:
        rows = [
            [
                row.get("module", ""),
                row.get("status", ""),
                row.get("started_at", ""),
                row.get("finished_at", ""),
                row.get("error", ""),
            ]
            for row in list(reversed(runs))[:30]
        ]
        _print_table(console, ["MODULE", "STATUS", "STARTED", "FINISHED", "ERROR"], rows, title="RUNS")


def _cmd_cases(args: argparse.Namespace) -> int:
    action = getattr(args, "cases_command", None)
    json_mode = bool(getattr(args, "json", False))
    config = load_config(_config_path(args))
    try:
        orch, console = _make_orchestrator(config, json_mode=json_mode)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    try:
        if action == "list":
            cases = orch.list_cases(int(args.limit))
            if json_mode:
                _emit_json(cases)
                return 0
            assert console is not None
            if not cases:
                console.print(Text(f"NO SAVED CASES IN {config.base_dir}", style=STEEL))
                return 0
            rows = [
                [
                    case.get("name", ""),
                    case.get("module", ""),
                    case.get("target", ""),
                    case.get("entity_count", 0),
                    case.get("run_count", 0),
                    case.get("created_at", ""),
                    case.get("status", ""),
                ]
                for case in cases
            ]
            _print_table(
                console, ["NAME", "MODULE", "TARGET", "ENTITIES", "RUNS", "CREATED", "STATUS"], rows
            )
            return 0
        if action == "show":
            try:
                bundle = orch.case_bundle(args.name)
            except (PathSafetyError, ValueError) as exc:
                return _fail(str(exc), code=2)
            if bundle is None:
                return _fail(f"case not found: {args.name}", code=2)
            if json_mode:
                _emit_json(bundle)
                return 0
            assert console is not None
            _print_case_bundle(console, bundle)
            return 0
        if action == "delete":
            try:
                removed = orch.delete_case(args.name)
            except (PathSafetyError, ValueError) as exc:
                return _fail(str(exc), code=2)
            if not removed:
                return _fail(f"case not found: {args.name}", code=2)
            assert console is not None
            console.print(Text(f"[✓] DELETED CASE :: {safe_text(args.name)}", style=WHITE))
            return 0
        if action == "wipe":
            if not args.yes:
                if not sys.stdin.isatty():
                    return _fail(
                        "refusing to wipe all cases without --yes in a non-interactive shell", code=2
                    )
                console.print(
                    Text("This deletes EVERY case directory and all intel-DB records.", style=ALERT)
                )
                answer = Prompt.ask(Text("Type WIPE to confirm"), console=console, default="")
                if answer.strip().upper() != "WIPE":
                    console.print(Text("cancelled — nothing was deleted", style=STEEL))
                    return 0
            try:
                count = orch.wipe_all()
            except Exception as exc:  # noqa: BLE001
                return _fail(f"wipe failed: {type(exc).__name__}: {exc}", code=1)
            console.print(
                Text(f"[✓] PURGED {count} CASE DIRECTORIES AND ALL INTEL-DB RECORDS", style=WHITE)
            )
            return 0
        if action == "export":
            try:
                exported = orch.export_case(args.name, args.format or None)
            except (PathSafetyError, ValueError) as exc:
                return _fail(str(exc), code=2)
            except OrchestratorError as exc:
                return _fail(str(exc), code=1)
            except Exception as exc:  # noqa: BLE001
                return _fail(f"export failed: {type(exc).__name__}: {exc}", code=1)
            if json_mode:
                _emit_json({key: str(value) for key, value in exported.items()})
                return 0
            console.print(
                Text(f"[✓] EXPORTED CASE :: {safe_text(args.name)}", style=WHITE)
            )
            _print_table(
                console,
                ["FORMAT", "PATH"],
                [[key, str(value)] for key, value in exported.items()],
                title="EXPORT",
            )
            return 0
    finally:
        orch.close()
    return _fail(f"unknown cases command: {action!r}", code=2)


# -- db -------------------------------------------------------------------------
def _cmd_db(args: argparse.Namespace) -> int:
    action = getattr(args, "db_command", None)
    json_mode = bool(getattr(args, "json", False))
    config = load_config(_config_path(args))
    try:
        orch, console = _make_orchestrator(config, json_mode=json_mode)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    try:
        if action == "search":
            if args.case is not None:
                try:
                    orch.manager.case_path(args.case)
                except ValueError as exc:
                    return _fail(str(exc), code=2)
            rows = orch.search(args.query, case=args.case, limit=int(args.limit))
            if json_mode:
                _emit_json(rows)
                return 0
            assert console is not None
            if not rows:
                console.print(Text("NO MATCHING ENTITIES.", style=STEEL))
                return 0
            title = f"INTEL-DB SEARCH :: {safe_text(args.query)}" if args.query else "INTEL-DB :: LATEST"
            _print_table(
                console,
                ["TIME", "TYPE", "VALUE", "SOURCE", "CASE", "CONF"],
                [
                    [
                        row.get("ts", ""),
                        row.get("etype", ""),
                        row.get("val", ""),
                        row.get("src", ""),
                        row.get("case_name", ""),
                        row.get("confidence", ""),
                    ]
                    for row in rows
                ],
                title=title,
            )
            return 0
        if action == "stats":
            stats = orch.stats()
            if json_mode:
                _emit_json(stats)
                return 0
            assert console is not None
            counts = stats.get("counts", {})
            console.print(Text(f"INTEL-DB :: {safe_text(stats.get('path', ''))}", style=CRIMSON))
            console.print(
                Text(
                    f"CASES :: {counts.get('cases', 0)}   ENTITIES :: {counts.get('entities', 0)}   "
                    f"RUNS :: {counts.get('runs', 0)}   FTS5 :: {'on' if stats.get('fts') else 'off'}   "
                    f"SIZE :: {stats.get('db_bytes', 0)} bytes",
                    style=WHITE,
                )
            )
            by_type = stats.get("by_type", {})
            if by_type:
                _print_table(
                    console,
                    ["ENTITY TYPE", "COUNT"],
                    [[key, value] for key, value in by_type.items()],
                    title="BY TYPE",
                )
            return 0
    finally:
        orch.close()
    return _fail(f"unknown db command: {action!r}", code=2)


# -- ai -------------------------------------------------------------------------
def _cmd_ai(args: argparse.Namespace) -> int:
    json_mode = bool(args.json)
    config = load_config(_config_path(args))
    if not getattr(config.ai, "enabled", True):
        return _fail("AI synthesis is disabled in configuration (ai.enabled=false)", code=2)
    try:
        orch, console = _make_orchestrator(config, json_mode=json_mode)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    try:
        outcome = orch.run_ai(args.case, requested_model=args.model)
    except (PathSafetyError, ValueError) as exc:
        return _fail(str(exc), code=2)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    finally:
        orch.close()
    brief = outcome.get("brief")
    if json_mode:
        payload = {
            "case": outcome.get("case"),
            "brief": brief_to_dict(brief),
            "dossier_path": outcome.get("dossier_path"),
        }
        if outcome.get("ai_error"):
            payload["error"] = outcome["ai_error"]
        if outcome.get("dossier_error"):
            payload["dossier_error"] = outcome["dossier_error"]
        _emit_json(payload)
    else:
        assert console is not None
        print_ai_outcome(console, outcome)
    if brief is None:
        return 1
    return 0 if getattr(brief, "ok", False) else 1


# -- graph ----------------------------------------------------------------------
def _cmd_graph(args: argparse.Namespace) -> int:
    config = load_config(_config_path(args))
    json_mode = bool(getattr(args, "json", False))
    try:
        orch, console = _make_orchestrator(config, json_mode=json_mode)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    try:
        if getattr(args, "stats", False) or getattr(args, "path", None):
            from .graphlib import graph_stats, shortest_path, timeline

            if getattr(args, "case", None):
                try:
                    orch.manager.case_path(args.case)
                except ValueError as exc:
                    return _fail(str(exc), code=2)
                entities = orch.db.entities_for_case(args.case, limit=5000)
            else:
                entities = orch.db.query_entities("", limit=5000)
            cases = orch.db.list_cases(limit=500)
            if getattr(args, "path", None):
                start, end = args.path
                found = shortest_path(entities, start, end, cases=cases)
                if json_mode:
                    _emit_json({"path": found})
                    return 0
                out = console or Console()
                if not found:
                    out.print(Text("NO PATH FOUND BETWEEN THOSE NODES.", style=STEEL))
                    return 0
                out.print(Text(" ─▶ ".join(safe_text(node.get("label") or node.get("id"), 80) for node in found), style=WHITE))
                out.print(Text(f"PATH LENGTH :: {len(found) - 1} edge(s)", style=STEEL))
                return 0
            stats = graph_stats(entities, cases=cases)
            if json_mode:
                _emit_json({"stats": stats, "timeline": timeline(entities, limit=50)})
                return 0
            out = console or Console()
            for name, lines in (stats.get("sections") or {}).items():
                out.print(Text(f"━━ {safe_text(name)} ━━", style=CRIMSON))
                for line in lines:
                    out.print(Text(safe_text(line, 300), style=WHITE))
            tl = timeline(entities, limit=20)
            if tl:
                out.print(Text("━━ TIMELINE ━━", style=CRIMSON))
                for line in tl:
                    out.print(Text(safe_text(line, 300), style=STEEL))
            return 0
        path = orch.build_graph()
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    finally:
        orch.close()
    if json_mode:
        _emit_json({"graph": str(path) if path is not None else None})
        return 0
    assert console is not None
    if path is None:
        console.print(Text("NO ENTITIES LOGGED YET — RUN AN OPERATION FIRST.", style=STEEL))
        return 0
    console.print(Text(f"[✓] TACTICAL NEXUS WRITTEN :: {path}", style=WHITE))
    return 0


# -- watchlists -----------------------------------------------------------------
def _watch_run_payload(result: dict[str, Any]) -> dict[str, Any]:
    """Keep the machine-readable parts of a watch run result."""
    watch_row = result.get("watch") or {}
    return {
        "watch": watch_row,
        "case": result.get("case"),
        "status": result.get("status"),
        "error": result.get("error", ""),
        "new_count": len(result.get("new_findings") or []),
        "new_findings": result.get("new_findings") or [],
        "total_findings": result.get("total_findings"),
        "dossier_path": result.get("dossier_path"),
    }


def _cmd_watch(args: argparse.Namespace) -> int:
    from . import watch

    action = getattr(args, "watch_command", None)
    json_mode = bool(getattr(args, "json", False))
    config = load_config(_config_path(args))
    try:
        if action == "add":
            options = parse_options(getattr(args, "option", []) or [])
            row = watch.add_watch(
                config,
                args.module,
                args.target,
                interval_minutes=args.interval,
                options=options,
                authorized=bool(args.authorized),
            )
            if json_mode:
                _emit_json(row)
                return 0
            console = Console()
            console.print(
                Text(
                    f"[✓] WATCH #{row.get('id')} ADDED :: {safe_text(args.module)} on {safe_text(args.target)} "
                    f"(every {row.get('interval_minutes')} min)",
                    style=WHITE,
                )
            )
            return 0
        if action == "list":
            rows = watch.list_watches(config)
            if json_mode:
                _emit_json(rows)
                return 0
            console = Console()
            if not rows:
                console.print(Text("NO WATCHES.", style=STEEL))
                return 0
            _print_table(
                console,
                ["ID", "MODULE", "TARGET", "EVERY_MIN", "DUE", "LAST", "NEXT", "NEW"],
                [
                    [
                        row.get("id", ""), row.get("module", ""), row.get("target", ""),
                        row.get("interval_minutes", ""), row.get("due", ""),
                        row.get("last_run_at") or "", row.get("next_run_at") or "",
                        row.get("last_new_count", ""),
                    ]
                    for row in rows
                ],
                title="WATCHLISTS",
            )
            return 0
        if action == "remove":
            removed = watch.remove_watch(config, args.id)
            if json_mode:
                _emit_json({"removed": bool(removed), "id": args.id})
                return 0
            console = Console()
            console.print(
                Text(f"[✓] WATCH #{args.id} REMOVED" if removed else f"WATCH #{args.id} NOT FOUND",
                     style=WHITE if removed else ALERT)
            )
            return 0 if removed else 1
        if action == "run":
            if args.tor:
                config.tor_enabled = True
            try:
                orch, console = _make_orchestrator(config, json_mode=json_mode)
            except OrchestratorError as exc:
                return _fail(str(exc), code=1)
            try:
                if args.tor:
                    orch.start_tor()
                if args.id is not None:
                    selected = watch.get_watch(config, args.id)
                    if selected is None:
                        return _fail(f"watch not found: {args.id}", code=2)
                    results = [
                        watch.run_watch(
                            orch,
                            selected,
                            authorized=bool(args.authorized),
                            write_report=not args.no_report,
                            ai=bool(args.ai),
                            config=config,
                        )
                    ]
                else:
                    results = watch.run_due(
                        config,
                        orch,
                        authorized=bool(args.authorized),
                        write_report=not args.no_report,
                        ai=bool(args.ai),
                    )
            except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError) as exc:
                return _fail(str(exc), code=2)
            except OrchestratorError as exc:
                return _fail(str(exc), code=1)
            finally:
                orch.close()
            if json_mode:
                _emit_json([_watch_run_payload(item) for item in results])
                return 0
            console = console or Console()
            if not results:
                console.print(Text("NO DUE WATCHES.", style=STEEL))
                return 0
            for item in results:
                row = item.get("watch") or {}
                console.rule(f"WATCH #{row.get('id')} :: {row.get('module')} on {row.get('target')}", style=CRIMSON)
                if item.get("error"):
                    console.print(Text(f"[!] {safe_text(item['error'], 400)}", style=ALERT))
                console.print(
                    Text(
                        f"STATUS :: {safe_text(item.get('status', ''))}   NEW :: {len(item.get('new_findings') or [])}   "
                        f"TOTAL :: {item.get('total_findings', '')}",
                        style=WHITE,
                    )
                )
                for line in watch.format_new_findings(item, limit=20).splitlines():
                    console.print(Text(safe_text(line, 300), style=WHITE))
            return 0
    except watch.WatchError as exc:
        return _fail(str(exc), code=1)
    except ValueError as exc:
        return _fail(str(exc), code=2)
    return _fail(f"unknown watch action: {action!r}", code=2)


# -- plugins --------------------------------------------------------------------
def _cmd_plugins(args: argparse.Namespace) -> int:
    from .plugins import audit_plugin_file, plugin_status

    json_mode = bool(getattr(args, "json", False))
    audit_file = getattr(args, "audit", None)
    if audit_file:
        warnings = audit_plugin_file(audit_file)
        if json_mode:
            _emit_json({"path": audit_file, "warnings": warnings})
            return 0
        console = Console()
        if not warnings:
            console.print(Text(f"[✓] NO ADVISORY WARNINGS :: {safe_text(audit_file)}", style=WHITE))
        else:
            for line in warnings:
                console.print(Text(f"[!] {safe_text(line, 300)}", style=ALERT))
        return 0
    rows = plugin_status()
    if json_mode:
        _emit_json(rows)
        return 0
    console = Console()
    if not rows:
        console.print(Text("NO PLUGINS FOUND (directory: ~/.config/jihaz/plugins or JIHAZ_PLUGINS_DIR).", style=STEEL))
        return 0
    _print_table(
        console,
        ["KEY", "NAME", "PATH", "ERROR"],
        [[row.get("key", ""), row.get("name", ""), row.get("path", ""), row.get("error", "")] for row in rows],
        title="PLUGINS",
    )
    return 0


# -- tor ------------------------------------------------------------------------
def _cmd_tor(args: argparse.Namespace) -> int:
    action = getattr(args, "tor_command", None)
    json_mode = bool(getattr(args, "json", False))
    config = load_config(_config_path(args))
    client = HttpClient(config)
    console = None if json_mode else Console()
    if action == "status":
        status = client.tor_status
        port_open = client.tor_port_open()
        verified = bool(status.verified)
        exit_ip = status.exit_ip
        check_error = ""
        if bool(getattr(args, "verify", False)):
            if not port_open:
                check_error = f"SOCKS proxy {config.tor_host}:{config.tor_port} is not listening"
            else:
                try:
                    ok, ip = client.check_tor()
                    verified = bool(ok)
                    exit_ip = ip if ok else ""
                    if not ok:
                        check_error = "check.torproject.org did not report IsTor=true"
                except HttpError as exc:
                    verified = False
                    exit_ip = ""
                    check_error = str(exc)
        payload = {
            "enabled": bool(status.enabled),
            "verified": verified,
            "verified_by_check": bool(getattr(args, "verify", False)),
            "exit_ip": exit_ip or "",
            "detail": status.detail,
            "port_open": port_open,
            "tor_host": config.tor_host,
            "tor_port": int(config.tor_port),
            "check_error": check_error,
        }
        if json_mode:
            _emit_json(payload)
            return 0
        assert console is not None
        route_style = WHITE if status.verified else ALERT
        console.print(Text(f"ROUTING :: {status.detail}", style=route_style))
        console.print(
            Text(
                f"PROXY   :: {safe_text(config.tor_host)}:{int(config.tor_port)}  "
                f"({'listening' if port_open else 'closed'})",
                style=WHITE,
            )
        )
        console.print(
            Text(
                f"CONFIG  :: tor_enabled={'true' if config.tor_enabled else 'false'}   "
                f"allow_sudo_tor_start={'true' if config.allow_sudo_tor_start else 'false'}",
                style=STEEL,
            )
        )
        if getattr(args, "verify", False):
            if verified:
                console.print(
                    Text(f"CHECK   :: VERIFIED — IsTor=true, exit {safe_text(exit_ip or 'unknown')}", style=WHITE)
                )
            else:
                console.print(
                    Text(f"CHECK   :: NOT VERIFIED — {safe_text(check_error or 'Tor check failed')}", style=ALERT)
                )
        else:
            console.print(
                Text(
                    "CHECK   :: not checked (pass --verify to ask check.torproject.org through the SOCKS proxy)",
                    style=STEEL,
                )
            )
        return 0
    if action == "start":
        try:
            ok = client.start_tor()
        except (TorUnavailable, HttpError) as exc:
            return _fail(str(exc), code=2)
        status = client.tor_status
        payload = {
            "enabled": bool(status.enabled),
            "verified": bool(status.verified),
            "exit_ip": status.exit_ip,
            "detail": status.detail,
        }
        if json_mode:
            _emit_json(payload)
        else:
            assert console is not None
            if ok and status.verified:
                console.print(
                    Text(
                        f"[✓] TOR VERIFIED :: exit {safe_text(status.exit_ip or 'unknown')} "
                        "(confirmed by check.torproject.org)",
                        style=WHITE,
                    )
                )
            else:
                console.print(Text(f"[!] TOR NOT VERIFIED :: {status.detail}", style=ALERT))
        return 0 if (ok and status.verified) else 2
    if action == "stop":
        client.stop_tor()
        payload = {
            "enabled": False,
            "verified": False,
            "detail": client.tor_status.detail,
            "note": "Tor routing disabled for this process; the Tor daemon was not stopped.",
        }
        if json_mode:
            _emit_json(payload)
        else:
            assert console is not None
            console.print(
                Text(
                    "[✓] TOR ROUTING DISABLED (this process) :: the Tor daemon was left running; "
                    "subsequent requests use direct connections.",
                    style=WHITE,
                )
            )
        return 0
    return _fail(f"unknown tor command: {action!r}", code=2)


# -- tools ----------------------------------------------------------------------
def _cmd_tools(args: argparse.Namespace) -> int:
    from . import external

    json_mode = bool(getattr(args, "json", False))
    engines = external.available_tools(versions=True, refresh=bool(getattr(args, "refresh", False)))
    support = external.support_status()
    if json_mode:
        _emit_json({"engines": engines, "support": support})
        return 0
    console = Console()
    _print_table(
        console,
        ["ENGINE", "STATUS", "VERSION", "PATH", "DESCRIPTION"],
        [
            [
                item["name"],
                "AVAILABLE" if item["available"] else "MISSING",
                item["version"] or "-",
                item["path"] or "-",
                item["description"],
            ]
            for item in engines
        ],
        title="EXTERNAL ENGINES",
    )
    _print_table(
        console,
        ["HELPER", "STATUS", "PATH", "PURPOSE"],
        [
            [item["name"], "AVAILABLE" if item["available"] else "MISSING", item["path"] or "-", item["purpose"]]
            for item in support
        ],
        title="SUPPORT BINARIES",
    )
    return 0


# -- external -------------------------------------------------------------------
def _cmd_external(args: argparse.Namespace) -> int:
    json_mode = bool(args.json)
    config = load_config(_config_path(args))
    try:
        options = parse_options(args.option)
        if args.tor:
            config.tor_enabled = True
        orch, console = _make_orchestrator(config, json_mode=json_mode)
    except (ValueError, OrchestratorError) as exc:
        return _fail(str(exc), code=2 if isinstance(exc, ValueError) else 1)
    try:
        if args.tor:
            orch.start_tor()
        outcome = orch.run_external(
            args.tool,
            args.target or "",
            options=options,
            authorized=bool(args.authorized),
            assume_yes=bool(args.authorized),
            interaction="json" if json_mode else "cli",
            write_report=not args.no_report,
            echo=not json_mode and console is not None,
            case_name=args.case_name,
            open_browser=bool(not json_mode and sys.stdout.isatty()),
        )
    except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError) as exc:
        return _fail(str(exc), code=2)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    finally:
        orch.close()
    if json_mode:
        _emit_json(outcome_payload(outcome))
    else:
        print_run_outcome(console, outcome, title="EXTERNAL ENGINE COMPLETE")
    return 1 if getattr(outcome["result"], "status", "") == "failed" else 0


# -- version / tui --------------------------------------------------------------
def _cmd_version(args: argparse.Namespace) -> int:
    if bool(getattr(args, "json", False)):
        _emit_json({"name": "jihaz", "version": __version__, "app": __app_name__})
        return 0
    print(f"jihaz {__version__} — {__app_name__}")
    return 0


def _cmd_tui(args: argparse.Namespace) -> int:
    config = load_config(_config_path(args))
    from .tui import run_tui

    return int(run_tui(config))


# -- parser ---------------------------------------------------------------------
def _add_config_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        metavar="PATH",
        default=argparse.SUPPRESS,
        help="configuration TOML path (also accepted before the subcommand)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jihaz",
        description=(
            "JIHĀZ AL-ISTIKHBĀRĀT — local-first passive OSINT workstation. "
            "Authorized use only. Run without a subcommand for the interactive TUI."
        ),
    )
    parser.add_argument("--config", metavar="PATH", default=None, help="configuration TOML path")
    parser.add_argument("-V", "--version", action="version", version=f"jihaz {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # run
    run_p = sub.add_parser("run", help="run one OSINT module against a target")
    _add_config_option(run_p)
    run_p.add_argument("module", help="module key (see 'modules')")
    run_p.add_argument("target", help="target value for the module")
    run_p.add_argument("--option", action="append", default=[], metavar="KEY=VALUE", help="module option (repeatable)")
    run_p.add_argument("--authorized", action="store_true", help="confirm authorization for this target")
    run_p.add_argument("--json", action="store_true", help="print pure JSON (no extra text)")
    run_p.add_argument("--no-report", action="store_true", help="do not write the HTML dossier")
    run_p.add_argument("--ai", dest="ai", action="store_true", default=True, help="synthesize an AI brief (default)")
    run_p.add_argument("--no-ai", dest="ai", action="store_false", help="do not synthesize an AI brief")
    run_p.add_argument("--model", default=None, help="AI model (default: preferred/auto)")
    run_p.add_argument("--tor", action="store_true", help="route traffic through Tor (verified, no fallback)")
    run_p.add_argument("--case-name", default=None, metavar="NAME", help="use an explicit case name")
    run_p.set_defaults(handler=_cmd_run)

    # runway
    runway_p = sub.add_parser("runway", help="guided passive OSINT pass with bounded automatic pivots")
    _add_config_option(runway_p)
    runway_p.add_argument("seeds", nargs="*", help="one or more seed values (omit for interactive seed form)")
    runway_p.add_argument("--authorized", action="store_true", help="confirm authorization for these seeds")
    runway_p.add_argument("--json", action="store_true", help="print pure JSON (no prompts)")
    runway_p.add_argument("--no-report", action="store_true", help="do not write the HTML dossier")
    runway_p.add_argument("--ai", dest="ai", action="store_true", default=True, help="synthesize one AI brief at the end (default)")
    runway_p.add_argument("--no-ai", dest="ai", action="store_false", help="skip the final AI brief")
    runway_p.add_argument("--ai-reasoning", dest="ai_reasoning", action="store_true", default=True, help="propose extra steps with AI; each requires Y approval (default; interactive only)")
    runway_p.add_argument("--no-ai-reasoning", dest="ai_reasoning", action="store_false", help="disable AI reasoning step suggestions")
    runway_p.add_argument("--ai-rounds", type=int, default=4, help="maximum AI reasoning rounds (default 4)")
    runway_p.add_argument("--ai-suggestions", type=int, default=6, help="maximum AI suggestions per round (default 6)")
    runway_p.add_argument("--max-runs", type=int, default=30, help="maximum module runs, 1-50 (default 30)")
    runway_p.add_argument("--max-depth", type=int, default=4, help="maximum automatic pivot depth, 0-5 (default 4)")
    runway_p.add_argument("--time-limit", type=float, default=1200.0, help="wall-clock limit in seconds (default 1200)")
    runway_p.add_argument("--dry-run", action="store_true", help="show the initial plan without running anything")
    runway_p.add_argument("--model", default=None, help="AI model (default: preferred/auto)")
    runway_p.add_argument("--tor", action="store_true", help="route traffic through Tor (verified, no fallback)")
    runway_p.add_argument("--case-name", default=None, metavar="NAME", help="use an explicit case name")
    runway_p.set_defaults(handler=_cmd_runway)

    # modules
    modules_p = sub.add_parser("modules", help="list discovered OSINT modules")
    _add_config_option(modules_p)
    modules_p.add_argument("--json", action="store_true", help="print pure JSON")
    modules_p.set_defaults(handler=_cmd_modules)

    # cases
    cases_p = sub.add_parser("cases", help="list, inspect, delete, wipe or export cases")
    _add_config_option(cases_p)
    cases_sub = cases_p.add_subparsers(dest="cases_command", metavar="ACTION")
    c_list = cases_sub.add_parser("list", help="list cases newest first")
    _add_config_option(c_list)
    c_list.add_argument("--limit", type=int, default=20, help="maximum cases (default 20)")
    c_list.add_argument("--json", action="store_true", help="print pure JSON")
    c_list.set_defaults(handler=_cmd_cases)
    c_show = cases_sub.add_parser("show", help="show one case with entities and runs")
    _add_config_option(c_show)
    c_show.add_argument("name", help="case name")
    c_show.add_argument("--json", action="store_true", help="print pure JSON")
    c_show.set_defaults(handler=_cmd_cases)
    c_del = cases_sub.add_parser("delete", help="delete one case directory and its DB records")
    _add_config_option(c_del)
    c_del.add_argument("name", help="case name")
    c_del.set_defaults(handler=_cmd_cases)
    c_wipe = cases_sub.add_parser("wipe", help="delete ALL cases and wipe the intel DB")
    _add_config_option(c_wipe)
    c_wipe.add_argument("--yes", action="store_true", help="confirm wiping everything without a prompt")
    c_wipe.set_defaults(handler=_cmd_cases)
    c_export = cases_sub.add_parser("export", help="export a case (json/md/csv/stix)")
    _add_config_option(c_export)
    c_export.add_argument("name", help="case name")
    c_export.add_argument("--format", action="append", default=[], metavar="FORMAT", help="json, md, csv or stix (repeatable)")
    c_export.add_argument("--json", action="store_true", help="print pure JSON")
    c_export.set_defaults(handler=_cmd_cases)

    # db
    db_p = sub.add_parser("db", help="search or inspect the intel database")
    _add_config_option(db_p)
    db_sub = db_p.add_subparsers(dest="db_command", metavar="ACTION")
    d_search = db_sub.add_parser("search", help="search stored entities")
    _add_config_option(d_search)
    d_search.add_argument("query", help="search text (empty string for latest)")
    d_search.add_argument("--case", default=None, metavar="NAME", help="restrict to one case")
    d_search.add_argument("--limit", type=int, default=50, help="maximum rows (default 50)")
    d_search.add_argument("--json", action="store_true", help="print pure JSON")
    d_search.set_defaults(handler=_cmd_db)
    d_stats = db_sub.add_parser("stats", help="show database statistics")
    _add_config_option(d_stats)
    d_stats.add_argument("--json", action="store_true", help="print pure JSON")
    d_stats.set_defaults(handler=_cmd_db)

    # ai
    ai_p = sub.add_parser("ai", help="synthesize an AI brief for a stored case")
    _add_config_option(ai_p)
    ai_p.add_argument("case", help="case name")
    ai_p.add_argument("--model", default=None, help="requested model (default: auto)")
    ai_p.add_argument("--json", action="store_true", help="print pure JSON")
    ai_p.set_defaults(handler=_cmd_ai)

    # graph
    graph_p = sub.add_parser("graph", help="build the interactive nexus graph")
    _add_config_option(graph_p)
    graph_p.add_argument("--stats", action="store_true", help="print graph/link statistics instead of writing HTML")
    graph_p.add_argument("--path", nargs=2, metavar=("START", "END"), help="show shortest path between two nodes")
    graph_p.add_argument("--case", default=None, metavar="NAME", help="restrict stats/path analysis to one case")
    graph_p.add_argument("--json", action="store_true", help="print pure JSON")
    graph_p.set_defaults(handler=_cmd_graph)

    # watchlists
    watch_p = sub.add_parser("watch", help="manage scheduled passive OSINT watchlists")
    _add_config_option(watch_p)
    watch_sub = watch_p.add_subparsers(dest="watch_command", metavar="ACTION")
    w_add = watch_sub.add_parser("add", help="add a watch (module + target)")
    _add_config_option(w_add)
    w_add.add_argument("module", help="module key (see 'modules')")
    w_add.add_argument("target", help="target value for the module")
    w_add.add_argument("--interval", type=int, default=1440, metavar="MINUTES", help="interval minutes, 5-43200 (default 1440)")
    w_add.add_argument("--option", action="append", default=[], metavar="KEY=VALUE", help="module option (repeatable)")
    w_add.add_argument("--authorized", action="store_true", help="record authorization metadata for this watch")
    w_add.add_argument("--json", action="store_true", help="print pure JSON")
    w_add.set_defaults(handler=_cmd_watch)
    w_list = watch_sub.add_parser("list", help="list watches and due state")
    _add_config_option(w_list)
    w_list.add_argument("--json", action="store_true", help="print pure JSON")
    w_list.set_defaults(handler=_cmd_watch)
    w_remove = watch_sub.add_parser("remove", help="remove one watch")
    _add_config_option(w_remove)
    w_remove.add_argument("id", type=int, help="watch id")
    w_remove.add_argument("--json", action="store_true", help="print pure JSON")
    w_remove.set_defaults(handler=_cmd_watch)
    w_run = watch_sub.add_parser("run", help="run due watches or one watch id")
    _add_config_option(w_run)
    w_run.add_argument("--id", type=int, default=None, help="run only this watch id")
    w_run.add_argument("--authorized", action="store_true", help="confirm authorization for these targets")
    w_run.add_argument("--json", action="store_true", help="print pure JSON")
    w_run.add_argument("--no-report", action="store_true", help="do not write dossiers")
    w_run.add_argument("--ai", action="store_true", help="synthesize an AI brief for each run")
    w_run.add_argument("--tor", action="store_true", help="route through Tor (verified, no fallback)")
    w_run.set_defaults(handler=_cmd_watch)

    # tor
    tor_p = sub.add_parser("tor", help="inspect/control Tor routing")
    _add_config_option(tor_p)
    tor_sub = tor_p.add_subparsers(dest="tor_command", metavar="ACTION")
    t_status = tor_sub.add_parser("status", help="show honest Tor routing/proxy status")
    _add_config_option(t_status)
    t_status.add_argument("--verify", action="store_true", help="ask check.torproject.org through the SOCKS proxy")
    t_status.add_argument("--json", action="store_true", help="print pure JSON")
    t_status.set_defaults(handler=_cmd_tor)
    t_start = tor_sub.add_parser("start", help="verify and engage Tor routing (no sudo unless configured)")
    _add_config_option(t_start)
    t_start.add_argument("--json", action="store_true", help="print pure JSON")
    t_start.set_defaults(handler=_cmd_tor)
    t_stop = tor_sub.add_parser("stop", help="disable Tor routing for this process")
    _add_config_option(t_stop)
    t_stop.add_argument("--json", action="store_true", help="print pure JSON")
    t_stop.set_defaults(handler=_cmd_tor)

    # tools
    tools_p = sub.add_parser("tools", help="show external engine availability and versions")
    _add_config_option(tools_p)
    tools_p.add_argument("--json", action="store_true", help="print pure JSON")
    tools_p.add_argument("--refresh", action="store_true", help="re-probe tool versions")
    tools_p.set_defaults(handler=_cmd_tools)

    plugins_p = sub.add_parser("plugins", help="inspect or audit local plugin modules")
    _add_config_option(plugins_p)
    plugins_p.add_argument("--audit", metavar="FILE", default=None, help="advisory static audit of one plugin file")
    plugins_p.add_argument("--json", action="store_true", help="print pure JSON")
    plugins_p.set_defaults(handler=_cmd_plugins)

    # external
    ext_p = sub.add_parser("external", help="run an external engine inside a case")
    _add_config_option(ext_p)
    ext_p.add_argument("tool", help="maigret, holehe, bbot, ig-detective or spiderfoot")
    ext_p.add_argument("target", nargs="?", default="", help="target (optional for spiderfoot)")
    ext_p.add_argument("--option", action="append", default=[], metavar="KEY=VALUE", help="engine option (bbot: preset=...)")
    ext_p.add_argument("--authorized", action="store_true", help="confirm authorization for this target")
    ext_p.add_argument("--json", action="store_true", help="print pure JSON")
    ext_p.add_argument("--no-report", action="store_true", help="do not write the HTML dossier")
    ext_p.add_argument("--tor", action="store_true", help="route through Tor via proxychains4 (verified, no fallback)")
    ext_p.add_argument("--case-name", default=None, metavar="NAME", help="use an explicit case name")
    ext_p.set_defaults(handler=_cmd_external)

    # version
    version_p = sub.add_parser("version", help="show version")
    _add_config_option(version_p)
    version_p.add_argument("--json", action="store_true", help="print pure JSON")
    version_p.set_defaults(handler=_cmd_version)

    return parser


# -- entry point ----------------------------------------------------------------
def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code (never raises for expected errors)."""
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code) if isinstance(code, int) else 1
    handler = getattr(args, "handler", None)
    try:
        if args.command is None:
            return _cmd_tui(args)
        if handler is None:
            return _fail(
                f"missing action for '{args.command}' (see 'jihaz {args.command} --help')",
                code=2,
            )
        return int(handler(args))
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0
    except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError) as exc:
        return _fail(str(exc), code=2)
    except OrchestratorError as exc:
        return _fail(str(exc), code=1)
    except Exception as exc:  # noqa: BLE001 - no raw traceback for expected failures
        if os.environ.get("JIHAZ_DEBUG"):
            raise
        return _fail(f"{type(exc).__name__}: {exc}", code=1)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
