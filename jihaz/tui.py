"""Interactive rich TUI for JIHĀZ (``python -m jihaz`` with no subcommand).

Preserves the v1 HUD/menu vibe ([T] Tor, [G] graph, [S] DB search, [C] cases,
[Z] AI, [F] SpiderFoot, [0] exit) while every module comes from the
auto-discovered registry and every status line reflects real state (engine
availability, Tor verification). Scraped/user data is always printed via
``rich.text.Text`` or escaped, never interpreted as markup.
"""
from __future__ import annotations

import os
import select
import signal
import sys
import webbrowser
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from rich.align import Align
from rich.box import HEAVY, SQUARE
from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape as _escape_prompt
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from . import __app_name__, __version__
from . import external
from .cli import print_ai_outcome, print_run_outcome, safe_text
from .config import Config, load_config
from .net import HttpError, TorUnavailable
from .orchestrator import Orchestrator, OrchestratorError
from .scope import confirm_scope
from .util import PathSafetyError, safe_join, strip_ansi, truncate
from .runway import collect_seed_form

CRIMSON = "bold #a855f7"
ARTERIAL = "#581c87"
ALERT = "bold #c084fc"
STEEL = "#6e6e78"
WHITE = "bold #ffffff"

# Single-key actions (reserved; modules never get these hotkeys).
ACTIONS: dict[str, str] = {
    "t": "tor",
    "g": "graph",
    "s": "search",
    "c": "cases",
    "z": "ai",
    "f": "spiderfoot",
    "e": "external",
    "r": "runway",
    "0": "exit",
    "q": "exit",
}
ACTION_ALIASES: dict[str, str] = {
    "tor": "tor",
    "graph": "graph",
    "nexus": "graph",
    "search": "search",
    "db": "search",
    "cases": "cases",
    "dossiers": "cases",
    "ai": "ai",
    "brief": "ai",
    "spiderfoot": "spiderfoot",
    "external": "external",
    "engines": "external",
    "runway": "runway",
    "exit": "exit",
    "quit": "exit",
}
_HOTKEY_POOL = "123456789abcdefghijklmnopqrstuvwxyz"


def _assign_hotkeys(modules: list[Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Map deterministic single-key hotkeys to modules, skipping action keys."""
    pool = [char for char in _HOTKEY_POOL if char not in ACTIONS]
    by_key: dict[str, Any] = {}
    reverse: dict[str, str] = {}
    for module, hotkey in zip(modules, pool):
        by_key[hotkey] = module
        reverse[str(getattr(module, "key", ""))] = hotkey
    return by_key, reverse


class JihazTUI:
    """HUD + single-key menu; all actions go through the orchestrator."""

    def __init__(self, config: Config, *, console: Console | None = None) -> None:
        self.config = config
        self.console = console or Console()
        self.orch = Orchestrator(config, console=self.console)
        self._resized = False
        self.modules: list[Any] = []
        self.discovery_errors: list[str] = []
        self.hotkeys: dict[str, Any] = {}
        self.hotkey_by_key: dict[str, str] = {}
        self._load_modules()

    # -- state helpers ----------------------------------------------------------
    def _load_modules(self) -> None:
        try:
            from .modules import discovery_errors, list_modules

            self.modules = list_modules()
            self.discovery_errors = [str(err) for err in discovery_errors()]
        except Exception as exc:  # noqa: BLE001
            self.modules = []
            self.discovery_errors = [f"module registry unavailable: {type(exc).__name__}: {exc}"]
        self.hotkeys, self.hotkey_by_key = _assign_hotkeys(self.modules)

    def _stats(self) -> dict[str, Any]:
        try:
            return self.orch.db.stats()
        except Exception as exc:  # noqa: BLE001
            return {
                "path": str(self.config.db_path),
                "fts": False,
                "db_bytes": 0,
                "counts": {},
                "by_type": {},
                "error": f"{type(exc).__name__}: {exc}",
            }

    def _tor_status(self) -> Any:
        try:
            return self.orch.http.tor_status
        except Exception:  # noqa: BLE001
            return SimpleNamespace(enabled=False, verified=False, exit_ip="", detail="STATUS UNAVAILABLE")

    def _engines(self) -> list[dict[str, Any]]:
        try:
            return external.available_tools(versions=False)
        except Exception:  # noqa: BLE001
            return []

    def _module_for_key(self, key: str) -> Any | None:
        for module in self.modules:
            if str(getattr(module, "key", "")) == key:
                return module
        return None

    # -- rendering --------------------------------------------------------------
    def _header(
        self,
        tick: int,
        paused: bool,
        stats: dict[str, Any],
        tor_status: Any,
        engines: list[dict[str, Any]],
    ) -> Panel:
        tw = self.console.size.width
        now = datetime.now().strftime("%H:%M:%S")
        bar_w = max(14, min(48, tw - 32))
        pulse = "█▓▒░  ░▒▓█"
        stream = "".join(pulse[(tick + i) % len(pulse)] for i in range(bar_w))
        hex_dump = " ".join(
            f"{((tick * 37 + i * 53) % 256):02X}" for i in range(max(4, min(14, (tw - 32) // 3)))
        )
        engine_text = Text()
        for item in engines:
            available = bool(item.get("available"))
            name = str(item.get("name", "")).upper()
            engine_text.append(f"[{name if available else name + ':OFF'}] ", style=WHITE if available else CRIMSON)
        tor_detail = str(getattr(tor_status, "detail", "") or "DIRECT (clearnet)")
        tor_style = WHITE if getattr(tor_status, "verified", False) else ALERT
        counts = stats.get("counts") or {}

        top_inv = Align.center(
            Text(
                "ʙɪsᴍɪʟʟᴀʜ ᴀʟ-ʀᴀʜᴍᴀɴ ᴀʟ-ʀᴀʜɪᴍ   •   ᴀʟ-‘ᴀʟɪᴍ ᴍᴀʟɪᴋ ᴀʟ-‘ᴀʀsʜ ᴀʟ-‘ᴀᴢɪᴍ",
                style=WHITE,
            )
        )
        title = "▓▓▓ JIHĀZ AL-ISTIKHBĀRĀT   RECONNAISSANCE ▓▓▓" if tw >= 54 else "JIHĀZ AL-ISTIKHBĀRĀT"
        hud = Text()
        hud.append(f"{title}\n", style=CRIMSON)
        hud.append(f"{'━' * min(max(tw - 6, 10), 78)}\n", style=ARTERIAL)
        hud.append("POSTURE  :: ", style=STEEL)
        hud.append("ACTIVE   READY", style=ALERT)
        if paused:
            hud.append("   [PAUSED]", style=WHITE)
        hud.append("\n")
        hud.append("TIME/NET :: ", style=STEEL)
        hud.append(f"{now}   ", style=WHITE)
        hud.append("TOR: ", style=STEEL)
        hud.append(f"{tor_detail}\n", style=tor_style)
        hud.append("SIGNAL   :: ", style=STEEL)
        hud.append(f"{stream}\n", style=CRIMSON)
        hud.append("STREAM   :: ", style=STEEL)
        hud.append(f"{hex_dump}\n", style=ARTERIAL)
        hud.append("ENGINES  :: ", style=STEEL)
        hud.append_text(engine_text)
        hud.append("\n")
        hud.append("WORKBENCH:: ", style=STEEL)
        hud.append(
            f"CASES {counts.get('cases', 0)}  ENTITIES {counts.get('entities', 0)}  "
            f"RUNS {counts.get('runs', 0)}  DB {stats.get('db_bytes', 0)} B\n",
            style=WHITE,
        )
        hud.append("BASE DIR :: ", style=STEEL)
        hud.append(f"{self.config.base_dir}", style=WHITE)
        outer = Table.grid(expand=True)
        outer.add_row(top_inv)
        outer.add_row(Text(""))
        outer.add_row(hud)
        return Panel(outer, box=HEAVY, border_style="#a855f7", padding=(0, 1))

    def _module_line(self, module: Any, width: int) -> Text:
        hotkey = self.hotkey_by_key.get(str(getattr(module, "key", "")), "?")
        name = safe_text(getattr(module, "name", "") or getattr(module, "key", "")).upper()
        desc_width = max(24, width - 48)
        desc = safe_text(getattr(module, "description", ""), desc_width)
        line = Text()
        line.append(f" [{hotkey}] ", style=CRIMSON)
        line.append(f"{truncate(name, 22):<22} ", style=WHITE)
        line.append(f"{safe_text(getattr(module, 'key', ''))} :: ", style=ALERT)
        line.append(desc, style=STEEL)
        return line

    def _menu_table(self) -> Panel:
        tw = self.console.size.width
        table = Table.grid(expand=True)
        table.add_column(ratio=1)
        seen: set[str] = set()
        for category, label in (
            ("identity", "IDENTITY"),
            ("infrastructure", "INFRASTRUCTURE"),
            ("specialized", "SPECIALIZED"),
        ):
            rows = [m for m in self.modules if (getattr(m, "category", "") or "other") == category]
            if not rows:
                continue
            seen.add(category)
            table.add_row(Text(f"— {label} —", style=CRIMSON))
            for module in rows:
                table.add_row(self._module_line(module, tw))
        others = [m for m in self.modules if (getattr(m, "category", "") or "other") not in seen]
        if others:
            table.add_row(Text("— OTHER —", style=CRIMSON))
            for module in others:
                table.add_row(self._module_line(module, tw))
        if not self.modules:
            table.add_row(Text("No modules discovered (see startup warnings).", style=STEEL))
        table.add_row(Text(""))
        table.add_row(Text("— EXTERNAL ENGINES —", style=CRIMSON))
        table.add_row(Text(" [E] MAIGRET / HOLEHE / BBOT / IG-DETECTIVE / SPIDERFOOT RUNNERS", style=WHITE))
        table.add_row(Text(""))
        table.add_row(Text("— ACTIONS —", style=CRIMSON))
        line1 = Text()
        line1.append(" [T] ", style=CRIMSON)
        line1.append("TOR ROUTING   ", style=WHITE)
        line1.append("[G] ", style=CRIMSON)
        line1.append("TACTICAL GRAPH   ", style=WHITE)
        line1.append("[S] ", style=CRIMSON)
        line1.append("INTEL-DB SEARCH", style=WHITE)
        table.add_row(line1)
        line2 = Text()
        line2.append(" [C] ", style=CRIMSON)
        line2.append("CASES / DOSSIERS   ", style=WHITE)
        line2.append("[Z] ", style=CRIMSON)
        line2.append("AI BRIEF   ", style=WHITE)
        line2.append("[F] ", style=CRIMSON)
        line2.append("SPIDERFOOT", style=WHITE)
        table.add_row(line2)
        line3 = Text()
        line3.append(" [E] ", style=CRIMSON)
        line3.append("EXTERNAL ENGINES   ", style=WHITE)
        line3.append("[R] ", style=CRIMSON)
        line3.append("RUNWAY   ", style=WHITE)
        line3.append("[0] ", style=CRIMSON)
        line3.append("EXIT", style=WHITE)
        line3.append("   [SPACE] PAUSE STREAM", style=STEEL)
        table.add_row(line3)
        return Panel(table, box=SQUARE, border_style=ARTERIAL, padding=(0, 1))

    def _section_title(self, text: str) -> None:
        self.console.print(Text(f"━━ {safe_text(text)} ━━", style=CRIMSON))

    # -- prompts ----------------------------------------------------------------
    def _ask(self, prompt: str, *, default: str = "") -> str | None:
        """Prompt with escaped markup; None on EOF/Ctrl+C."""
        try:
            answer = Prompt.ask(_escape_prompt(str(prompt)), console=self.console, default=default)
        except (EOFError, KeyboardInterrupt):
            return None
        return str(answer)

    def _confirm(self, question: str, *, default: bool = False) -> bool:
        try:
            return bool(Confirm.ask(_escape_prompt(str(question)), console=self.console, default=default))
        except (EOFError, KeyboardInterrupt):
            return False

    def _pause(self) -> None:
        if not sys.stdin.isatty():
            return
        try:
            Prompt.ask("PRESS ENTER TO RETURN TO COMMAND HUD", console=self.console, default="")
        except (EOFError, KeyboardInterrupt):
            pass

    # -- menu loop --------------------------------------------------------------
    def _resolve_choice(self, raw: str) -> str | None:
        text = strip_ansi(str(raw or "")).strip().lower()
        if not text:
            return None
        if text in ACTIONS:
            return ACTIONS[text]
        if text in ACTION_ALIASES:
            return ACTION_ALIASES[text]
        if text in self.hotkeys:
            return f"module:{getattr(self.hotkeys[text], 'key', '')}"
        for module in self.modules:
            if text == str(getattr(module, "key", "")).lower():
                return f"module:{module.key}"
        return None

    def _line_menu(self) -> str | None:
        stats = self._stats()
        self.console.print(self._header(0, False, stats, self._tor_status(), self._engines()))
        self.console.print(self._menu_table())
        self.console.print(Text("Line mode: enter a menu key or module name (blank = refresh, 0 = exit).", style=STEEL))
        try:
            raw = Prompt.ask("SELECT", console=self.console, default="")
        except (EOFError, KeyboardInterrupt):
            return "0"
        return raw

    def _menu(self) -> str | None:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return self._line_menu()
        import termios
        import tty

        stats = self._stats()
        tor_status = self._tor_status()
        engines = self._engines()

        def render(tick: int, paused: bool) -> Group:
            return Group(
                self._header(tick, paused, stats, tor_status, engines),
                Text(""),
                self._menu_table(),
            )

        old_handler: Any = None
        handler_installed = False

        def _on_winch(signum: int, frame: Any) -> None:
            self._resized = True

        try:
            old_handler = signal.getsignal(signal.SIGWINCH)
            signal.signal(signal.SIGWINCH, _on_winch)
            handler_installed = True
        except (ValueError, OSError, AttributeError):
            handler_installed = False
        fd = sys.stdin.fileno()
        try:
            old_attrs = termios.tcgetattr(fd)
            valid = set(ACTIONS) | set(self.hotkeys)
            try:
                tty.setcbreak(fd)
                with Live(console=self.console, refresh_per_second=10, transient=True, screen=False) as live:
                    tick = 0
                    paused = False
                    live.update(render(tick, paused))
                    while True:
                        if self._resized:
                            self._resized = False
                            try:
                                self.console.clear()
                            except Exception:  # noqa: BLE001
                                pass
                            tor_status = self._tor_status()
                            live.update(render(tick, paused))
                        ready, _, _ = select.select([sys.stdin], [], [], 0.1)
                        if ready:
                            char = sys.stdin.read(1)
                            if not char:
                                return "0"
                            if char == " ":
                                paused = not paused
                                live.update(render(tick, paused))
                                continue
                            lowered = char.lower()
                            if lowered in valid:
                                return lowered
                            continue
                        if not paused:
                            tick += 1
                            live.update(render(tick, paused))
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)
        finally:
            if handler_installed:
                try:
                    signal.signal(signal.SIGWINCH, old_handler)
                except (ValueError, OSError):
                    pass
        return None

    def run(self) -> int:
        """Run the TUI loop until the operator exits."""
        try:
            self._startup_health()
            while True:
                try:
                    raw = self._menu()
                except KeyboardInterrupt:
                    self.console.print(Text("\n[!] interrupted — exiting.", style=ALERT))
                    break
                choice = self._resolve_choice(raw or "")
                if choice == "exit":
                    break
                if choice is None:
                    continue
                try:
                    self._dispatch(choice)
                except KeyboardInterrupt:
                    self.console.print(Text("\n[!] operation cancelled.", style=ALERT))
                except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError, HttpError, OrchestratorError) as exc:
                    self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
                except Exception as exc:  # noqa: BLE001 - never crash the TUI
                    self.console.print(Text(f"[!] {type(exc).__name__}: {safe_text(exc, 400)}", style=ALERT))
                if sys.stdin.isatty():
                    self._pause()
                    self.console.clear()
        finally:
            self.orch.close()
        if sys.stdin.isatty():
            self.console.clear()
        self.console.print(Text("JIHĀZ disengaged. Stay within your authorized scope.", style=STEEL))
        return 0

    def _dispatch(self, choice: str) -> None:
        if choice == "tor":
            self._tor_menu()
        elif choice == "graph":
            self._graph()
        elif choice == "search":
            self._search()
        elif choice == "cases":
            self._cases_menu()
        elif choice == "ai":
            self._ai_menu()
        elif choice == "spiderfoot":
            self._spiderfoot()
        elif choice == "external":
            self._external_menu()
        elif choice == "runway":
            self._runway()
        elif choice.startswith("module:"):
            module = self._module_for_key(choice.split(":", 1)[1])
            if module is not None:
                self._run_module(module)

    # -- startup health ---------------------------------------------------------
    def _startup_health(self) -> None:
        stats = self._stats()
        tor_status = self._tor_status()
        try:
            port_open = bool(self.orch.http.tor_port_open())
        except Exception:  # noqa: BLE001
            port_open = False
        engines = self._engines()
        available = [str(item.get("name")) for item in engines if item.get("available")]
        missing = [str(item.get("name")) for item in engines if not item.get("available")]
        counts = stats.get("counts") or {}
        body = Text()
        body.append(f"{__app_name__}  v{__version__}   —   AUTHORIZED USE ONLY\n", style=CRIMSON)
        body.append(f"BASE DIR :: {self.config.base_dir}\n", style=WHITE)
        body.append(
            f"INTEL-DB :: {stats.get('path', '')}  (cases {counts.get('cases', 0)}, "
            f"entities {counts.get('entities', 0)}, runs {counts.get('runs', 0)}, "
            f"FTS5 {'on' if stats.get('fts') else 'off'})\n",
            style=WHITE,
        )
        body.append(f"MODULES  :: {len(self.modules)} loaded", style=WHITE)
        if self.discovery_errors:
            body.append(f"   ({len(self.discovery_errors)} discovery issue(s) listed below)", style="bold yellow")
        body.append("\n", style=WHITE)
        body.append(
            f"TOR      :: {getattr(tor_status, 'detail', '')}   "
            f"SOCKS {self.config.tor_host}:{self.config.tor_port} {'open' if port_open else 'closed'}\n",
            style=WHITE if getattr(tor_status, "verified", False) else ALERT,
        )
        body.append(
            f"AI       :: {'enabled' if self.config.ai.enabled else 'disabled'}  "
            f"{self.config.ai.host}  preferred: {', '.join(self.config.ai.preferred_models[:4]) or '-'}\n",
            style=WHITE,
        )
        body.append(f"ENGINES  :: available: {', '.join(available) or 'none'}\n", style=WHITE)
        if missing:
            body.append(f"           missing: {', '.join(missing)}\n", style=STEEL)
        body.append(
            "Active reconnaissance must be limited to targets you are authorized to investigate.",
            style=ALERT,
        )
        self.console.print(
            Panel(body, title=Text("SYSTEM HEALTH", style=CRIMSON), border_style="#a855f7", box=HEAVY)
        )
        for error in self.discovery_errors:
            self.console.print(Text(f"[!] {safe_text(error, 300)}", style="bold yellow"))
        if stats.get("error"):
            self.console.print(Text(f"[!] intel DB error :: {safe_text(stats['error'], 300)}", style=ALERT))

    # -- actions ----------------------------------------------------------------
    def _runway(self) -> None:
        self._section_title("RUNWAY :: GUIDED PASSIVE SCAN")
        self.console.print(Text("Fill in the information you have; leave fields blank to skip.", style=STEEL))
        seeds = collect_seed_form(lambda prompt: self._ask(prompt))
        seeds = [seed for seed in seeds if seed and seed.strip()]
        if not seeds:
            self.console.print(Text("cancelled: no seeds entered.", style=STEEL))
            return
        self.console.print(Text("SEEDS :: " + ", ".join(safe_text(seed) for seed in seeds), style=WHITE))
        ai_reasoning = False
        if not self.config.ai.enabled:
            self.console.print(Text("[!] AI is disabled in config; final brief and AI reasoning unavailable.", style=ALERT))
        else:
            ai_reasoning = self._confirm(
                "Enable AI reasoning suggestions (each suggestion requires Y approval)?", default=False
            )
        authorized = False
        if self.config.require_scope_confirmation:
            if not confirm_scope(", ".join(seeds)[:200], module="runway", console=self.console):
                self.console.print(Text("Authorization not confirmed — run cancelled.", style=ALERT))
                return
            authorized = True

        def approve(message: str) -> bool:
            answer = self._ask(message + " [y/N]") or ""
            return answer.strip().lower() in {"y", "yes"}

        def progress(message: str) -> None:
            self.console.print(Text(f"  [*] {safe_text(message)}", style=STEEL))

        try:
            outcome = self.orch.run_runway(
                seeds,
                authorized=authorized,
                assume_yes=authorized,
                interaction="tui",
                ai=bool(self.config.ai.enabled),
                ai_reasoning=ai_reasoning,
                approver=approve if ai_reasoning else None,
                progress=progress,
            )
        except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError, OrchestratorError) as exc:
            self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
            return
        case = outcome.get("case") or {}
        self.console.print(
            Text(f"CASE :: {safe_text(case.get('name', ''))}   {safe_text(case.get('path', ''))}", style=WHITE)
        )
        steps = outcome.get("steps") or []
        if steps:
            table = Table(box=SQUARE, border_style=ARTERIAL)
            for column in ("MODULE", "TARGET", "STATUS", "DEPTH", "FINDINGS"):
                table.add_column(column, overflow="fold")
            for step in steps:
                table.add_row(
                    Text(safe_text(step.get("module", ""), 20)),
                    Text(safe_text(step.get("target", ""), 40)),
                    Text(safe_text(step.get("status", ""), 12)),
                    Text(str(step.get("depth", ""))),
                    Text(str(step.get("findings", ""))),
                )
            self.console.print(table)
        for line in outcome.get("skipped") or []:
            self.console.print(Text(f"[!] {safe_text(line, 300)}", style=ALERT))
        for item in outcome.get("ai_suggestions") or []:
            self.console.print(
                Text(
                    f"AI STEP {safe_text(item.get('status', ''))} :: {safe_text(item.get('module', ''))} "
                    f"{safe_text(item.get('target', ''))}",
                    style=STEEL,
                )
            )
        if outcome.get("dossier_path"):
            self.console.print(Text(f"[✓] DOSSIER :: {outcome['dossier_path']}", style=WHITE))
        elif outcome.get("dossier_error"):
            self.console.print(Text(f"[!] DOSSIER NOT WRITTEN :: {safe_text(outcome['dossier_error'], 300)}", style=ALERT))
        if outcome.get("brief") is not None:
            print_ai_outcome(self.console, outcome)

    def _run_module(self, module: Any) -> None:
        self._section_title(f"MODULE :: {getattr(module, 'name', '')} [{getattr(module, 'key', '')}]")
        label = safe_text(getattr(module, "target_label", "TARGET") or "TARGET")
        raw = self._ask(f"{label}")
        if raw is None:
            self.console.print(Text("cancelled.", style=STEEL))
            return
        target = strip_ansi(raw).strip()
        if not target:
            self.console.print(Text("cancelled: empty target.", style=ALERT))
            return
        options: dict[str, str] = {}
        for key, help_text in (getattr(module, "option_help", {}) or {}).items():
            self.console.print(Text(f"  OPTION {key} :: {safe_text(help_text, 200)}", style=STEEL))
            value = self._ask(f"VALUE FOR {key} (blank = default)")
            if value is None:
                self.console.print(Text("cancelled.", style=STEEL))
                return
            value = strip_ansi(value).strip()
            if value:
                options[key] = value
        authorized = False
        if self.config.require_scope_confirmation:
            if not confirm_scope(target, module=str(getattr(module, "key", "")), console=self.console):
                self.console.print(Text("Authorization not confirmed — run cancelled.", style=ALERT))
                return
            authorized = True
        self.console.print(
            Text(f"[*] RUNNING {getattr(module, 'key', '')} on {safe_text(target)} …", style=ALERT)
        )
        try:
            outcome = self.orch.run_module(
                str(getattr(module, "key", "")),
                target,
                options=options or None,
                authorized=authorized,
                assume_yes=authorized,
                interaction="tui",
                ai=True,
                write_report=True,
            )
        except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError, OrchestratorError) as exc:
            self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
            return
        print_run_outcome(self.console, outcome, title="MODULE RUN COMPLETE")

    def _external_menu(self) -> None:
        self._section_title("EXTERNAL ENGINES")
        rows = external.available_tools(versions=False)
        table = Table(box=SQUARE, border_style=ARTERIAL, expand=True)
        for column in ("#", "ENGINE", "STATUS", "TARGET", "DESCRIPTION"):
            table.add_column(column, overflow="fold")
        for index, item in enumerate(rows, 1):
            table.add_row(
                Text(str(index)),
                Text(safe_text(item.get("name", ""))),
                Text("AVAILABLE" if item.get("available") else "MISSING", style=WHITE if item.get("available") else ALERT),
                Text(safe_text(item.get("target_label", ""))),
                Text(safe_text(item.get("description", ""), 160)),
            )
        self.console.print(table)
        pick = self._ask("SELECT ENGINE (name or #, blank to cancel)")
        if pick is None or not pick.strip():
            self.console.print(Text("cancelled.", style=STEEL))
            return
        text = strip_ansi(pick).strip().lower().replace("_", "-")
        selected = ""
        if text.isdigit() and 1 <= int(text) <= len(rows):
            selected = str(rows[int(text) - 1]["name"])
        else:
            try:
                selected = external.resolve_tool(text)
            except ValueError as exc:
                self.console.print(Text(f"[!] {safe_text(exc, 300)}", style=ALERT))
                return
        item = next((row for row in rows if row["name"] == selected), None)
        if item is None or not item.get("available"):
            self.console.print(
                Text(
                    f"[!] {selected} is not installed. Nothing was installed automatically; see 'osint tools' for paths.",
                    style=ALERT,
                )
            )
            if selected == "spiderfoot":
                info = external.spiderfoot_install()
                self.console.print(Text(f"    expected SpiderFoot at {info['dir']} (or set JIHAZ_SPIDERFOOT_DIR)", style=STEEL))
            return
        raw = self._ask(str(item.get("target_label", "TARGET")))
        if raw is None:
            self.console.print(Text("cancelled.", style=STEEL))
            return
        try:
            normalized = external.validate_target(selected, strip_ansi(raw).strip())
        except ValueError as exc:
            self.console.print(Text(f"[!] {safe_text(exc, 300)}", style=ALERT))
            return
        options: dict[str, str] = {}
        if selected == "bbot":
            preset_prompt = f"BBOT PRESET (blank = subdomain-enum; choices: {', '.join(external.BBOT_PRESETS)})"
            preset_raw = self._ask(preset_prompt)
            if preset_raw is None:
                self.console.print(Text("cancelled.", style=STEEL))
                return
            preset = strip_ansi(preset_raw).strip().lower()
            if preset:
                if preset not in external.BBOT_PRESETS:
                    self.console.print(Text(f"[!] invalid bbot preset {safe_text(preset)}", style=ALERT))
                    return
                options["preset"] = preset
        authorized = False
        if self.config.require_scope_confirmation:
            if not confirm_scope(normalized, module=selected, console=self.console):
                self.console.print(Text("Authorization not confirmed — run cancelled.", style=ALERT))
                return
            authorized = True
        self.console.print(
            Text(
                f"[*] RUNNING {selected} on {safe_text(normalized)} … "
                "(output streams below; log saved in the case dir)",
                style=ALERT,
            )
        )
        try:
            outcome = self.orch.run_external(
                selected,
                normalized,
                options=options or None,
                authorized=authorized,
                assume_yes=authorized,
                interaction="tui",
                write_report=True,
                echo=True,
                open_browser=True,
            )
        except (ScopeNotConfirmed, PathSafetyError, TorUnavailable, ValueError, OrchestratorError) as exc:
            self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
            return
        print_run_outcome(self.console, outcome, title="EXTERNAL ENGINE COMPLETE")

    def _tor_menu(self) -> None:
        self._section_title("TOR ROUTING")
        while True:
            status = self._tor_status()
            try:
                port_open = bool(self.orch.http.tor_port_open())
            except Exception:  # noqa: BLE001
                port_open = False
            self.console.print(
                Text(f"ROUTING :: {getattr(status, 'detail', '')}", style=WHITE if getattr(status, "verified", False) else ALERT)
            )
            self.console.print(
                Text(
                    f"PROXY   :: {self.config.tor_host}:{self.config.tor_port} "
                    f"({'listening' if port_open else 'closed'})   "
                    f"CONFIG tor_enabled={'true' if self.config.tor_enabled else 'false'}   "
                    f"allow_sudo_tor_start={'true' if self.config.allow_sudo_tor_start else 'false'}",
                    style=STEEL,
                )
            )
            self.console.print(
                Text("[1] VERIFY & ENGAGE TOR   [2] DISABLE TOR ROUTING   [3] REFRESH   [0] BACK", style=STEEL)
            )
            selection = self._ask("TOR ACTION", default="0")
            if selection is None:
                return
            selection = strip_ansi(selection).strip().lower()
            if selection in {"", "0", "b", "back"}:
                return
            if selection == "1":
                self.config.tor_enabled = True
                self.console.print(Text("[*] verifying Tor via the SOCKS proxy (check.torproject.org) …", style=ALERT))
                try:
                    ok = self.orch.start_tor()
                except (TorUnavailable, HttpError, OrchestratorError) as exc:
                    # Stay safe and honest: routing remains flagged enabled but unverified, so
                    # later runs retry verification and refuse instead of silently using clearnet.
                    try:
                        self.orch.http.set_tor(True, verified=False, exit_ip="")
                    except Exception:  # noqa: BLE001
                        pass
                    self.config.tor_enabled = True
                    self.console.print(Text(f"[!] TOR NOT VERIFIED :: {safe_text(exc, 400)}", style=ALERT))
                    self.console.print(
                        Text(
                            "Routing is ENABLED but UNVERIFIED — runs will retry verification and refuse "
                            "rather than leak; choose [2] to disable routing explicitly.",
                            style=ALERT,
                        )
                    )
                else:
                    fresh = self._tor_status()
                    if ok and getattr(fresh, "verified", False):
                        self.console.print(
                            Text(f"[✓] TOR VERIFIED :: exit {safe_text(getattr(fresh, 'exit_ip', '') or 'unknown')}", style=WHITE)
                        )
                    else:
                        self.console.print(Text("[!] TOR NOT VERIFIED — routing was not engaged.", style=ALERT))
                continue
            if selection == "2":
                self.orch.stop_tor()
                self.console.print(
                    Text("[✓] TOR ROUTING DISABLED for this session (the Tor daemon was left running).", style=WHITE)
                )
                continue
            if selection == "3":
                continue
            self.console.print(Text("unknown selection", style=STEEL))

    def _spiderfoot(self) -> None:
        self._section_title("SPIDERFOOT")
        self.console.print(Text("[*] checking local SpiderFoot installation and port 5001 …", style=ALERT))
        try:
            info = external.launch_spiderfoot(
                http=self.orch.http,
                config=self.config,
                console=self.console,
                open_browser=True,
            )
        except (TorUnavailable, external.ExternalToolError, ValueError) as exc:
            self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
            return
        status = str(info.get("status", "failed"))
        if status in {"running", "already_running", "starting"}:
            self.console.print(Text(f"[✓] {safe_text(info.get('message', ''), 500)}", style=WHITE))
        else:
            self.console.print(
                Text(f"[!] {safe_text(info.get('error') or 'SpiderFoot failed to start', 400)}", style=ALERT)
            )
        if info.get("log_path"):
            self.console.print(Text(f"LOG :: {info['log_path']}", style=STEEL))

    # -- graph / search ---------------------------------------------------------
    @staticmethod
    def _open_path(path: Path, *, local_file: bool = True) -> bool:
        # Without a desktop session webbrowser could spawn a blocking text browser; skip it.
        if sys.platform.startswith("linux") and not (
            os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
        ):
            return False
        try:
            uri = path.resolve().as_uri() if local_file else str(path)
            return bool(webbrowser.open(str(uri)))
        except Exception:  # noqa: BLE001
            return False

    def _graph(self) -> None:
        self._section_title("TACTICAL NEXUS")
        try:
            path = self.orch.build_graph()
        except OrchestratorError as exc:
            self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
            return
        if path is None:
            self.console.print(Text("NO ENTITIES LOGGED YET — RUN AN OPERATION FIRST.", style=STEEL))
            return
        opened = self._open_path(path)
        if opened:
            self.console.print(Text(f"[✓] TACTICAL NEXUS LAUNCHED :: {path}", style=WHITE))
        else:
            self.console.print(
                Text(f"[✓] TACTICAL NEXUS WRITTEN :: {path} (open it in your browser)", style=WHITE)
            )

    def _search(self) -> None:
        self._section_title("INTEL-DB SEARCH")
        query = self._ask("QUERY INTEL-DB (blank = latest 25)")
        if query is None:
            return
        text = strip_ansi(query).strip()
        try:
            rows = self.orch.search(text, limit=25)
        except Exception as exc:  # noqa: BLE001
            self.console.print(Text(f"[!] search failed: {safe_text(exc, 300)}", style=ALERT))
            return
        if not rows:
            self.console.print(Text("NO MATCHING ENTITIES.", style=STEEL))
            return
        table = Table(box=SQUARE, border_style="#a855f7", expand=True)
        for column in ("TIMESTAMP", "TYPE", "ENTITY", "SOURCE", "OPERATION"):
            table.add_column(column, overflow="fold")
        for row in rows:
            table.add_row(
                Text(safe_text(row.get("ts", ""), 30)),
                Text(safe_text(row.get("etype", ""), 20)),
                Text(safe_text(row.get("val", ""), 80)),
                Text(safe_text(row.get("src", ""), 30)),
                Text(safe_text(row.get("case_name", ""), 50)),
            )
        self.console.print(table)

    # -- cases ------------------------------------------------------------------
    @staticmethod
    def _dossier_for(case_path: Path) -> Path | None:
        for name in ("DOSSIER.html", "dossier.html", "index.html"):
            try:
                candidate = safe_join(case_path, name)
            except PathSafetyError:
                continue
            if candidate.is_file():
                return candidate
        try:
            htmls = [p for p in case_path.iterdir() if p.is_file() and p.suffix.lower() == ".html"]
        except OSError:
            htmls = []
        if htmls:
            try:
                htmls.sort(key=lambda item: item.stat().st_mtime, reverse=True)
            except OSError:
                pass
            return htmls[0]
        return None

    def _case_table(self, cases: list[dict[str, Any]]) -> Table:
        table = Table(box=SQUARE, border_style="#a855f7", expand=True)
        for column in ("#", "CASE", "MODULE", "TARGET", "ENT.", "CREATED", "STATUS"):
            table.add_column(column, overflow="fold")
        for index, case in enumerate(cases, 1):
            table.add_row(
                Text(str(index), style=CRIMSON),
                Text(safe_text(case.get("name", ""), 60), style=WHITE),
                Text(safe_text(case.get("module", ""), 20)),
                Text(safe_text(case.get("target", ""), 40)),
                Text(str(case.get("entity_count", 0))),
                Text(safe_text(case.get("created_at", ""), 30)),
                Text(safe_text(case.get("status", ""), 12)),
            )
        return table

    def _cases_menu(self) -> None:
        self._section_title("CASES / DOSSIERS")
        try:
            cases = self.orch.list_cases(30)
        except Exception as exc:  # noqa: BLE001
            self.console.print(Text(f"[!] failed to list cases: {safe_text(exc, 300)}", style=ALERT))
            return
        if not cases:
            self.console.print(Text(f"NO SAVED CASES IN {self.config.base_dir}", style=STEEL))
            return
        self.console.print(self._case_table(cases))
        selection = self._ask("CASE ACTION [# open | e# export | d# delete | WIPE (purge all) | 0 back]")
        if selection is None:
            return
        text = strip_ansi(selection).strip()
        if not text or text == "0":
            return
        if text.upper() == "WIPE":
            confirm = self._ask("Type WIPE to delete ALL cases and all intel-DB records")
            if confirm is None or confirm.strip().upper() != "WIPE":
                self.console.print(Text("WIPE cancelled — nothing was deleted.", style=STEEL))
                return
            try:
                removed = self.orch.wipe_all()
            except Exception as exc:  # noqa: BLE001
                self.console.print(Text(f"[!] wipe failed: {safe_text(exc, 300)}", style=ALERT))
                return
            self.console.print(
                Text(f"[✓] PURGED {removed} CASE DIRECTORIES AND ALL INTEL-DB RECORDS.", style=WHITE)
            )
            return
        action = "open"
        index_text = text
        lowered = text.lower()
        if lowered.startswith("d"):
            action = "delete"
            index_text = lowered[1:].strip()
        elif lowered.startswith("e"):
            action = "export"
            index_text = lowered[1:].strip()
        if not index_text.isdigit() or not (1 <= int(index_text) <= len(cases)):
            self.console.print(Text("invalid selection — enter a number, e#, d# or WIPE.", style=STEEL))
            return
        row = cases[int(index_text) - 1]
        name = str(row.get("name", ""))
        case = self.orch.manager.open(name)
        if case is None:
            self.console.print(Text(f"case not found: {safe_text(name)}", style=ALERT))
            return
        if action == "delete":
            if not self._confirm(f"DELETE case {name}? This removes its directory and DB records.", default=False):
                self.console.print(Text("cancelled — the case was not deleted.", style=STEEL))
                return
            try:
                removed = self.orch.delete_case(name)
            except (PathSafetyError, ValueError) as exc:
                self.console.print(Text(f"[!] {safe_text(exc, 300)}", style=ALERT))
                return
            if removed:
                self.console.print(Text(f"[✓] DELETED CASE & DB ENTRIES :: {safe_text(name)}", style=WHITE))
            else:
                self.console.print(Text(f"case not found: {safe_text(name)}", style=STEEL))
            return
        if action == "export":
            try:
                exported = self.orch.export_case(name, None)
            except (PathSafetyError, ValueError, OrchestratorError) as exc:
                self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
                return
            except Exception as exc:  # noqa: BLE001
                self.console.print(Text(f"[!] export failed: {type(exc).__name__}: {safe_text(exc, 300)}", style=ALERT))
                return
            table = Table(box=SQUARE, border_style=ARTERIAL, expand=True, title="EXPORT")
            table.add_column("FORMAT")
            table.add_column("PATH", overflow="fold")
            for fmt, path in exported.items():
                table.add_row(Text(safe_text(fmt)), Text(safe_text(path)))
            self.console.print(table)
            return
        dossier = self._dossier_for(case.path)
        if dossier is None:
            self.console.print(
                Text(
                    f"NO DOSSIER FOUND IN {case.path} — run a module on this case or export it with 'e{int(index_text)}'.",
                    style=STEEL,
                )
            )
            return
        opened = self._open_path(dossier)
        if opened:
            self.console.print(Text(f"[✓] OPENED DOSSIER :: {dossier}", style=WHITE))
        else:
            self.console.print(
                Text(f"[✓] DOSSIER READY :: {dossier} (open it in your browser)", style=WHITE)
            )

    # -- AI brief ---------------------------------------------------------------
    def _ai_menu(self) -> None:
        self._section_title("AI INTELLIGENCE BRIEF (LOCAL OLLAMA)")
        try:
            cases = self.orch.list_cases(20)
        except Exception as exc:  # noqa: BLE001
            self.console.print(Text(f"[!] failed to list cases: {safe_text(exc, 300)}", style=ALERT))
            return
        if not cases:
            self.console.print(Text(f"NO CASES FOUND IN {self.config.base_dir}", style=STEEL))
            return
        self.console.print(self._case_table(cases))
        pick = self._ask("SELECT CASE # TO SYNTHESIZE (default 1)", default="1")
        if pick is None:
            return
        pick_text = strip_ansi(pick).strip()
        index = int(pick_text) - 1 if pick_text.isdigit() and 1 <= int(pick_text) <= len(cases) else 0
        name = str(cases[index].get("name", ""))
        model_raw = self._ask("MODEL (blank = auto)")
        if model_raw is None:
            self.console.print(Text("cancelled.", style=STEEL))
            return
        model = strip_ansi(model_raw).strip()
        self.console.print(
            Text(f"[*] SYNTHESIZING {safe_text(name)} WITH LOCAL OLLAMA (model-generated; verify before use) …", style=ALERT)
        )

        def _progress(message: str) -> None:
            try:
                self.console.print(Text("  " + safe_text(message, 200), style=STEEL))
            except Exception:  # noqa: BLE001
                pass

        try:
            outcome = self.orch.run_ai(name, requested_model=model or None, progress=_progress)
        except (PathSafetyError, ValueError, OrchestratorError) as exc:
            self.console.print(Text(f"[!] {safe_text(exc, 400)}", style=ALERT))
            return
        print_ai_outcome(self.console, outcome)


def run_tui(config: Config | str | Path | None = None, *, console: Console | None = None) -> int:
    """Launch the interactive TUI (or the line-based fallback without a TTY)."""
    if config is None:
        cfg = load_config()
    elif isinstance(config, (str, Path)):
        cfg = load_config(config)
    else:
        cfg = config
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        app = JihazTUI(cfg, console=console)
    except Exception as exc:  # noqa: BLE001
        target = console or Console()
        target.print(Text(f"[!] failed to start JIHĀZ: {type(exc).__name__}: {safe_text(exc, 300)}", style=ALERT))
        return 1
    return app.run()


__all__ = ["JihazTUI", "run_tui", "ACTIONS"]
