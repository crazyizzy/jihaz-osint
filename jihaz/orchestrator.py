"""High-level orchestration: scope gate → case → module → persist → report → AI.

The :class:`Orchestrator` is the single entry point shared by the CLI and the
TUI. It owns the DB, case manager and HTTP client, never lets a module failure
crash the application, and keeps authorization decisions explicit.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import external
from .case import Case, CaseManager
from .config import DEFAULT_BASE_DIR, Config
from .db import IntelDB
from .net import HttpClient, TorUnavailable
from .scope import ScopeNotConfirmed, require_scope
from .util import PathSafetyError, utc_iso

INTERACTIVE_KINDS = {"tui", "interactive"}


def _effective_db_path(config: Config) -> Path:
    """Resolve the intel DB path, keeping it inside base_dir for base_dir-only overrides.

    ``Config.__post_init__`` fixes ``db_path`` from the default base dir before environment/TOML
    overrides are applied, so overriding only ``base_dir`` (``JIHAZ_BASE_DIR`` or config.toml)
    can leave ``db_path`` pointing at ``~/osint_cases/intel.db``. When that default is still in
    place while ``base_dir`` differs, prefer ``base_dir/intel.db``. An explicitly configured
    non-default ``db_path`` is always honoured.
    """
    base_dir = Path(config.base_dir)
    default_base = Path(DEFAULT_BASE_DIR)
    if config.db_path is None:
        return base_dir / "intel.db"
    db_path = Path(config.db_path)
    if db_path == default_base / "intel.db" and base_dir != default_base:
        return base_dir / "intel.db"
    return db_path


class OrchestratorError(RuntimeError):
    """Raised for orchestration/environment failures outside module runs."""


class Orchestrator:
    """Coordinates OSINT modules, external engines, persistence and reports."""

    def __init__(
        self,
        config: Config,
        *,
        http: Any = None,
        db: IntelDB | None = None,
        manager: CaseManager | None = None,
        console: Any = None,
    ) -> None:
        self.config = config
        self.console = console
        self.http = http if http is not None else HttpClient(config)
        self.db = db if db is not None else IntelDB(_effective_db_path(config))
        self.manager = manager if manager is not None else CaseManager(config, self.db)
        self._closed = False

    # -- module resolution ------------------------------------------------------
    def _resolve_module(self, module_key: str) -> Any:
        """Resolve a module from the auto-discovered registry."""
        from .modules import discover_modules, discovery_errors

        modules = discover_modules()
        key = str(module_key or "").strip()
        module = modules.get(key)
        if module is None:
            module = modules.get(key.lower())
        if module is None:
            available = ", ".join(sorted(modules)) or "none"
            errors = discovery_errors()
            extra = f"; discovery errors: {'; '.join(errors)}" if errors else ""
            raise ValueError(f"unknown module {module_key!r}; available: {available}{extra}")
        return module

    # -- scope / Tor helpers ----------------------------------------------------
    def _gate(
        self,
        module_key: str,
        target: str,
        *,
        authorized: bool,
        assume_yes: bool,
        interaction: str,
    ) -> bool:
        """Enforce the authorization gate (raises ScopeNotConfirmed on refusal).

        Returns True when the operator/caller confirmed authorization for this
        run (including an accepted interactive prompt), False when only the
        configuration's scope requirement was disabled.
        """
        if authorized or assume_yes:
            return True
        if not self.config.require_scope_confirmation:
            return False
        if interaction in INTERACTIVE_KINDS:
            require_scope(target, module=module_key, console=self.console, assume_yes=False, require=True)
            return True
        if interaction == "cli":
            # Plain TTY CLI may confirm interactively (scope.confirm_scope falls
            # back to input()); non-TTY stdin is refused without prompting.
            require_scope(target, module=module_key, console=None, assume_yes=False, require=True)
            return True
        # Non-interactive callers (e.g. --json) must never be prompted: refuse.
        raise ScopeNotConfirmed(
            f"authorization not confirmed for {target!r}; rerun with --authorized (or configure "
            "require_scope_confirmation=false) after confirming scope."
        )

    def _scope_note(self, *, authorized: bool, assume_yes: bool, interaction: str) -> str:
        stamp = utc_iso()
        label = interaction if interaction in {"cli", "tui"} else "cli"
        if authorized:
            return f"authorization confirmed by operator ({label}) at {stamp}"
        if assume_yes:
            return f"authorization confirmed by caller ({label}) at {stamp}"
        if not self.config.require_scope_confirmation:
            return f"scope confirmation disabled by configuration ({label}) at {stamp}"
        return f"authorization confirmed interactively ({label}) at {stamp}"

    def ensure_tor(self) -> bool:
        """Verify Tor when the HTTP client has Tor routing enabled.

        Raises :class:`TorUnavailable` when Tor cannot be verified; there is no
        clearnet fallback. Returns the verification state.
        """
        if not getattr(self.http, "tor_enabled", False):
            return False
        if getattr(self.http, "tor_verified", False):
            return True
        starter = getattr(self.http, "start_tor", None)
        if starter is None:
            return False
        starter()
        return bool(getattr(self.http, "tor_verified", False))

    def tor_status(self) -> Any:
        """Current Tor state as reported by the HTTP client (never faked)."""
        return self.http.tor_status

    def start_tor(self) -> bool:
        """Verify and engage Tor routing; raises TorUnavailable on failure."""
        ok = bool(self.http.start_tor())
        if ok:
            self.config.tor_enabled = True
        return ok

    def stop_tor(self) -> None:
        """Disable Tor routing for this session (the daemon is left running)."""
        stopper = getattr(self.http, "stop_tor", None)
        if stopper is not None:
            stopper()
        self.config.tor_enabled = False

    # -- case / DB helpers ------------------------------------------------------
    def _case_info(self, case: Case, status: str | None = None) -> dict[str, Any]:
        if status is None:
            row = self.db.get_case(case.name) or {}
            status = str(row.get("status", "")) or "open"
        return {
            "name": case.name,
            "path": str(case.path),
            "module": case.module,
            "target": case.target,
            "authorized": bool(case.authorized),
            "scope_note": case.scope_note,
            "created_at": case.created_at,
            "status": status,
        }

    def list_cases(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return cases newest first (falls back to legacy case directories)."""
        return self.manager.list_cases(limit)

    def case_bundle(self, case_name: str) -> dict[str, Any] | None:
        """Bundle of case + entities + runs; None when the case does not exist.

        Raises PathSafetyError for unsafe names.
        """
        path = self.manager.case_path(case_name)
        bundle = self.db.case_bundle(case_name)
        if bundle is not None:
            bundle = dict(bundle)
            case_dict = dict(bundle.get("case") or {})
            case_dict["path"] = str(path)
            bundle["case"] = case_dict
            return bundle
        case = self.manager.open(case_name)
        if case is None:
            return None
        return {
            "case": {
                "name": case.name,
                "path": str(case.path),
                "created_at": case.created_at,
                "module": case.module,
                "target": case.target,
                "authorized": int(bool(case.authorized)),
                "scope_note": case.scope_note,
                "status": "legacy",
            },
            "entities": self.db.entities_for_case(case_name),
            "runs": self.db.runs_for_case(case_name),
            "exported_at": utc_iso(),
        }

    def delete_case(self, case_name: str) -> bool:
        """Delete one case directory + DB rows; returns False when it did not exist."""
        path = self.manager.case_path(case_name)
        existed = bool(self.db.get_case(case_name)) or path.is_dir() or path.is_symlink()
        self.manager.delete(case_name)
        return existed

    def wipe_all(self) -> int:
        """Delete ALL case directories and wipe the intel DB."""
        return self.manager.wipe_all()

    def search(self, query: str = "", case: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Search stored entities (FTS5 when available)."""
        return self.db.query_entities(query, case=case, limit=limit)

    def stats(self) -> dict[str, Any]:
        """Database statistics for the CLI/TUI."""
        return self.db.stats()

    # -- persistence / reporting ------------------------------------------------
    def _case_entities(self, case_name: str) -> list[dict[str, Any]]:
        try:
            return self.db.entities_for_case(case_name, limit=5000)
        except Exception:  # noqa: BLE001
            return []

    def _case_runs(self, case_name: str) -> list[dict[str, Any]]:
        try:
            return self.db.runs_for_case(case_name, limit=200)
        except Exception:  # noqa: BLE001
            return []

    def _write_dossier(
        self,
        case: Any,
        results: list[Any],
        entities: list[dict[str, Any]],
        runs: list[dict[str, Any]],
        *,
        ai_brief: Any = None,
        ai_model: str = "",
    ) -> tuple[Path | None, str]:
        """Call report.write_dossier; never raises (returns path/None + error text)."""
        try:
            from .report import write_dossier
        except Exception as exc:  # noqa: BLE001
            return None, f"report module unavailable: {type(exc).__name__}: {exc}"
        kwargs: dict[str, Any] = {}
        if ai_brief is not None:
            kwargs["ai_brief"] = ai_brief
            kwargs["ai_model"] = ai_model
        try:
            case_payload: Any = case
            if not isinstance(case, dict) and hasattr(case, "name"):
                row = self.db.get_case(str(case.name))
                if row:
                    case_payload = self._case_info(case, str(row.get("status") or "open"))
            return Path(write_dossier(case_payload, results, entities, runs, **kwargs)), ""
        except Exception as exc:  # noqa: BLE001
            return None, f"failed to write dossier: {type(exc).__name__}: {exc}"

    def _synthesize(
        self,
        entities: list[dict[str, Any]],
        results: list[Any],
        *,
        requested_model: str | None = None,
        extra_documents: Any = None,
        progress: Any = None,
    ) -> tuple[Any, str]:
        """Run ai.synthesize; returns (brief|None, error_text)."""
        if not getattr(self.config.ai, "enabled", True):
            message = "AI synthesis is disabled in configuration (ai.enabled=false)."
            try:
                from .ai import AIBrief

                return AIBrief(text="", error=message, ok=False), ""
            except Exception:  # noqa: BLE001
                return None, message
        try:
            from .ai import synthesize
        except Exception as exc:  # noqa: BLE001
            return None, f"AI module unavailable: {type(exc).__name__}: {exc}"
        try:
            brief = synthesize(
                entities,
                results,
                config=self.config,
                requested_model=requested_model,
                extra_documents=extra_documents,
                progress=progress,
            )
            return brief, ""
        except Exception as exc:  # noqa: BLE001 - synthesize should not raise, but never crash callers
            message = f"AI synthesis failed: {type(exc).__name__}: {exc}"
            try:
                from .ai import AIBrief

                return AIBrief(text="", error=message, ok=False), ""
            except Exception:  # noqa: BLE001
                return None, message

    def _persist_and_report(
        self,
        case: Case,
        result: Any,
        *,
        started: str,
        finished: str,
        write_report: bool,
        ai: bool = False,
        requested_model: str | None = None,
        extra_documents: Any = None,
        progress: Any = None,
    ) -> dict[str, Any]:
        """Persist findings/run, set case status, write dossier and optionally synthesize."""
        inserted = 0
        try:
            inserted = int(self.db.add_entities(case.name, list(result.findings or [])))
        except Exception as exc:  # noqa: BLE001
            result.error(f"failed to persist findings: {type(exc).__name__}: {exc}")
        error_text = "\n".join(str(item) for item in (result.errors or []))[:2000]
        try:
            self.db.add_run(
                case.name,
                result.key or case.module,
                result.target or case.target,
                status=result.status,
                started_at=started,
                finished_at=finished,
                error=error_text,
                result_json=result.to_dict(),
            )
        except Exception as exc:  # noqa: BLE001
            result.error(f"failed to persist run record: {type(exc).__name__}: {exc}")
        case_status = result.status if result.status in {"ok", "partial", "failed", "skipped"} else "done"
        try:
            self.db.set_case_status(case.name, case_status)
        except Exception:  # noqa: BLE001
            pass
        entities = self._case_entities(case.name)
        runs = self._case_runs(case.name)

        dossier_path: Path | None = None
        dossier_error = ""
        if write_report:
            dossier_path, dossier_error = self._write_dossier(case, [result], entities, runs)

        brief: Any = None
        ai_error = ""
        if ai:
            brief, ai_error = self._synthesize(
                entities,
                [result],
                requested_model=requested_model,
                extra_documents=extra_documents,
                progress=progress,
            )
            if (
                write_report
                and brief is not None
                and (getattr(brief, "ok", False) or getattr(brief, "text", ""))
            ):
                path, error = self._write_dossier(
                    case,
                    [result],
                    entities,
                    runs,
                    ai_brief=brief,
                    ai_model=str(getattr(brief, "model", "") or ""),
                )
                if path is not None:
                    dossier_path = path
                    dossier_error = ""
                elif error:
                    dossier_error = error
        return {
            "case": self._case_info(case, case_status),
            "result": result,
            "entities": entities,
            "runs": runs,
            "dossier_path": str(dossier_path) if dossier_path is not None else None,
            "inserted": inserted,
            "brief": brief,
            "ai_error": ai_error,
            "dossier_error": dossier_error,
        }

    # -- module execution -------------------------------------------------------
    def run_module(
        self,
        module_key: str,
        target: str,
        *,
        options: dict[str, Any] | None = None,
        authorized: bool = False,
        assume_yes: bool = False,
        interaction: str = "cli",
        ai: bool = False,
        requested_model: str | None = None,
        write_report: bool = True,
        extra_documents: Any = None,
        case_name: str | None = None,
        scope_note: str | None = None,
        progress: Any = None,
    ) -> dict[str, Any]:
        """Resolve, authorize, run, persist and report one OSINT module.

        ``authorized=True`` means the operator already confirmed authorization
        (CLI ``--authorized`` or the TUI's scope prompt) and is recorded in the
        case. Raises ScopeNotConfirmed, PathSafetyError, TorUnavailable or
        ValueError for pre-run refusals; module errors never escape.
        """
        from .modules.base import ModuleContext, ModuleResult

        module = self._resolve_module(module_key)
        resolved_key = str(getattr(module, "key", "") or module_key)
        target_text = "" if target is None else str(target)
        if getattr(module, "needs_target", True) and not target_text.strip():
            raise ValueError(f"module {resolved_key!r} requires a target")
        options_dict = dict(options or {})
        confirmed = self._gate(
            resolved_key, target_text, authorized=authorized, assume_yes=assume_yes, interaction=interaction
        )
        self.ensure_tor()
        note = scope_note if scope_note is not None else self._scope_note(
            authorized=authorized, assume_yes=assume_yes, interaction=interaction
        )
        case = self.manager.create(
            resolved_key,
            target_text,
            authorized=bool(authorized or confirmed),
            scope_note=note,
            case_name=case_name,
        )
        started = utc_iso()
        ctx = ModuleContext(
            http=self.http,
            config=self.config,
            console=self.console,
            case=case,
            interactive=interaction in INTERACTIVE_KINDS,
        )
        try:
            result = module.timed_run(ctx, target_text, options_dict)
        except Exception as exc:  # noqa: BLE001 - never let a module crash the app
            result = module.result(target_text)
            result.fail(f"{type(exc).__name__}: {exc}")
        if not isinstance(result, ModuleResult):
            fallback = module.result(target_text)
            fallback.fail(f"module returned {type(result).__name__}, expected ModuleResult")
            result = fallback
        finished = utc_iso()
        return self._persist_and_report(
            case,
            result,
            started=started,
            finished=finished,
            write_report=write_report,
            ai=ai,
            requested_model=requested_model,
            extra_documents=extra_documents,
            progress=progress,
        )

    # -- external engines -------------------------------------------------------
    def run_external(
        self,
        tool_key: str,
        target: str,
        *,
        options: dict[str, Any] | None = None,
        authorized: bool = False,
        assume_yes: bool = False,
        interaction: str = "cli",
        write_report: bool = True,
        echo: bool = False,
        case_name: str | None = None,
        open_browser: bool = False,
        scope_note: str | None = None,
    ) -> dict[str, Any]:
        """Run an external engine (maigret/holehe/bbot/IG-detective/SpiderFoot)."""
        key = external.resolve_tool(tool_key)
        normalized = external.validate_target(key, target)
        external.preflight_tool(key, http=self.http, options=options)
        confirmed = self._gate(
            key, normalized, authorized=authorized, assume_yes=assume_yes, interaction=interaction
        )
        self.ensure_tor()
        note = scope_note if scope_note is not None else self._scope_note(
            authorized=authorized, assume_yes=assume_yes, interaction=interaction
        )
        case = self.manager.create(
            key,
            normalized,
            authorized=bool(authorized or confirmed),
            scope_note=note,
            case_name=case_name,
        )
        started = utc_iso()
        try:
            ext = external.run_external_tool(
                case,
                key,
                normalized,
                http=self.http,
                config=self.config,
                console=self.console,
                echo=echo,
                options=options,
                open_browser=open_browser,
            )
        except (TorUnavailable, external.ExternalToolError) as exc:
            ext = external.ExternalResult(tool=key, target=normalized, status="failed", errors=[str(exc)])
        except Exception as exc:  # noqa: BLE001 - external failures never crash the app
            ext = external.ExternalResult(
                tool=key,
                target=normalized,
                status="failed",
                errors=[f"{type(exc).__name__}: {exc}"],
            )
        finished = utc_iso()
        result = self._external_to_module_result(key, normalized, ext)
        outcome = self._persist_and_report(case, result, started=started, finished=finished, write_report=write_report)
        outcome["external"] = ext
        return outcome

    def _external_to_module_result(self, key: str, target: str, ext: external.ExternalResult) -> Any:
        from .modules.base import ModuleResult

        label = external.ENGINES[key]["label"]
        result = ModuleResult(key=key, title=f"{label}: {target}", target=target)
        result.status = ext.status if ext.status in {"ok", "partial", "failed", "skipped"} else "ok"
        result.findings = list(ext.findings or [])
        result.errors = list(ext.errors or [])
        for name, items in (ext.sections or {}).items():
            result.add_section(name, items)
        result.raw = {
            "tool": key,
            "exit_code": ext.exit_code,
            "command": ext.command,
            "log_path": ext.log_path,
            "artifacts": list(ext.artifacts),
            **dict(ext.raw or {}),
        }
        return result

    # -- export / graph / AI ----------------------------------------------------
    def export_case(self, case_name: str, formats: Any = None) -> dict[str, Path]:
        """Export one case via report.export_case into its directory."""
        self.manager.case_path(case_name)  # validate the name (PathSafetyError)
        case = self.manager.open(case_name)
        if case is None:
            raise ValueError(f"case not found: {case_name}")
        allowed = ("json", "md", "csv", "stix")
        if formats is None:
            selected = list(allowed)
        else:
            if isinstance(formats, str):
                formats = [part.strip() for part in formats.split(",")]
            selected = []
            for item in formats:
                key = str(item).strip().lower()
                if not key:
                    continue
                if key not in allowed:
                    raise ValueError(
                        f"unsupported export format: {item!r} (choose from {', '.join(allowed)})"
                    )
                if key not in selected:
                    selected.append(key)
            if not selected:
                selected = list(allowed)
        case.path.mkdir(parents=True, exist_ok=True)
        entities = self.db.entities_for_case(case.name)
        runs = self.db.runs_for_case(case.name)
        try:
            from .report import export_case as report_export
        except Exception as exc:  # noqa: BLE001
            raise OrchestratorError(f"report module unavailable: {type(exc).__name__}: {exc}") from exc
        exported = report_export(case, entities, runs, case.path, formats=tuple(selected))
        return {str(key): Path(value) for key, value in exported.items()}

    def build_graph(self) -> Path | None:
        """Build the interactive graph page; None when there are no entities."""
        entities = self.db.query_entities("", limit=5000)
        if not entities:
            return None
        cases = self.db.list_cases(limit=500)
        try:
            from .report import write_graph
        except Exception as exc:  # noqa: BLE001
            raise OrchestratorError(f"report module unavailable: {type(exc).__name__}: {exc}") from exc
        try:
            path = write_graph(self.config.base_dir, entities, cases)
        except Exception as exc:  # noqa: BLE001
            raise OrchestratorError(f"failed to write graph: {type(exc).__name__}: {exc}") from exc
        return Path(path)

    def _results_from_runs(self, runs: list[dict[str, Any]]) -> list[Any]:
        """Decode stored run results (chronological) for report/AI consumption."""
        results: list[Any] = []
        for row in reversed(runs):
            raw = row.get("result_json") or ""
            if not raw:
                continue
            try:
                data = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if isinstance(data, dict) and data:
                results.append(data)
        return results

    def run_ai(
        self,
        case_name: str,
        requested_model: str | None = None,
        *,
        progress: Any = None,
        write_report: bool = True,
    ) -> dict[str, Any]:
        """Synthesize an AI brief for a stored case and rewrite its dossier."""
        self.manager.case_path(case_name)  # validate the name (PathSafetyError)
        case = self.manager.open(case_name)
        if case is None:
            raise ValueError(f"case not found: {case_name}")
        entities = self._case_entities(case_name)
        runs = self._case_runs(case_name)
        results = self._results_from_runs(runs)
        if not entities and not results and not runs:
            raise ValueError(f"case {case_name!r} has no stored intel to synthesize (run a module first)")
        brief, ai_error = self._synthesize(
            entities,
            results,
            requested_model=requested_model,
            progress=progress,
        )
        dossier_path: Path | None = None
        dossier_error = ""
        if brief is not None and write_report:
            if getattr(brief, "ok", False) and getattr(brief, "text", ""):
                dossier_path, dossier_error = self._write_dossier(
                    case,
                    results,
                    entities,
                    runs,
                    ai_brief=brief,
                    ai_model=str(getattr(brief, "model", "") or ""),
                )
        row = self.db.get_case(case_name) or {}
        return {
            "case": self._case_info(case, str(row.get("status", "")) or "open"),
            "brief": brief,
            "ai_error": ai_error,
            "dossier_path": str(dossier_path) if dossier_path is not None else None,
            "dossier_error": dossier_error,
            "entities": entities,
            "runs": runs,
        }

    # -- runway: guided passive pass with bounded pivots -----------------------
    def plan_runway(self, seeds: Any, *, max_depth: int = 2) -> list[dict[str, Any]]:
        """Return the initial deterministic plan for seeds without running anything."""
        from .runway import initial_steps

        clean = [str(item).strip() for item in (seeds or []) if str(item).strip()]
        if not clean:
            raise ValueError("runway requires at least one seed")
        return [step.to_dict() for step in initial_steps(clean)]

    def run_runway(
        self,
        seeds: Any,
        *,
        authorized: bool = False,
        assume_yes: bool = False,
        interaction: str = "cli",
        max_runs: int = 30,
        max_depth: int = 4,
        time_limit: float = 1200.0,
        ai: bool = True,
        ai_reasoning: bool = False,
        max_ai_rounds: int = 4,
        max_ai_suggestions: int = 6,
        requested_model: str | None = None,
        write_report: bool = True,
        case_name: str | None = None,
        scope_note: str | None = None,
        approver: Any = None,
        progress: Any = None,
    ) -> dict[str, Any]:
        """Run a guided, bounded, single-case passive OSINT pass.

        AI suggestions are optional (``ai_reasoning``) and every suggestion must
        be explicitly approved through ``approver`` (Y/N); they are validated
        against the registry, allowed target types and existing evidence first.
        The final AI brief is synthesized once at the end.
        """
        import time as _time

        from .modules import discover_modules
        from .modules.base import ModuleContext, ModuleResult
        from .runway import (
            RunwayStep,
            initial_steps,
            pivot_steps_for,
            valid_target_for,
            validate_ai_suggestion,
        )

        clean_seeds = [str(item).strip() for item in (seeds or []) if str(item).strip()]
        if not clean_seeds:
            raise ValueError("runway requires at least one seed")
        max_runs = max(1, min(50, int(max_runs)))
        max_depth = max(0, min(5, int(max_depth)))
        time_limit = max(10.0, float(time_limit))
        max_ai_rounds = max(0, min(5, int(max_ai_rounds)))
        if ai_reasoning and not callable(approver):
            raise ValueError("AI reasoning requires an interactive approver callback")
        seed_summary = ", ".join(clean_seeds)[:200]
        confirmed = self._gate(
            "runway",
            seed_summary,
            authorized=authorized,
            assume_yes=assume_yes,
            interaction=interaction,
        )
        self.ensure_tor()
        note = scope_note if scope_note is not None else self._scope_note(
            authorized=authorized, assume_yes=assume_yes, interaction=interaction
        )
        case = self.manager.create(
            "runway",
            seed_summary,
            authorized=bool(authorized or confirmed),
            scope_note=note,
            case_name=case_name,
        )
        emit = progress or (lambda _message: None)
        modules = discover_modules()
        external_tools: dict[str, str] = {}
        if ai_reasoning:
            try:
                for item in external.available_tools(versions=False):
                    name = str(item.get("name", "") or "")
                    if (
                        item.get("available")
                        and not item.get("interactive")
                        and name != "spiderfoot"
                    ):
                        external_tools[name] = str(item.get("target_label", "") or "")
            except Exception:  # noqa: BLE001 - external engines are optional
                external_tools = {}
        queue: list[RunwayStep] = initial_steps(clean_seeds)
        pending: set[tuple[str, str]] = {step.dedupe_key() for step in queue}
        queue.sort(key=lambda item: (-item.priority, item.depth, item.source))
        completed: set[tuple[str, str]] = set()
        results: list[Any] = []
        executed: list[dict[str, Any]] = []
        skipped: list[str] = []
        suggestions_log: list[dict[str, Any]] = []
        analysis_state: dict[str, Any] = {}
        inserted = 0
        start = _time.monotonic()
        run_started = utc_iso()
        interrupted = False
        ai_rounds = 0

        def analyze_now() -> dict[str, Any]:
            try:
                from .analysis import analyze_evidence

                return analyze_evidence(
                    self._case_entities(case.name), results, seeds=clean_seeds
                )
            except Exception as exc:  # noqa: BLE001 - analysis is best-effort
                return {
                    "sections": {"ANALYSIS UNAVAILABLE": [f"{type(exc).__name__}: {exc}"]},
                    "hypotheses": [],
                    "candidate_steps": [],
                    "gaps": [],
                }

        def enqueue(step: RunwayStep) -> bool:
            key = step.dedupe_key()
            if key in completed or key in pending:
                return False
            queue.append(step)
            pending.add(key)
            queue.sort(key=lambda item: (-item.priority, item.depth, item.source))
            return True

        def run_step(step: RunwayStep) -> None:
            nonlocal inserted
            key = step.dedupe_key()
            if key in completed:
                return
            completed.add(key)
            is_external = step.module in external.ENGINES and step.module not in modules
            module: Any = None
            if is_external:
                try:
                    external.preflight_tool(step.module, http=self.http, options={})
                except Exception as exc:  # noqa: BLE001
                    skipped.append(f"{step.module} on {step.target}: {exc}")
                    return
            else:
                try:
                    module = self._resolve_module(step.module)
                except ValueError as exc:
                    skipped.append(f"{step.module} on {step.target}: {exc}")
                    return
            emit(f"runway: {step.module} on {step.target}")
            started = utc_iso()
            ctx = ModuleContext(
                http=self.http,
                config=self.config,
                console=self.console,
                case=case,
                interactive=interaction in INTERACTIVE_KINDS,
            )
            try:
                if is_external:
                    ext_result = external.run_external_tool(
                        case,
                        step.module,
                        step.target,
                        http=self.http,
                        config=self.config,
                        console=self.console,
                        echo=False,
                        options=None,
                        open_browser=False,
                    )
                    result = self._external_to_module_result(step.module, step.target, ext_result)
                else:
                    result = module.timed_run(ctx, step.target, {})
            except Exception as exc:  # noqa: BLE001 - never let one step abort the runway
                result = (
                    ModuleResult(key=step.module, title=step.module, target=step.target)
                    if is_external
                    else module.result(step.target)
                )
                result.fail(f"{type(exc).__name__}: {exc}")
            finished = utc_iso()
            try:
                inserted += int(self.db.add_entities(case.name, list(result.findings or [])))
            except Exception as exc:  # noqa: BLE001
                result.error(f"failed to persist findings: {type(exc).__name__}: {exc}")
            try:
                self.db.add_run(
                    case.name,
                    result.key or step.module,
                    result.target or step.target,
                    status=result.status,
                    started_at=started,
                    finished_at=finished,
                    error="\n".join(str(item) for item in (result.errors or []))[:2000],
                    result_json=result.to_dict(),
                )
            except Exception as exc:  # noqa: BLE001
                result.error(f"failed to persist run record: {type(exc).__name__}: {exc}")
            results.append(result)
            executed.append(
                {
                    "module": step.module,
                    "target": step.target,
                    "reason": step.reason,
                    "source": step.source,
                    "priority": step.priority,
                    "depth": step.depth,
                    "status": result.status,
                    "findings": len(result.findings or []),
                    "errors": len(result.errors or []),
                }
            )
            if step.depth < max_depth:
                for pivot in pivot_steps_for(result, step.depth, max_depth=max_depth):
                    if enqueue(pivot) and len(queue) > max_runs * 4:
                        dropped = queue.pop()
                        pending.discard(dropped.dedupe_key())
                        skipped.append(f"queue limit reached; skipped {pivot.module} on {pivot.target}")
            try:
                self.db.set_case_status(case.name, result.status)
            except Exception:  # noqa: BLE001
                pass

        try:
            while True:
                while (
                    queue
                    and len(executed) < max_runs
                    and not interrupted
                    and (_time.monotonic() - start) < time_limit
                ):
                    step = queue.pop(0)
                    pending.discard(step.dedupe_key())
                    run_step(step)
                if interrupted:
                    break
                if len(executed) >= max_runs or (_time.monotonic() - start) >= time_limit:
                    break

                # Closure loop: re-analyze evidence and auto-queue high-confidence
                # deterministic leads so the pass keeps digging without AI.
                analysis_state = analyze_now()
                queued_from_analysis = 0
                candidates_for_ai: list[dict[str, Any]] = []
                allowed_for_ai = set(modules.keys()) | set(external_tools.keys())
                for candidate in analysis_state.get("candidate_steps") or []:
                    mod = str(candidate.get("module", "") or "").strip().lower()
                    target = str(candidate.get("target", "") or "").strip()
                    if mod not in allowed_for_ai or not target:
                        continue
                    try:
                        priority = int(candidate.get("priority", 50))
                    except (TypeError, ValueError):
                        priority = 50
                    key = (mod, target.lower())
                    if key in completed or key in pending:
                        continue
                    normalized = target if mod in {"dorks", "search"} else valid_target_for(mod, target)
                    if not normalized:
                        continue
                    candidate_entry = {
                        "module": mod,
                        "target": normalized,
                        "reason": str(candidate.get("reason", "") or "")[:200],
                        "priority": priority,
                    }
                    candidates_for_ai.append(candidate_entry)
                    if not ai_reasoning and priority >= 70 and queued_from_analysis < 4:
                        step = RunwayStep(
                            module=mod,
                            target=normalized,
                            reason=f"analysis: {candidate_entry['reason']}".strip(),
                            depth=0,
                            source="analysis",
                            priority=priority,
                        )
                        if enqueue(step):
                            queued_from_analysis += 1
                if ai_reasoning and external_tools:
                    external_added = 0
                    ext_pairs = {
                        "maigret": {"username", "handle", "profile"},
                        "sherlock": {"username", "handle", "profile"},
                        "holehe": {"email"},
                        "bbot": {"domain", "host", "subdomain"},
                        "subfinder": {"domain", "host", "subdomain"},
                        "assetfinder": {"domain", "host", "subdomain"},
                        "amass": {"domain", "host"},
                        "theharvester": {"domain"},
                    }
                    for row in self._case_entities(case.name):
                        if external_added >= 6:
                            break
                        etype = str(row.get("etype", "") or "").lower()
                        val = str(row.get("val", "") or "").strip()
                        if not val:
                            continue
                        for tool, etypes in ext_pairs.items():
                            if tool not in external_tools or etype not in etypes:
                                continue
                            normalized_ext = valid_target_for(tool, val)
                            if not normalized_ext:
                                continue
                            key = (tool, normalized_ext.lower())
                            if key in completed or key in pending:
                                continue
                            if any(
                                item["module"] == tool
                                and item["target"].lower() == normalized_ext.lower()
                                for item in candidates_for_ai
                            ):
                                continue
                            candidates_for_ai.append(
                                {
                                    "module": tool,
                                    "target": normalized_ext,
                                    "reason": f"external engine {tool} (requires Y approval)",
                                    "priority": 45,
                                }
                            )
                            external_added += 1
                            if external_added >= 6:
                                break
                if queued_from_analysis:
                    continue

                if not (
                    ai_reasoning
                    and ai_rounds < max_ai_rounds
                    and len(executed) < max_runs
                    and (_time.monotonic() - start) < time_limit
                ):
                    break
                if not candidates_for_ai:
                    suggestions_log.append(
                        {
                            "module": "",
                            "target": "",
                            "reason": "no deterministic candidate steps remain",
                            "status": "none",
                        }
                    )
                    break
                entities_now = self._case_entities(case.name)
                try:
                    from .ai import suggest_steps

                    suggestions, err = suggest_steps(
                        entities_now,
                        results,
                        config=self.config,
                        requested_model=requested_model,
                        max_suggestions=max_ai_suggestions,
                        module_keys=sorted(allowed_for_ai),
                        candidates=candidates_for_ai,
                        progress=progress,
                    )
                except Exception as exc:  # noqa: BLE001
                    suggestions, err = [], f"{type(exc).__name__}: {exc}"
                ai_rounds += 1
                if err:
                    suggestions_log.append(
                        {"module": "", "target": "", "reason": f"AI reasoning unavailable: {err}", "status": "error"}
                    )
                elif not suggestions:
                    suggestions_log.append(
                        {"module": "", "target": "", "reason": "AI proposed no additional steps", "status": "none"}
                    )
                if err or not suggestions:
                    # Fallback to high-confidence deterministic candidates when the
                    # tiny model cannot produce a valid selection; external engines
                    # still require explicit AI/Y approval and are never auto-run.
                    fallback_added = 0
                    for candidate in sorted(
                        candidates_for_ai,
                        key=lambda item: -int(item.get("priority", 0) or 0),
                    ):
                        if int(candidate.get("priority", 0) or 0) < 70:
                            continue
                        mod = str(candidate.get("module", "") or "").lower()
                        target = str(candidate.get("target", "") or "")
                        if mod not in modules or not target:
                            continue
                        step = RunwayStep(
                            module=mod,
                            target=target,
                            reason=f"fallback after AI reasoning failure: {candidate.get('reason', '')}".strip(),
                            depth=0,
                            source="analysis",
                            priority=int(candidate.get("priority", 70) or 70),
                        )
                        if enqueue(step):
                            fallback_added += 1
                            suggestions_log.append({**candidate, "status": "fallback-queued"})
                        if fallback_added >= 4:
                            break
                    if fallback_added:
                        continue
                    break
                evidence_text = "\n".join(str(row.get("val", "")) for row in entities_now)
                evidence_text += "\n" + "\n".join(str(item.get("target", "")) for item in candidates_for_ai)
                added = False
                for suggestion in suggestions:
                    mod_raw = str(suggestion.get("module", ""))
                    target_raw = str(suggestion.get("target", ""))
                    validated = validate_ai_suggestion(
                        mod_raw,
                        target_raw,
                        allowed_modules=allowed_for_ai,
                        evidence_text=evidence_text,
                    )
                    if validated is None:
                        suggestions_log.append({**suggestion, "status": "rejected-invalid"})
                        continue
                    mod, target = validated
                    step = RunwayStep(
                        module=mod,
                        target=target,
                        reason=f"AI suggestion: {suggestion.get('reason', '')}".strip(),
                        depth=0,
                        source="ai",
                        priority=105,
                    )
                    key = step.dedupe_key()
                    if key in completed or key in pending:
                        suggestions_log.append({**suggestion, "status": "duplicate"})
                        continue
                    prompt = f"AI suggests step: {mod} on {target}"
                    if suggestion.get("reason"):
                        prompt += f" — {suggestion.get('reason')}"
                    prompt += ". Run this step?"
                    try:
                        approved = bool(approver(prompt))
                    except Exception:  # noqa: BLE001 - denial by default on approval errors
                        approved = False
                    suggestions_log.append(
                        {
                            **suggestion,
                            "module": mod,
                            "target": target,
                            "status": "approved" if approved else "declined",
                        }
                    )
                    if approved:
                        enqueue(step)
                        added = True
                if not added:
                    break
        except KeyboardInterrupt:
            interrupted = True
            skipped.append("run interrupted by operator")

        if queue:
            skipped.append(f"{len(queue)} planned step(s) not run (max_runs/time limit)")
        analysis_state = analyze_now()
        summary = ModuleResult(key="runway", title="RUNWAY SUMMARY", target=seed_summary)
        summary.add_section("SEEDS", [f"- {seed}" for seed in clean_seeds])
        for section_name, lines in (analysis_state.get("sections") or {}).items():
            if lines:
                summary.add_section(str(section_name), [str(line) for line in lines])
        summary.add_section(
            "STEPS EXECUTED",
            [
                f"- {item['module']}({item['target']}) -> {item['status']} "
                f"[{item['source']}, priority {item.get('priority', '')}, depth {item['depth']}, "
                f"findings {item['findings']}, errors {item['errors']}]"
                for item in executed
            ]
            or ["- none"],
        )
        if skipped:
            summary.add_section("SKIPPED / LIMITS", [f"- {item}" for item in skipped])
        if suggestions_log:
            summary.add_section(
                "AI SUGGESTIONS",
                [
                    f"- {item.get('status', '')}: {item.get('module', '')} {item.get('target', '')} "
                    f"{item.get('reason', '')}".strip()
                    for item in suggestions_log
                ],
            )
        if not results:
            summary.fail("no runway steps executed")
        elif interrupted:
            summary.error("runway interrupted by operator")
        finished = utc_iso()
        summary.add_section(
            "RUNWAY LIMITS",
            [
                f"max_runs={max_runs}; executed={len(executed)}; max_depth={max_depth}; "
                f"time_limit={int(time_limit)}s; interrupted={interrupted}"
            ],
        )
        try:
            self.db.add_run(
                case.name,
                "runway",
                seed_summary,
                status=summary.status,
                started_at=run_started,
                finished_at=finished,
                error="\n".join(str(item) for item in summary.errors)[:2000],
                result_json=summary.to_dict(),
            )
        except Exception:  # noqa: BLE001
            pass
        all_results = [summary] + results
        entities = self._case_entities(case.name)
        runs = self._case_runs(case.name)
        case_status = "partial" if any(getattr(r, "status", "") in {"partial", "failed"} for r in results) else ("ok" if results else "failed")
        try:
            self.db.set_case_status(case.name, case_status)
        except Exception:  # noqa: BLE001
            pass
        dossier_path: Path | None = None
        dossier_error = ""
        if write_report:
            path, err = self._write_dossier(case, all_results, entities, runs)
            dossier_path, dossier_error = path, err
        brief: Any = None
        ai_error = ""
        if ai:
            extra_docs: list[tuple[str, str]] = []
            analysis_sections = analysis_state.get("sections") or {}
            if analysis_sections:
                analysis_lines: list[str] = []
                for section_name, lines in analysis_sections.items():
                    analysis_lines.append(f"## {section_name}")
                    analysis_lines.extend(str(line) for line in (lines or []))
                extra_docs.append(("Deterministic evidence analysis", "\n".join(analysis_lines)))
            brief, ai_error = self._synthesize(
                entities,
                results,
                requested_model=requested_model,
                progress=progress,
                extra_documents=extra_docs or None,
            )
            if (
                write_report
                and brief is not None
                and (getattr(brief, "ok", False) or getattr(brief, "text", ""))
            ):
                path, err = self._write_dossier(
                    case,
                    all_results,
                    entities,
                    runs,
                    ai_brief=brief,
                    ai_model=str(getattr(brief, "model", "") or ""),
                )
                if path is not None:
                    dossier_path = path
                    dossier_error = ""
                elif err:
                    dossier_error = err
        emit(f"runway complete: {len(executed)} step(s)")
        return {
            "case": self._case_info(case, case_status),
            "seeds": clean_seeds,
            "steps": executed,
            "results": all_results,
            "entities": entities,
            "runs": runs,
            "dossier_path": str(dossier_path) if dossier_path is not None else None,
            "inserted": inserted,
            "brief": brief,
            "ai_error": ai_error,
            "dossier_error": dossier_error,
            "ai_suggestions": suggestions_log,
            "skipped": skipped,
            "dry_run": False,
        }

    # -- tools / lifecycle ------------------------------------------------------
    def tools(self, *, versions: bool = True, refresh: bool = False) -> list[dict[str, Any]]:
        """External engine availability/version/path rows."""
        return external.available_tools(versions=versions, refresh=refresh)

    def support_tools(self) -> list[dict[str, Any]]:
        """Helper binary status rows (proxychains4, curl, exiftool, ollama)."""
        return external.support_status()

    def close(self) -> None:
        """Release session resources (HTTP requests and DB handles are per-call)."""
        self._closed = True

    def __enter__(self) -> "Orchestrator":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


__all__ = ["Orchestrator", "OrchestratorError", "TorUnavailable", "PathSafetyError"]
