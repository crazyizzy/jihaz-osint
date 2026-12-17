"""Authorization gate for active OSINT operations."""
from __future__ import annotations

import sys

BANNER = (
    "AUTHORIZED USE ONLY — JIHĀZ queries only publicly accessible sources, but "
    "active reconnaissance must be limited to targets you are authorized to "
    "investigate (scope letter, bug bounty rules, or your own assets)."
)


class ScopeNotConfirmed(RuntimeError):
    """Raised when the operator does not confirm authorization."""


def confirm_scope(
    target: str,
    *,
    module: str = "",
    console=None,
    assume_yes: bool = False,
    require: bool = True,
) -> bool:
    """Ask the operator to confirm authorization for ``target``.

    Returns True when authorized. In non-interactive mode without
    ``assume_yes`` this returns False (callers should abort with
    :class:`ScopeNotConfirmed`).
    """
    if not require or assume_yes:
        return True
    detail = f"{module}: {target}" if module else str(target)
    if console is None:
        if not sys.stdin.isatty():
            return False
        print(BANNER)
        answer = input(f"Type YES to confirm authorization to investigate '{detail}': ")
        return answer.strip().lower() in {"y", "yes"}
    # rich console path
    try:
        from rich.prompt import Prompt

        console.print(f"[bold #c084fc]{BANNER}[/bold #c084fc]")
        answer = Prompt.ask(
            f"[bold #ffffff]Confirm authorized OSINT on[/bold #ffffff] [bold #a855f7]{detail}[/bold #a855f7] [bold #ffffff](type YES)[/bold #ffffff]",
            default="no",
        )
    except Exception:
        return False
    return str(answer).strip().lower() in {"y", "yes"}


def require_scope(target: str, *, module: str = "", **kwargs) -> None:
    """Like :func:`confirm_scope` but raises on refusal."""
    if not confirm_scope(target, module=module, **kwargs):
        raise ScopeNotConfirmed(
            f"authorization not confirmed for {target!r}; rerun with --authorized (or configure "
            "require_scope_confirmation=false) after confirming scope."
        )
