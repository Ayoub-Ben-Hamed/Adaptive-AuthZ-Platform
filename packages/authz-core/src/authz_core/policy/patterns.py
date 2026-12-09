"""Regular expressions of the ``matches`` operator, on RE2 (Module 9, threat T-09).

RE2 matches in time linear in the input and has no backtracking, so no pattern can make one evaluation
explode. Python's ``re`` backtracks: ``^(a|aa)*$`` took 45 ms on 29 characters and doubles roughly every
two more, and evaluation runs on the PDP's event loop. RE2 refuses backreferences and look-around, which a
policy is then refused for at validation. The nested-quantifier heuristic of Module 2 stays as a first,
readable error message.
"""

from typing import Protocol

import re2

_OPTIONS = re2.Options()
_OPTIONS.log_errors = False  # a refused pattern is a validation error, not a line on stderr


class Pattern(Protocol):
    """What the evaluator needs from a compiled pattern."""

    @property
    def pattern(self) -> str:
        """The source text."""
        ...

    def fullmatch(self, text: str) -> object | None:
        """A match object if the whole text matches, else None."""
        ...


class PatternError(ValueError):
    """A pattern RE2 cannot compile (syntax, backreferences, look-around)."""


def compile_pattern(text: str) -> Pattern:
    """Compile with RE2; ``PatternError`` names what RE2 refused."""
    try:
        compiled: Pattern = re2.compile(text, _OPTIONS)
    except re2.error as exc:
        raise PatternError(f"not supported by RE2 (no backreferences or look-around): {exc}") from None
    return compiled
