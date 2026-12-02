"""Dependencies point inwards (ADR 0003): domain, then use cases, then adapters.

Code in an inner layer must not import code from an outer one. The imports that
already break this are listed in `KNOWN_INWARD_IMPORTS`, which acts as a
register. A new inward import fails this test, and so does a listed one that
has been fixed but not deleted from the register.
"""

from __future__ import annotations

import ast
import re
import sys
import unittest
from collections.abc import Iterable, Mapping
from pathlib import Path

import hc2

DOMAIN, USE_CASES, ADAPTERS = 0, 1, 2

# Every top-level module or package under `hc2`, and the layer it belongs to.
# A new one must be added here, so that someone chooses its layer on purpose.
LAYER_OF: Mapping[str, int] = {
    "model": DOMAIN,
    "errors": DOMAIN,
    "text": DOMAIN,
    "rules": DOMAIN,
    "scan": USE_CASES,
    "summary": USE_CASES,
    "redact": USE_CASES,
    "config": USE_CASES,
    "adapters": ADAPTERS,
    "collect": ADAPTERS,
    "commands": ADAPTERS,
    "store": ADAPTERS,
    "audit": ADAPTERS,
    "paths": ADAPTERS,
    "_fs": ADAPTERS,
    "cli": ADAPTERS,
    "__main__": ADAPTERS,
}

# The inward imports that exist, as (importing module, imported module). Delete
# an entry in the change that fixes its import. Do not add one: move the code.
KNOWN_INWARD_IMPORTS: frozenset[tuple[str, str]] = frozenset(
    {
        ("hc2.config", "hc2.paths"),
        ("hc2.redact", "hc2.adapters.base"),
        ("hc2.rules.resources", "hc2.collect.processes"),
        ("hc2.rules.resources", "hc2.collect.system"),
        ("hc2.scan", "hc2.adapters"),
        ("hc2.scan", "hc2.adapters.base"),
        ("hc2.scan", "hc2.audit"),
        ("hc2.scan", "hc2.collect.processes"),
        ("hc2.scan", "hc2.store"),
        ("hc2.summary", "hc2.audit"),
        ("hc2.summary", "hc2.store"),
    }
)

# Standard-library modules that reach outside the process. Inner layers get
# their data through a port, so they never import these.
OUTSIDE_WORLD = frozenset(
    {"sqlite3", "subprocess", "socket", "ssl", "urllib", "http", "sched"}
)

# Names of vendors, agent harnesses and AI models. Only adapters may use them.
# Bounded by letters, not `\b`, so `run_codex` and `claude-code-cli` both match.
VENDOR_WORDS = re.compile(
    r"(?<![a-z])(claude|anthropic|cowork|openai|chatgpt|codex|gemini|ollama|"
    r"copilot|opus|sonnet|haiku|gpt)(?![a-z])",
    re.IGNORECASE,
)

SRC = Path(hc2.__file__).resolve().parent


def module_name(path: Path, root: Path = SRC) -> str:
    """`src/hc2/rules/resources.py` is `hc2.rules.resources`."""
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(["hc2", *parts])


def layer_of(module: str) -> int | None:
    """The layer of an `hc2` module, or None for the package root or an unknown."""
    parts = module.split(".")
    if len(parts) < 2:
        return None
    return LAYER_OF.get(parts[1])


def _from_import_target(module: str, name: str, known: frozenset[str]) -> str:
    """`from hc2 import paths` imports `hc2.paths` when that module exists."""
    deeper = f"{module}.{name}"
    return deeper if deeper in known else module


def _modules_imported_by(node: ast.AST, known: frozenset[str]) -> list[str]:
    """The modules one statement imports, or none if it is not an import."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if not isinstance(node, ast.ImportFrom):
        return []
    if node.level != 0:
        return []
    if not node.module:
        return []
    return [_from_import_target(node.module, a.name, known) for a in node.names]


def imported_modules(tree: ast.AST, known: frozenset[str]) -> list[tuple[str, int]]:
    """Every module a file imports, with its line, however deep the import sits.

    The names after `from hc2 import` are resolved against `known`.
    """
    return [
        (name, getattr(node, "lineno", 0))
        for node in ast.walk(tree)
        for name in _modules_imported_by(node, known)
    ]


def _points_inward(importer: str, imported: str) -> bool:
    here, there = layer_of(importer), layer_of(imported)
    if here is None or there is None:
        return False
    return here < there


def inward_imports(
    sources: Mapping[str, str],
) -> dict[tuple[str, int], tuple[str, str]]:
    """Imports that point from an inner layer to an outer one.

    `sources` maps a module name to its source text. The result maps
    (importing module, line) to (importing module, imported module).
    """
    known = frozenset(sources)
    return {
        (module, line): (module, target)
        for module, text in sources.items()
        for target, line in imported_modules(ast.parse(text), known)
        if _points_inward(module, target)
    }


def _reaches_outside(target: str) -> bool:
    """True for an import of a module that reaches outside, or that is not ours."""
    root = target.split(".")[0]
    if root in OUTSIDE_WORLD:
        return True
    return root != "hc2" and root not in sys.stdlib_module_names


def outside_world_imports(sources: Mapping[str, str]) -> list[tuple[str, int, str]]:
    """Inner-layer imports of modules that reach outside, or that are not ours."""
    return [
        (module, line, target)
        for module, text in sources.items()
        if layer_of(module) in (DOMAIN, USE_CASES)
        for target, line in imported_modules(ast.parse(text), frozenset())
        if _reaches_outside(target)
    ]


def _docstring_ids(tree: ast.AST) -> set[int]:
    """The ids of string nodes that are docstrings, which may give examples."""
    ids = set()
    for node in ast.walk(tree):
        if isinstance(
            node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef
        ):
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                ids.add(id(first.value))
    return ids


def _name_in(node: ast.AST, docstrings: set[int]) -> str | None:
    """The identifier or string a node carries, if it can name a vendor."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return None if id(node) in docstrings else node.value
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        return node.name
    return None


def _vendor_word(name: str | None) -> str | None:
    hit = VENDOR_WORDS.search(name or "")
    return hit.group(0) if hit else None


def _vendor_hits(tree: ast.AST) -> list[tuple[int, str]]:
    """The (line, word) of each vendor name in a file, docstrings aside."""
    docstrings = _docstring_ids(tree)
    words = [
        (getattr(node, "lineno", 0), _vendor_word(_name_in(node, docstrings)))
        for node in ast.walk(tree)
    ]
    return [(line, word) for line, word in words if word]


def vendor_names(sources: Mapping[str, str]) -> list[tuple[str, int, str]]:
    """Vendor, harness or model names in inner-layer code, docstrings aside."""
    found = [
        (module, line, word)
        for module, text in sources.items()
        if layer_of(module) in (DOMAIN, USE_CASES)
        for line, word in _vendor_hits(ast.parse(text))
    ]
    return sorted(found, key=lambda item: (item[0], item[1]))


def real_sources(paths: Iterable[Path] | None = None) -> dict[str, str]:
    files = sorted(SRC.rglob("*.py")) if paths is None else list(paths)
    return {module_name(p): p.read_text(encoding="utf-8") for p in files}


class CheckerTests(unittest.TestCase):
    """The checks must be able to fail, so they are tried on made-up code."""

    def test_an_inward_import_is_found_at_any_depth(self) -> None:
        sources = {
            "hc2.model": "def f():\n    from hc2.store import Store\n",
            "hc2.store": "x = 1\n",
        }
        self.assertEqual(
            inward_imports(sources),
            {("hc2.model", 2): ("hc2.model", "hc2.store")},
        )

    def test_a_from_import_of_a_submodule_counts_as_that_module(self) -> None:
        sources = {
            "hc2.scan": "from hc2 import store\n",
            "hc2.store": "x = 1\n",
        }
        self.assertEqual(
            inward_imports(sources),
            {("hc2.scan", 1): ("hc2.scan", "hc2.store")},
        )

    def test_outward_and_same_layer_imports_are_fine(self) -> None:
        sources = {
            "hc2.store": "from hc2.model import Severity\nimport hc2.audit\n",
            "hc2.audit": "x = 1\n",
            "hc2.model": "x = 1\n",
        }
        self.assertEqual(inward_imports(sources), {})

    def test_the_outside_world_and_third_party_code_stay_out_of_inner_layers(
        self,
    ) -> None:
        sources = {
            "hc2.rules.resources": "import sqlite3\nimport requests\nimport json\n",
            "hc2.store": "import sqlite3\n",
        }
        self.assertEqual(
            outside_world_imports(sources),
            [
                ("hc2.rules.resources", 1, "sqlite3"),
                ("hc2.rules.resources", 2, "requests"),
            ],
        )

    def test_vendor_names_are_found_in_code_but_not_in_docstrings(self) -> None:
        sources = {
            "hc2.scan": (
                '"""Docs may say `claude-code-cli`."""\n'
                'ID = "claude-code-cli"\n'
                "def run_codex(): ...\n"
            ),
            "hc2.adapters.claude_code": 'ID = "claude-code-cli"\n',
        }
        self.assertEqual(
            vendor_names(sources),
            [("hc2.scan", 2, "claude"), ("hc2.scan", 3, "codex")],
        )


class RepoLayerTests(unittest.TestCase):
    def test_every_module_has_a_layer(self) -> None:
        for module in real_sources():
            with self.subTest(module=module):
                if module != "hc2":
                    self.assertIsNotNone(
                        layer_of(module),
                        f"add {module.split('.')[1]!r} to LAYER_OF in "
                        "tests/test_layers.py (see docs/adr/0003)",
                    )

    def test_no_new_inward_import(self) -> None:
        found = set(inward_imports(real_sources()).values())
        new = sorted(found - KNOWN_INWARD_IMPORTS)
        self.assertEqual(
            new,
            [],
            "inner code imports outer code (docs/adr/0003): move the code "
            "instead of adding it to the known list",
        )

    def test_the_known_list_only_holds_imports_that_still_exist(self) -> None:
        found = set(inward_imports(real_sources()).values())
        fixed = sorted(KNOWN_INWARD_IMPORTS - found)
        self.assertEqual(
            fixed,
            [],
            "these inward imports are gone: remove them from KNOWN_INWARD_IMPORTS",
        )

    def test_inner_layers_use_no_outside_world_or_third_party_modules(self) -> None:
        self.assertEqual(outside_world_imports(real_sources()), [])

    def test_inner_layers_name_no_vendor_harness_or_model(self) -> None:
        self.assertEqual(vendor_names(real_sources()), [])


if __name__ == "__main__":
    unittest.main()
