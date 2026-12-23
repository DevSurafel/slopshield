"""Finding symbol definitions with tree-sitter.

Files are parsed on demand: ``git grep`` narrows a name to a few files, then only those files are
parsed. A full index of a large project is never needed to answer "does this function exist?".
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from pathlib import PurePosixPath

import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_rust
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

EXTENSIONS: dict[str, str] = {
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
}

_GRAMMARS: dict[str, Callable[[], object]] = {
    "c": tree_sitter_c.language,
    "cpp": tree_sitter_cpp.language,
    "python": tree_sitter_python.language,
    "javascript": tree_sitter_javascript.language,
    "typescript": tree_sitter_typescript.language_typescript,
    "tsx": tree_sitter_typescript.language_tsx,
    "go": tree_sitter_go.language,
    "rust": tree_sitter_rust.language,
    "java": tree_sitter_java.language,
}

# Node types that introduce a name, mapped to how we describe them.
_DEFINITIONS: dict[str, str] = {
    # C and C++
    "function_definition": "function",
    "struct_specifier": "struct",
    "union_specifier": "union",
    "enum_specifier": "enum",
    "class_specifier": "class",
    "type_definition": "type",
    "preproc_def": "macro",
    "preproc_function_def": "macro",
    "enumerator": "constant",
    # Python
    "class_definition": "class",
    # JavaScript and TypeScript
    "function_declaration": "function",
    "generator_function_declaration": "function",
    "method_definition": "method",
    "class_declaration": "class",
    "variable_declarator": "variable",
    "interface_declaration": "interface",
    "type_alias_declaration": "type",
    "enum_declaration": "enum",
    # Go
    "method_declaration": "method",
    "type_spec": "type",
    "const_spec": "constant",
    "var_spec": "variable",
    # Rust
    "function_item": "function",
    "struct_item": "struct",
    "enum_item": "enum",
    "trait_item": "trait",
    "const_item": "constant",
    "static_item": "variable",
    "type_item": "type",
    "macro_definition": "macro",
    # Java
    "constructor_declaration": "constructor",
}
_NEEDS_BODY = {"struct_specifier", "union_specifier", "enum_specifier", "class_specifier"}
_IDENTIFIERS = {"identifier", "field_identifier", "type_identifier", "property_identifier"}
FUNCTION_KINDS = {"function", "method", "macro", "constructor"}


@dataclass(frozen=True)
class Definition:
    name: str
    kind: str
    start: int
    end: int


def language_of(path: str) -> str | None:
    return EXTENSIONS.get(PurePosixPath(path).suffix.lower())


@cache
def _parser(language: str) -> Parser:
    return Parser(Language(_GRAMMARS[language]()))


def _text(node: Node) -> str:
    return (node.text or b"").decode("utf-8", "replace")


def _name(node: Node) -> str | None:
    target = node.child_by_field_name("name") or node.child_by_field_name("declarator")
    while target is not None:
        if target.type in _IDENTIFIERS:
            return _text(target)
        if target.type in ("qualified_identifier", "scoped_identifier"):
            inner = target.child_by_field_name("name")
        else:
            inner = target.child_by_field_name("declarator")
            if inner is None:
                inner = next((c for c in target.named_children if c.type in _IDENTIFIERS), None)
        target = inner
    return None


@cache
def parse_tree(language: str, source: bytes) -> Node:
    return _parser(language).parse(source).root_node


@cache
def definitions(language: str, source: bytes) -> tuple[Definition, ...]:
    """All named definitions in a source file."""
    root = parse_tree(language, source)
    found: list[Definition] = []
    stack = [root]
    while stack:
        node = stack.pop()
        kind = _DEFINITIONS.get(node.type)
        if kind and not (node.type in _NEEDS_BODY and node.child_by_field_name("body") is None):
            name = _name(node)
            if name:
                found.append(Definition(name, kind, node.start_point[0] + 1, node.end_point[0] + 1))
        elif node.type == "assignment" and language == "python":
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                line = node.start_point[0] + 1
                found.append(Definition(_text(left), "variable", line, node.end_point[0] + 1))
        stack.extend(node.children)
    return tuple(sorted(found, key=lambda d: d.start))


def find_definition(path: str, source: bytes, name: str) -> Definition | None:
    language = language_of(path)
    if language is None:
        return None
    hits = [d for d in definitions(language, source) if d.name == name]
    if hits:
        return max(hits, key=lambda d: (d.kind in FUNCTION_KINDS, d.end - d.start))
    if language in ("c", "cpp"):
        return _c_fallback(source, name)
    return None


def _c_fallback(source: bytes, name: str) -> Definition | None:
    """Catch C functions that macros hide from the grammar: a name at the start of a line that is
    followed by an argument list and a brace, with no semicolon in between."""
    text = source.decode("utf-8", "replace")
    pattern = re.compile(
        rf"^[A-Za-z_][^\n;{{}}=]*?\b{re.escape(name)}\s*\([^;{{}}]*\)[^;{{}}]*\{{", re.M
    )
    match = pattern.search(text)
    if match is None:
        return None
    start = text.count("\n", 0, match.start()) + 1
    close = text.find("\n}", match.end())
    end = text.count("\n", 0, close) + 2 if close >= 0 else start
    return Definition(name, "function", start, end)


def called_functions(language: str, source: bytes) -> set[str]:
    """Names called in a piece of code and not defined in it (used on PoC source)."""
    root = _parser(language).parse(source).root_node
    calls: set[str] = set()
    local: set[str] = {d.name for d in definitions(language, source)}
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in ("call_expression", "call"):
            target = node.child_by_field_name("function")
            if target is not None and target.type == "identifier":
                calls.add(_text(target))
        elif node.type in ("parameter_declaration", "init_declarator", "function_declarator"):
            name = _name(node)
            if name and node.type != "function_declarator":
                local.add(name)
        stack.extend(node.children)
    return calls - local


def has_main(language: str, source: bytes) -> bool:
    return any(d.name == "main" and d.kind == "function" for d in definitions(language, source))
