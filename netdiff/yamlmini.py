"""A small, strict YAML subset parser with no third-party dependencies.

Supported: indentation-based mappings and sequences (including ``- key: value``
items), comments, single and double quoted strings, flow lists and mappings,
booleans, nulls and integers. Not supported (and rejected with a line number):
anchors, aliases, tags, multi-line block scalars, multi-document streams and tabs
used for indentation.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from netdiff.errors import ParseError

_INT_RE = re.compile(r"^[-+]?[0-9]+$")


class _Line:
    __slots__ = ("number", "indent", "content")

    def __init__(self, number: int, indent: int, content: str) -> None:
        self.number = number
        self.indent = indent
        self.content = content


def _error(number: int, message: str) -> ParseError:
    return ParseError("line {}: {}".format(number, message))


def _strip_comment(text: str) -> str:
    quote: Optional[str] = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            if quote == '"' and char == "\\":
                index += 2
                continue
            if char == quote:
                if quote == "'" and index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        else:
            if char in ('"', "'"):
                quote = char
            elif char == "#" and (index == 0 or text[index - 1] in " \t"):
                return text[:index]
        index += 1
    return text


def _tokenize(text: str) -> List[_Line]:
    lines: List[_Line] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        prefix = raw[: len(raw) - len(stripped)]
        if "\t" in prefix:
            raise _error(number, "tabs are not allowed for indentation")
        content = _strip_comment(stripped).rstrip()
        if not content:
            continue
        lines.append(_Line(number, len(prefix), content))
    return lines


def _is_sequence_item(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _split_key_value(content: str) -> Optional[Tuple[str, str]]:
    """Split ``key: value`` on the first mapping colon outside quotes and flow collections."""

    quote: Optional[str] = None
    depth = 0
    index = 0
    while index < len(content):
        char = content[index]
        if quote is not None:
            if quote == '"' and char == "\\":
                index += 2
                continue
            if char == quote:
                if quote == "'" and index + 1 < len(content) and content[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        elif char in ('"', "'"):
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif (
            char == ":" and depth == 0 and (index + 1 == len(content) or content[index + 1] == " ")
        ):
            key = content[:index].strip()
            if not key:
                return None
            return key, content[index + 1 :].strip()
        index += 1
    return None


def _unquote_key(key: str, number: int) -> str:
    if key.startswith('"') or key.startswith("'"):
        value, used = _parse_quoted(key, number)
        if key[used:].strip():
            raise _error(number, "unexpected text after quoted key")
        return value
    return key


def _parse_quoted(text: str, number: int) -> Tuple[str, int]:
    """Parse a quoted string starting at ``text[0]``; return (value, chars consumed)."""

    quote = text[0]
    out: List[str] = []
    index = 1
    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "0": "\0"}
    while index < len(text):
        char = text[index]
        if quote == '"' and char == "\\":
            if index + 1 >= len(text):
                raise _error(number, "unterminated escape in double-quoted string")
            code = text[index + 1]
            if code not in escapes:
                raise _error(number, "unknown escape \\{}".format(code))
            out.append(escapes[code])
            index += 2
            continue
        if char == quote:
            if quote == "'" and index + 1 < len(text) and text[index + 1] == "'":
                out.append("'")
                index += 2
                continue
            return "".join(out), index + 1
        out.append(char)
        index += 1
    raise _error(number, "unterminated quoted string")


def _scalar_value(token: str, number: int, quoted: bool = False) -> Any:
    if quoted:
        return token
    if token in ("", "~", "null", "Null", "NULL"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if _INT_RE.match(token):
        return int(token)
    if token[0] in "'\"":
        raise _error(number, "unexpected quote in scalar")
    return token


class _FlowParser:
    def __init__(self, text: str, number: int) -> None:
        self.text = text
        self.number = number
        self.pos = 0

    def _skip_spaces(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos] == " ":
            self.pos += 1

    def _peek(self) -> str:
        self._skip_spaces()
        if self.pos >= len(self.text):
            return ""
        return self.text[self.pos]

    def parse(self) -> Any:
        value = self._value()
        self._skip_spaces()
        if self.pos != len(self.text):
            raise _error(
                self.number, "unexpected text after value: {!r}".format(self.text[self.pos :])
            )
        return value

    def _value(self) -> Any:
        char = self._peek()
        if char == "":
            raise _error(self.number, "unexpected end of value")
        if char == "[":
            return self._list()
        if char == "{":
            return self._mapping()
        if char in "'\"":
            value, used = _parse_quoted(self.text[self.pos :], self.number)
            self.pos += used
            return value
        if char in ",]}":
            raise _error(self.number, "unexpected character {!r}".format(char))
        start = self.pos
        while self.pos < len(self.text) and self.text[self.pos] not in ",]}":
            self.pos += 1
        token = self.text[start : self.pos].strip()
        return _scalar_value(token, self.number)

    def _bare_key(self) -> str:
        self._skip_spaces()
        if self.pos < len(self.text) and self.text[self.pos] in "'\"":
            value, used = _parse_quoted(self.text[self.pos :], self.number)
            self.pos += used
            return value
        start = self.pos
        while self.pos < len(self.text) and self.text[self.pos] not in ":,]}":
            self.pos += 1
        key = self.text[start : self.pos].strip()
        if not key:
            raise _error(self.number, "empty mapping key in flow mapping")
        return key

    def _expect(self, char: str) -> None:
        if self._peek() != char:
            raise _error(self.number, "expected {!r}".format(char))
        self.pos += 1

    def _list(self) -> List[Any]:
        self._expect("[")
        items: List[Any] = []
        if self._peek() == "]":
            self.pos += 1
            return items
        while True:
            items.append(self._value())
            char = self._peek()
            if char == ",":
                self.pos += 1
                if self._peek() == "]":
                    self.pos += 1
                    return items
                continue
            if char == "]":
                self.pos += 1
                return items
            raise _error(self.number, "expected ',' or ']' in flow list")

    def _mapping(self) -> Dict[str, Any]:
        self._expect("{")
        result: Dict[str, Any] = {}
        if self._peek() == "}":
            self.pos += 1
            return result
        while True:
            key = self._bare_key()
            self._expect(":")
            value = self._value()
            if key in result:
                raise _error(self.number, "duplicate key {!r}".format(key))
            result[key] = value
            char = self._peek()
            if char == ",":
                self.pos += 1
                if self._peek() == "}":
                    self.pos += 1
                    return result
                continue
            if char == "}":
                self.pos += 1
                return result
            raise _error(self.number, "expected ',' or '}' in flow mapping")


def _parse_inline(text: str, number: int) -> Any:
    if text[0] in "[{":
        return _FlowParser(text, number).parse()
    if text[0] in "'\"":
        value, used = _parse_quoted(text, number)
        leftover = text[used:].strip()
        if leftover:
            raise _error(number, "unexpected text after quoted string: {!r}".format(leftover))
        return value
    if text[0] in "&*!|>":
        raise _error(number, "unsupported YAML feature starting with {!r}".format(text[0]))
    return _scalar_value(text.strip(), number)


class _BlockParser:
    def __init__(self, lines: List[_Line]) -> None:
        self.lines = lines
        self.index = 0

    def parse(self) -> Any:
        if not self.lines:
            raise ParseError("document is empty")
        first = self.lines[0]
        if first.indent != 0:
            raise _error(first.number, "unexpected indentation")
        value = self._block(0)
        if self.index < len(self.lines):
            line = self.lines[self.index]
            raise _error(line.number, "unexpected indentation")
        return value

    def _block(self, indent: int) -> Any:
        line = self.lines[self.index]
        if _is_sequence_item(line.content):
            return self._sequence(indent)
        if _split_key_value(line.content) is not None:
            value, self.index = self._mapping(indent, None)
            return value
        self.index += 1
        return _parse_inline(line.content, line.number)

    def _child(self, parent_indent: int, number: int) -> Any:
        if self.index >= len(self.lines) or self.lines[self.index].indent <= parent_indent:
            return None
        return self._block(self.lines[self.index].indent)

    def _sequence(self, indent: int) -> List[Any]:
        items: List[Any] = []
        while self.index < len(self.lines):
            line = self.lines[self.index]
            if line.indent != indent or not _is_sequence_item(line.content):
                break
            rest = line.content[1:].strip()
            self.index += 1
            if rest == "":
                items.append(self._child(indent, line.number))
                continue
            pair = None if rest[0] in "[{'\"" else _split_key_value(rest)
            if pair is not None:
                key, raw_value = pair
                key = _unquote_key(key, line.number)
                child_indent = indent + 2
                if raw_value == "":
                    if (
                        self.index < len(self.lines)
                        and self.lines[self.index].indent > child_indent
                    ):
                        value = self._block(self.lines[self.index].indent)
                    else:
                        value = None
                else:
                    value = _parse_inline(raw_value, line.number)
                mapping: Dict[str, Any] = {key: value}
                if self.index < len(self.lines) and self.lines[self.index].indent > indent:
                    if self.lines[self.index].indent != child_indent:
                        raise _error(self.lines[self.index].number, "unexpected indentation")
                    extra, self.index = self._mapping(child_indent, mapping)
                    mapping = extra
                items.append(mapping)
            else:
                items.append(_parse_inline(rest, line.number))
            if self.index < len(self.lines) and self.lines[self.index].indent > indent:
                raise _error(self.lines[self.index].number, "unexpected indentation")
        return items

    def _mapping(
        self, indent: int, initial: Optional[Dict[str, Any]]
    ) -> Tuple[Dict[str, Any], int]:
        result: Dict[str, Any] = dict(initial) if initial else {}
        while self.index < len(self.lines):
            line = self.lines[self.index]
            if line.indent != indent:
                break
            if _is_sequence_item(line.content):
                raise _error(line.number, "expected a mapping key, found a sequence item")
            pair = _split_key_value(line.content)
            if pair is None:
                raise _error(line.number, "expected 'key: value'")
            raw_key, raw_value = pair
            key = _unquote_key(raw_key, line.number)
            if key in result:
                raise _error(line.number, "duplicate key {!r}".format(key))
            self.index += 1
            if raw_value == "":
                if self.index < len(self.lines) and self.lines[self.index].indent > indent:
                    value = self._block(self.lines[self.index].indent)
                else:
                    value = None
            else:
                value = _parse_inline(raw_value, line.number)
            result[key] = value
        return result, self.index


def parse_yaml(text: str) -> Any:
    """Parse the supported YAML subset and return plain Python values."""

    return _BlockParser(_tokenize(text)).parse()
