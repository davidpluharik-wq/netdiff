"""Exceptions raised by the netdiff library."""

from __future__ import annotations


class NetdiffError(Exception):
    """Base class for errors that should be reported without a traceback."""


class InputError(NetdiffError):
    """An input file could not be read."""


class ParseError(NetdiffError):
    """An intended inventory or facts document is malformed."""


class CollectionError(NetdiffError):
    """Local host facts could not be collected."""
