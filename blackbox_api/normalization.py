import re
import unicodedata
from typing import NamedTuple
from urllib.parse import unquote

_QUOTES = "\"'`\u201c\u201d\u2018\u2019"
_LEADING_QUOTED = re.compile(r'^"(.+?)"(?=\s|$)')
_BARE_NAME_WITH_ARGUMENTS = re.compile(r'^([^\s\\/:"]+)\s+(?=[-/"]|\\\\|[A-Za-z]:|\w+://)')
_STANDALONE_SWITCH = re.compile(r"\s[-/][^\s\\/]+(?=\s|$)")
_PATH_ENDING_IN_EXECUTABLE = re.compile(r"^(.+?\.(?:exe|com|scr|bat|cmd|pif))(?=\s)", re.IGNORECASE)
_DOT_SPELLINGS = re.compile(r"\s*(?:[\[({]\s*(?:\.|dot)\s*[\])}]|\\\.|[\u3002\uff61])\s*", re.IGNORECASE)
_BRACKETED_SEPARATOR = re.compile(r"[\[({]\s*(:?/{0,2}|@|at)\s*[\])}]", re.IGNORECASE)
_SCHEME = re.compile(r"^[a-z*][a-z0-9+*\-]*:/+")
_HOST_WITH_PORT = re.compile(r"^([^:]+):\d*$")


class ProcessImage(NamedTuple):
    name: str
    key: str
    directory: str
    reduced: bool


def fold_text(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value)
    return "".join(character for character in normalized if unicodedata.category(character) != "Cf")


def parse_process(value: str) -> ProcessImage:
    text = fold_text(value).strip()
    path = _executable_path(text)
    directory, _, name = path.replace("/", "\\").rpartition("\\")
    drive = re.match(r"^[A-Za-z]:(?=.)", name)
    if drive and not directory:
        directory, name = drive.group(), name[2:]
    name = re.sub(r"::\$DATA$", "", name, flags=re.IGNORECASE).strip().rstrip(". ")
    return ProcessImage(
        name=name,
        key=name.casefold().removesuffix(".exe").rstrip(". "),
        directory=directory.casefold(),
        reduced=name != text.strip(_QUOTES + " "),
    )


def _executable_path(text: str) -> str:
    quoted = _LEADING_QUOTED.match(text)
    if quoted:
        path = quoted.group(1)
    else:
        bare = _BARE_NAME_WITH_ARGUMENTS.match(text)
        path = bare.group(1) if bare else _path_without_arguments(text)
    for quote in _QUOTES:
        path = path.replace(quote, "")
    return path.strip().rstrip("\\/")


def _path_without_arguments(text: str) -> str:
    switch = _STANDALONE_SWITCH.search(text)
    if switch:
        text = text[: switch.start()]
    executable = _PATH_ENDING_IN_EXECUTABLE.match(text)
    return executable.group(1) if executable else text


def normalize_indicator(value: str | None) -> str | None:
    if value is None:
        return None
    text = _DOT_SPELLINGS.sub(".", value)
    text = fold_text(text).strip().strip(_QUOTES + "<>").casefold()
    text = _BRACKETED_SEPARATOR.sub(lambda match: match.group(1).replace("at", "@"), text)
    text = re.sub(r"\s+", "", text).replace("\\", "/")
    text = _SCHEME.sub("", text).lstrip("/")
    host = re.split(r"[/?#]", text, maxsplit=1)[0].rpartition("@")[2]
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    else:
        with_port = _HOST_WITH_PORT.match(host)
        host = with_port.group(1) if with_port else host
    host = unquote(host).strip().rstrip(".")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host or None
