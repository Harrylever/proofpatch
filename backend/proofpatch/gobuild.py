"""Which Go packages a repository builds, as paths in the repository. PR Guard compares them between
the base and the merged tree: a different service answering proves nothing about an exploit."""
from __future__ import annotations

import json
import posixpath
import re
import shlex
from pathlib import Path

from .sandbox import _dockerfile_instructions, _go_main_package

GO_BUILD = re.compile(r"\bgo\s+(?:build|run|install)\b")
# go build/run/install flags whose value may be the next word
VALUE_FLAGS = {"C", "asmflags", "buildmode", "compiler", "covermode", "coverpkg", "exec", "gccgoflags", "gcflags",
               "installsuffix", "ldflags", "mod", "modfile", "o", "overlay", "p", "pgo", "pkgdir", "tags", "toolexec"}
SHELL_OPS = set("();<>|&")


class _Unresolved(Exception):
    """The Dockerfile does something this reader does not follow (variables, scripts, ...)."""


def go_packages(app_root: Path) -> tuple[str, ...]:
    """The packages the repo's own Dockerfile names in its go build/run/install commands, else the
    main package our generated Dockerfile picks. When they cannot be resolved the answer is the
    Dockerfile's text, so any change to it counts as a different build."""
    own = app_root / "Dockerfile"
    if not own.is_file():
        return (posixpath.normpath(_go_main_package(app_root)),)
    text = "\n".join(line for line in own.read_text(errors="replace").splitlines()
                     if not line.lstrip().startswith("#"))
    try:
        return _Recipe(app_root).read(text)
    except (_Unresolved, ValueError, TypeError):  # unbalanced quotes, a malformed JSON form
        return ("unresolved", text)


def _literal(word: str) -> str:
    if set("$`~") & set(word):
        raise _Unresolved(word)
    return word


class _Recipe:
    def __init__(self, root: Path):
        self.root = root
        self.cwd = "/"
        self.copied: dict[str, str] = {}  # path in the image -> path in the repository
        self.packages: list[str] = []
        self.builds = 0

    def read(self, text: str) -> tuple[str, ...]:
        stages: dict[str, tuple[str, dict[str, str]]] = {}
        stage = ""
        instructions = _dockerfile_instructions(text)
        for ins in instructions:
            op, _, rest = ins.partition(" ")
            op, flags, rest = op.upper(), [], rest.strip()
            while rest.startswith("--"):
                flag, _, rest = rest.partition(" ")
                flags.append(flag)
                rest = rest.strip()
            if op == "FROM":
                words = rest.split()
                stages[stage] = (self.cwd, self.copied)
                cwd, copied = stages.get(words[0].lower(), ("/", {})) if words else ("/", {})
                self.cwd, self.copied = cwd, dict(copied)
                stage = words[2].lower() if len(words) == 3 else ""
            elif op == "WORKDIR":
                self.cwd = posixpath.normpath(posixpath.join(self.cwd, _literal(rest.strip("\"'"))))
            elif op in {"COPY", "ADD"}:
                if not any(f.startswith("--from") for f in flags):
                    if any(f.startswith("--parents") for f in flags):
                        raise _Unresolved(ins)
                    self._copy(json.loads(rest) if rest.startswith("[") else rest.split())
            elif op in {"RUN", "CMD", "ENTRYPOINT"}:
                if rest.startswith("["):
                    argv = json.loads(rest)
                    if argv and posixpath.basename(argv[0]) in {"sh", "bash", "ash"} and "-c" in argv:
                        self._shell(argv[-1])
                    else:
                        self._command(argv, self.cwd)
                else:
                    self._shell(rest)
        # every build must have been followed: one inside `sh -c "..."` or a heredoc is not
        seen = len(GO_BUILD.findall(re.sub(r'"\s*,\s*"', " ", "\n".join(instructions))))
        if not self.packages or self.builds != seen:
            raise _Unresolved("go build")
        return tuple(self.packages)

    def _copy(self, words: list[str]) -> None:
        *sources, dest = [_literal(w) for w in words]
        target = posixpath.normpath(posixpath.join(self.cwd, dest))
        for src in sources:
            if src.startswith(("http://", "https://", "<<")):
                continue
            path = posixpath.normpath(src.lstrip("/") or ".")
            if path.endswith(".go"):
                if dest.endswith(".go"):
                    self.copied[target] = path
                else:  # files beside each other are a package: `COPY *.go ./`
                    self.copied.setdefault(target, posixpath.dirname(path) or ".")
            elif set("*?[") & set(path):
                dirs = [m for m in self.root.glob(path) if m.is_dir()]
                if len(dirs) > 1:
                    raise _Unresolved(src)
                self.copied |= {target: m.relative_to(self.root).as_posix() for m in dirs}
            elif not (self.root / path).is_file():
                self.copied[target] = path

    def _shell(self, command: str) -> None:
        lex = shlex.shlex(command, posix=True, punctuation_chars=True)
        lex.whitespace_split, lex.commenters = True, ""
        cwd, outer, words, skip = self.cwd, [], [], False
        for tok in [*lex, ";"]:
            if not tok or not set(tok) <= SHELL_OPS:
                if not skip:
                    words.append(tok)
                skip = False
                continue
            if set("<>") & set(tok):  # a redirection: the next word is its file
                skip = True
                continue
            if "(" in tok and words and words[-1].endswith("$") and self._go(words) is not None:
                raise _Unresolved(command)  # `go build -o $(...)`: the rest of its words come later
            cwd = self._command(words, cwd)
            words = []
            for c in tok:
                if c == "(":
                    outer.append(cwd)
                elif c == ")" and outer:
                    cwd = outer.pop()

    @staticmethod
    def _go(words: list[str]) -> int | None:
        return next((i for i, w in enumerate(words[:-1])
                     if posixpath.basename(w) == "go" and words[i + 1] in {"build", "run", "install"}), None)

    def _command(self, words: list[str], cwd: str) -> str:
        """Record one command's go build, if it is one; returns the directory after the command."""
        at = self._go(words)
        if at is None:
            if "cd" in words or "pushd" in words:
                if len(words) != 2 or words[0] != "cd" or words[1] == "-":
                    raise _Unresolved(" ".join(words))
                return posixpath.normpath(posixpath.join(cwd, _literal(words[1])))
            return cwd
        self.builds += 1
        verb, args, here = words[at + 1], iter(words[at + 2:]), cwd
        found: list[str] = []
        for w in args:
            if w.startswith("-"):
                name, eq, value = w.lstrip("-").partition("=")
                if name in VALUE_FLAGS and not eq:
                    value = next(args, "")
                if name == "C":
                    here = posixpath.join(here, _literal(value))
                continue
            if verb == "run" and found and not w.endswith(".go"):
                break  # the program's own arguments
            found.append(_literal(w))
            if verb == "run" and not w.endswith(".go"):
                break
        for w in found or ["."]:
            if "@" in w:  # `go install tool@version`
                continue
            local = w.startswith((".", "/")) or w.endswith(".go")  # else an import path
            self.packages.append(self._source(posixpath.normpath(posixpath.join(here, w))) if local else w)
        return cwd

    def _source(self, path: str) -> str:
        """The repository path that was copied to `path` in the image."""
        base = path
        while base not in self.copied:
            if posixpath.dirname(base) == base:  # "/", or the "//" that normpath keeps
                raise _Unresolved(path)
            base = posixpath.dirname(base)
        return posixpath.normpath(posixpath.join(self.copied[base], posixpath.relpath(path, base)))
