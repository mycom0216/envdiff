"""설정 파일 파서: .env / .properties / 단순 YAML(중첩은 점 표기로 평탄화).

표준 라이브러리만 사용한다. YAML은 매핑과 `- 값` 리스트만 지원하는 부분 구현이다.
"""
from __future__ import annotations
import os
import re
from pathlib import Path


def env_label(path: str | Path) -> str:
    """파일명에서 환경 라벨을 만든다. `.env.prod` -> prod, `application-dev.properties` -> application-dev."""
    name = os.path.basename(str(path))
    if name.startswith(".env."):
        return name[5:]
    return os.path.splitext(name)[0] or name


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _strip_inline_comment(v: str) -> str:
    v = v.strip()
    if v.startswith(('"', "'")):
        q = v[0]
        end = v.find(q, 1)
        return v[: end + 1] if end != -1 else v
    return re.split(r"\s+#", v, maxsplit=1)[0].strip()


def parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = _unquote(_strip_inline_comment(v))
    return out


def parse_properties(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        m = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip()
        else:
            out[line.split()[0]] = ""
    return out


def parse_yaml_flat(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    stack: list[tuple[int, str]] = []  # (indent, key)
    counters: dict[str, int] = {}
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() == "---":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        body = raw.strip()
        while stack and stack[-1][0] >= indent and not body.startswith("- "):
            stack.pop()
        path = ".".join(k for _, k in stack)
        if body.startswith("- "):
            n = counters.get(path, 0)
            counters[path] = n + 1
            out[f"{path}.{n}" if path else str(n)] = _unquote(_strip_inline_comment(body[2:]))
            continue
        if ":" not in body:
            continue
        k, v = body.split(":", 1)
        k = k.strip()
        v = _strip_inline_comment(v)
        if v == "":
            stack.append((indent, k))
        else:
            out[f"{path}.{k}" if path else k] = _unquote(v)
    return out


def parse_file(path: str | Path) -> dict[str, str]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    ext = p.suffix.lower()
    if ext == ".properties":
        return parse_properties(text)
    if ext in (".yaml", ".yml"):
        return parse_yaml_flat(text)
    return parse_env(text)
