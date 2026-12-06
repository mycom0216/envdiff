"""드리프트 판정 규칙. 민감값은 어떤 Finding에도 평문으로 담지 않는다."""
from __future__ import annotations
import re
from urllib.parse import unquote_plus
from dataclasses import dataclass, field

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_RANK = {s: i for i, s in enumerate(SEVERITIES)}

_SENSITIVE = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_.\-]?key|private[_.\-]?key|credential|"
    r"access[_.\-]?key|signing|salt)", re.I)
_LOCAL = ("localhost", "127.0.0.1", "0.0.0.0", "::1")
_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off"}
_WEAK = {"changeme", "password", "secret", "admin", "1234", "12345678", "test",
         "default", "root", "qwerty", "letmein"}
_URL_CRED = re.compile(r"(://)[^/@\s]+@")
_URL_QUERY_CRED = re.compile(r"([?&;])([^?&;#=\s]+)=([^&#;\s]*)")


def _mask_query_credential(match: re.Match) -> str:
    delimiter, name, value = match.groups()
    decoded = unquote_plus(name)
    if is_sensitive(decoded) or decoded.casefold() in {"sig", "signature", "x-amz-signature", "auth"}:
        return f"{delimiter}{name}=***"
    return match.group()


def rank(sev: str) -> int:
    return _RANK[sev]


def is_sensitive(key: str) -> bool:
    return bool(_SENSITIVE.search(key))


def mask(value: str) -> str:
    """값의 어떤 글자도 노출하지 않는다. 길이만 표시."""
    return "(empty)" if value == "" else f"****(len={len(value)})"


# 리포트 경계의 단일 진입점. 평문 설정 비교와 출력용 마스킹 결과를 섞지 않는다.
# 설정 비교 자체와 결과에 보여 주는 텍스트는 분리합니다.
# 새 리포터를 붙일 때도 차이가 난 원본을 바로 출력하지 말고 이 표시 정책을 거쳐 비밀값이 새 경로로 노출되지 않게 합니다.
def display(key: str, value: str) -> str:
    """리포트에 출력해도 안전한 값. 민감 키는 마스킹, URL 자격증명은 제거."""
    if is_sensitive(key):
        return mask(value)
    value = _URL_CRED.sub(r"\1***@", value)
    if "://" in value:
        value = _URL_QUERY_CRED.sub(_mask_query_credential, value)
    return value


def is_prod(label: str) -> bool:
    return "prod" in label.lower()


@dataclass
class Finding:
    rule: str
    severity: str
    key: str
    message: str
    envs: list[str] = field(default_factory=list)
    values: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "key": self.key,
                "message": self.message, "envs": self.envs, "values": self.values}


def _risky_reason(key: str, value: str) -> str | None:
    low, k = value.lower(), key.lower()
    if any(x in low for x in _LOCAL):
        return "로컬 주소 사용"
    if "debug" in k and low in _TRUE:
        return "debug 활성화"
    if any(x in k for x in ("ssl", "tls", "verify")) and low in _FALSE:
        return "TLS/인증서 검증 비활성화"
    return None


# 키의 합집합을 검사해야 특정 환경에만 없는 항목도 찾을 수 있다.
def compare(envs: dict[str, dict[str, str]]) -> list[Finding]:
    labels = list(envs)
    keys = sorted({k for d in envs.values() for k in d})
    out: list[Finding] = []
    for key in keys:
        present = [l for l in labels if key in envs[l]]
        missing = [l for l in labels if key not in envs[l]]
        sens = is_sensitive(key)
        # 키가 없어서 값을 읽을 수 없는 상황과, 키는 있으나 값이 비어 있는 상황을 구분한다.
        if missing:
            sev = "HIGH" if any(is_prod(m) for m in missing) else "MEDIUM"
            out.append(Finding("ED001", sev, key, "일부 환경에 키가 없음: " + ", ".join(missing), missing))
        vals = {l: envs[l][key] for l in present}
        if sens:
            # 같은 값 재사용(해시 비교 대신 직접 비교하되 값은 출력하지 않는다)
            seen: dict[str, list[str]] = {}
            for l, v in vals.items():
                if v != "":
                    seen.setdefault(v, []).append(l)
            for group in seen.values():
                if len(group) > 1:
                    sev = "HIGH" if any(is_prod(g) for g in group) else "MEDIUM"
                    out.append(Finding("ED003", sev, key, "환경 간 동일한 비밀값 재사용: " + ", ".join(group), group))
            for l, v in vals.items():
                if v == "":
                    out.append(Finding("ED005", "HIGH" if is_prod(l) else "LOW", key,
                                       f"{l}: 비밀값이 비어 있음", [l]))
                elif is_prod(l) and (v.lower() in _WEAK or len(v) < 8):
                    out.append(Finding("ED007", "CRITICAL", key,
                                       f"{l}: 취약한 기본값 또는 너무 짧은 비밀값 의심", [l]))
        # 보통 값의 차이는 표시하되 연결 URL 등의 자격증명은 출력 직전 가린다.
        elif len(set(vals.values())) > 1:
            out.append(Finding("ED002", "LOW", key, "환경별 값이 다름", present,
                               {l: display(key, v) for l, v in vals.items()}))
        for l, v in vals.items():
            if is_prod(l):
                reason = _risky_reason(key, v)
                if reason:
                    out.append(Finding("ED006", "HIGH", key, f"{l}: {reason}", [l], {l: display(key, v)}))
    # 심각도 우선 정렬 후 키와 규칙을 기준으로 순서를 고정한다. CI 리포트 비교 시 불필요한 차이를 줄인다.
    out.sort(key=lambda f: (-rank(f.severity), f.key, f.rule))
    return out
