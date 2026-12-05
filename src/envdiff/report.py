from __future__ import annotations
import json

from .rules import SEVERITIES, Finding


# 규칙이 만든 출력 안전 데이터만 집계한다. Markdown과 JSON이 독립적으로 규칙을 다시 실행하지 않는다.
def build_report(labels: list[str], findings: list[Finding]) -> dict:
    by = {s: 0 for s in SEVERITIES}
    for f in findings:
        by[f.severity] += 1
    return {"envs": labels, "summary": {"total": len(findings), "by_severity": by},
            "findings": [f.to_dict() for f in findings]}


def to_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)


def to_markdown(report: dict) -> str:
    s = report["summary"]
    lines = ["# EnvDiff 리포트", "", "환경: " + ", ".join(report["envs"]), "",
             "| 심각도 | 건수 |", "|---|---|"]
    for sev in reversed(SEVERITIES):
        lines.append(f"| {sev} | {s['by_severity'][sev]} |")
    lines += ["", f"총 {s['total']}건", ""]
    if report["findings"]:
        lines += ["| 심각도 | 규칙 | 키 | 내용 |", "|---|---|---|---|"]
        # values가 비어 있는 경우에는 규칙 메시지만 표시한다. 사용자가 비밀번호 원문을 리포트에서 되찾는 용도가 아니다.
        for f in report["findings"]:
            extra = ""
            if f["values"]:
                extra = " (" + ", ".join(f"{k}={v}" for k, v in f["values"].items()) + ")"
            lines.append(f"| {f['severity']} | {f['rule']} | `{f['key']}` | {f['message']}{extra} |")
    lines += ["", "> 민감 키의 값은 길이만 표시되며 평문으로 출력되지 않습니다."]
    return "\n".join(lines)
