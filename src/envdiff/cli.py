from __future__ import annotations
import argparse
import sys

from .parser import env_label, parse_file
from .report import build_report, to_json, to_markdown
from .rules import SEVERITIES, compare, rank


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="envdiff")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compare", help="환경별 설정 파일 2개 이상을 비교")
    c.add_argument("files", nargs="+")
    c.add_argument("--format", choices=["md", "json"], default="md")
    c.add_argument("--fail-on", choices=[s.lower() for s in SEVERITIES[1:]] + ["none"], default="none")
    args = p.parse_args(argv)

    if len(args.files) < 2:
        print("오류: 파일을 2개 이상 지정하세요.", file=sys.stderr)
        return 2
    # 파일명을 환경 식별자로 쓰므로 중복 라벨을 허용하면 앞 파일의 데이터가 덮인다.
    envs: dict[str, dict[str, str]] = {}
    try:
        for f in args.files:
            label = env_label(f)
            if label in envs:
                print(f"오류: 환경 라벨이 중복됩니다: {label}", file=sys.stderr)
                return 2
            envs[label] = parse_file(f)
    except OSError as e:
        print(f"오류: {e}", file=sys.stderr)
        return 2

    findings = compare(envs)
    report = build_report(list(envs), findings)
    print(to_json(report) if args.format == "json" else to_markdown(report))
    # 출력과 CI 실패 판정은 독립적이다. 지정한 심각도 이상 결과가 있으면 종료 코드 1을 반환한다.
    if args.fail_on != "none":
        limit = rank(args.fail_on.upper())
        if any(rank(f.severity) >= limit for f in findings):
            return 1
    return 0
