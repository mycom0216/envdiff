# EnvDiff

환경별 설정(.env / .properties / 단순 YAML) 드리프트 검사기. **민감값은 평문으로 출력하지 않습니다.** 표준 라이브러리만 사용합니다.

## 실행
```powershell
$env:PYTHONPATH="src"
python -m envdiff compare samples/dotenv/dev.env samples/dotenv/stg.env samples/dotenv/prod.env
python -m envdiff compare samples/yaml/config-dev.yaml samples/yaml/config-prod.yaml --format json --fail-on high
python -I -m unittest discover -s tests
```
종료 코드: 0 정상 · 1 `--fail-on` 기준 이상 발견 · 2 입력 오류

## 규칙
| 규칙 | 설명 | 심각도 |
|---|---|---|
| ED001 | 일부 환경에 키 없음 | MEDIUM (prod 누락 HIGH) |
| ED002 | 비민감 값 불일치 | LOW |
| ED003 | 환경 간 비밀값 재사용 | MEDIUM (prod 포함 HIGH) |
| ED005 | 빈 비밀값 | LOW (prod HIGH) |
| ED006 | prod의 localhost/debug/TLS 검증 해제 | HIGH |
| ED007 | prod 취약·짧은 비밀값 | CRITICAL |

## 한계
- 키 이름 패턴(`password`, `secret`, `token`, `api_key` 등)으로만 민감 여부 판단
- YAML은 매핑과 `- 값` 리스트만 지원
- 파일명에 `prod`가 있어야 운영 환경으로 인식

문서는 [docs/](docs/) 참고. 데이터 정의서: [docs/06_데이터정의서.md](docs/06_데이터정의서.md). 샘플의 모든 값은 가짜입니다.
