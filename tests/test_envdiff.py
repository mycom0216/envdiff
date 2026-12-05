import contextlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from envdiff.cli import main
from envdiff.parser import env_label, parse_env, parse_properties, parse_yaml_flat
from envdiff.report import build_report, to_json, to_markdown
from envdiff.rules import compare, display, is_sensitive, mask

S = ROOT / "samples"
DOTENV = [str(S / "dotenv" / f) for f in ("dev.env", "stg.env", "prod.env")]
PROPS = [str(S / "properties" / f"application-{e}.properties") for e in ("dev", "prod")]
YAML = [str(S / "yaml" / f"config-{e}.yaml") for e in ("dev", "stg", "prod")]

# 샘플에 들어 있는 (가짜) 비밀값. 어떤 출력에도 나타나면 안 된다.
FAKE_SECRETS = [
    "FAKE_dev_dbpw_001", "FAKE_stg_dbpw_002", "FAKE_prod_dbpw_003", "FAKE_shared_jwt_secret_xyz",
    "FAKE_dev_api_key_111", "FAKE_stg_api_key_222", "FAKE_dev_pw_abcdef", "FAKE_prod_pw_ghijkl",
    "FAKE_dev_signing_key_1", "FAKE_yaml_dev_pw_9", "FAKE_yaml_stg_pw_8", "changeme",
]


def run_cli(*args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(list(args))
    return code, buf.getvalue()


# 다른 확장자라도 비교 계층에서는 동일한 키→값 모델을 받는지 확인한다.
class TestParsers(unittest.TestCase):
    def test_env(self):
        d = parse_env("# c\nexport A=1\nB='x y' # note\nC=\"q\"\nD=a#b\nbad line")
        self.assertEqual(d, {"A": "1", "B": "x y", "C": "q", "D": "a#b"})

    def test_properties(self):
        d = parse_properties("# c\n! c\na.b=1\nc.d : two\ne.f =\n")
        self.assertEqual(d, {"a.b": "1", "c.d": "two", "e.f": ""})

    def test_yaml_flat(self):
        d = parse_yaml_flat("a:\n  b: 1\n  c:\n    d: x # k\nl:\n  - p\n  - q\ntop: 2\n")
        self.assertEqual(d, {"a.b": "1", "a.c.d": "x", "l.0": "p", "l.1": "q", "top": "2"})

    def test_label(self):
        self.assertEqual(env_label(".env.prod"), "prod")
        self.assertEqual(env_label("/x/dev.env"), "dev")
        self.assertEqual(env_label("application-stg.properties"), "application-stg")


class TestMasking(unittest.TestCase):
    def test_sensitive_keys(self):
        for k in ("DB_PASSWORD", "jwt_secret", "api-key", "app.token.signing-key", "AWS_ACCESS_KEY_ID"):
            self.assertTrue(is_sensitive(k), k)
        for k in ("APP_NAME", "author", "CACHE_HOST"):
            self.assertFalse(is_sensitive(k), k)

    def test_mask_hides_everything(self):
        self.assertEqual(mask("abcdef"), "****(len=6)")
        self.assertEqual(mask(""), "(empty)")

    def test_url_credentials_removed(self):
        self.assertEqual(display("DB_URL", "postgres://u:pw@h:5432/d"), "postgres://***@h:5432/d")


class TestRules(unittest.TestCase):
    def setUp(self):
        self.envs = {
            "dev": {"A": "1", "ONLY_DEV": "x", "DB_PASSWORD": "samepass-1", "DEBUG": "true"},
            "prod": {"A": "2", "DB_PASSWORD": "samepass-1", "DEBUG": "true"},
        }
        self.f = compare(self.envs)

    def ids(self, rule):
        return [x for x in self.f if x.rule == rule]

    def test_missing_key_in_prod_is_high(self):
        m = self.ids("ED001")
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].envs, ["prod"])
        self.assertEqual(m[0].severity, "HIGH")

    def test_value_diff(self):
        d = self.ids("ED002")
        self.assertEqual([x.key for x in d], ["A"])
        self.assertEqual(d[0].values, {"dev": "1", "prod": "2"})

    def test_shared_secret(self):
        s = self.ids("ED003")
        self.assertEqual(len(s), 1)
        self.assertEqual(s[0].severity, "HIGH")
        self.assertNotIn("samepass-1", json.dumps(s[0].to_dict()))

    def test_empty_secret_and_weak_default(self):
        f = compare({"dev": {"API_KEY": "", "X_PASSWORD": "good-long-pw-1"},
                     "prod": {"API_KEY": "", "X_PASSWORD": "admin"}})
        self.assertTrue(any(x.rule == "ED005" and x.severity == "HIGH" for x in f))
        self.assertTrue(any(x.rule == "ED005" and x.severity == "LOW" for x in f))
        self.assertTrue(any(x.rule == "ED007" and x.severity == "CRITICAL" for x in f))

    def test_prod_risky_values(self):
        f = compare({"dev": {"HOST": "localhost", "DEBUG": "true", "SSL_VERIFY": "false"},
                     "prod": {"HOST": "127.0.0.1", "DEBUG": "True", "SSL_VERIFY": "off"}})
        risky = [x for x in f if x.rule == "ED006"]
        self.assertEqual(sorted(x.key for x in risky), ["DEBUG", "HOST", "SSL_VERIFY"])
        self.assertTrue(all(x.envs == ["prod"] for x in risky))

    def test_non_prod_local_is_ok(self):
        f = compare({"dev": {"HOST": "localhost"}, "stg": {"HOST": "localhost"}})
        self.assertFalse([x for x in f if x.rule == "ED006"])

    def test_sorted_by_severity(self):
        ranks = [x.severity for x in compare(
            {"dev": {"P_PASSWORD": "x"}, "prod": {"P_PASSWORD": "admin", "N": "1"}})]
        self.assertEqual(ranks[0], "CRITICAL")


# 탐지 결과만 맞으면 충분하지 않다. 출력 경계에서 가짜 비밀값이 드러나지 않는지도 검사한다.
class TestNeverLeaksSecrets(unittest.TestCase):
    def _all_outputs(self):
        outs = []
        for files in (DOTENV, PROPS, YAML):
            for fmt in ("md", "json"):
                _, out = run_cli("compare", *files, "--format", fmt)
                outs.append(out)
        return outs

    def test_no_plaintext_secret_in_any_output(self):
        for out in self._all_outputs():
            for s in FAKE_SECRETS:
                self.assertNotIn(s, out, f"평문 노출: {s}")

    def test_url_userinfo_not_leaked(self):
        _, out = run_cli("compare", *DOTENV, "--format", "json")
        self.assertNotIn("app:FAKE", out)
        self.assertIn("***@", out)

    def test_url_query_credentials_never_appear_in_report(self):
        envs = {"dev": {"DB_URL": "postgres://host/db?password=dev-placeholder&sslmode=verify-full"},
                "prod": {"DB_URL": "postgres://host/db?%70assword=prod-placeholder&sig=example-sig"}}
        report = build_report(list(envs), compare(envs))
        for text in (to_json(report), to_markdown(report)):
            for secret in ("dev-placeholder", "prod-placeholder", "example-sig"):
                self.assertNotIn(secret, text)
            self.assertIn("sslmode=verify-full", text)
            self.assertIn("password=***", text)

    def test_report_via_api(self):
        report = build_report(["dev", "prod"], compare({"dev": {"X_TOKEN": "tok-secret-9"},
                                                         "prod": {"X_TOKEN": "tok-secret-9"}}))
        for text in (to_json(report), to_markdown(report)):
            self.assertNotIn("tok-secret-9", text)


# 실제 엔트리포인트를 통해 종료 코드, 환경 라벨 오류 및 표기 방식을 함께 확인한다.
class TestSamplesAndCli(unittest.TestCase):
    def test_dotenv_expected_findings(self):
        _, out = run_cli("compare", *DOTENV, "--format", "json")
        rep = json.loads(out)
        rules = {f["rule"] for f in rep["findings"]}
        self.assertTrue({"ED001", "ED002", "ED003", "ED005", "ED006", "ED007"} <= rules)
        self.assertEqual(rep["summary"]["total"], len(rep["findings"]))

    def test_exit_codes(self):
        self.assertEqual(run_cli("compare", *DOTENV)[0], 0)
        self.assertEqual(run_cli("compare", *DOTENV, "--fail-on", "critical")[0], 1)
        clean = [str(S / "dotenv" / "stg.env")] * 1
        self.assertEqual(main(["compare", *clean]), 2)  # 파일 1개는 오류
        self.assertEqual(main(["compare", "nope-a.env", "nope-b.env"]), 2)

    def test_duplicate_label_error(self):
        self.assertEqual(main(["compare", DOTENV[0], DOTENV[0]]), 2)

    def test_markdown_has_notice(self):
        _, out = run_cli("compare", *YAML)
        self.assertIn("평문으로 출력되지 않습니다", out)


if __name__ == "__main__":
    unittest.main()
