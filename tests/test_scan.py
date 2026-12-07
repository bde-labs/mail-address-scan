import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mail_address_scan.scan import (
    check_text,
    classify_value,
    format_display,
    is_ignored,
    is_plain_form,
    scan_text,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
CLI = [sys.executable, "-B", "-m", "mail_address_scan"]


def _run(args, input_bytes=None):
    return subprocess.run(
        CLI + args,
        cwd=str(ROOT),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class TestPlainAndIgnored(unittest.TestCase):
    def test_plain_ten_exits_0(self):
        text = (SAMPLES / "plain-ten.txt").read_text(encoding="utf-8")
        out, code = check_text(text)
        self.assertEqual(code, 0)
        self.assertEqual(out, "plain=10 flagged=0\n")
        proc = _run(["samples/plain-ten.txt"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.decode(), "plain=10 flagged=0\n")
        self.assertEqual(proc.stderr, b"")

    def test_ignored_lines_not_counted(self):
        text = "# ada@example\n\n   \n\t\nada@example\n"
        out, code = check_text(text)
        self.assertEqual(code, 0)
        self.assertEqual(out, "plain=1 flagged=0\n")

    def test_hash_after_space_is_scanned(self):
        text = " # not-ignored\n"
        out, code = check_text(text)
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("line 1 not-plain:  # not-ignored\n"))

    def test_empty_file(self):
        out, code = check_text("")
        self.assertEqual(code, 0)
        self.assertEqual(out, "plain=0 flagged=0\n")


class TestAdvisoryShapes(unittest.TestCase):
    CASES = [
        ("ghsa-85x2-quoted-special.txt", "quoted-special"),
        ("ghsa-8c8m-nested-comment.txt", "comment"),
        ("ghsa-m943-group-comment.txt", "comment"),
        ("ghsa-3q53-domain-comment.txt", "comment"),
        ("domain-space.txt", "domain-shape"),
        ("ghsa-2g53-idn.txt", "domain-shape"),
        ("sigma-idn.txt", "domain-shape"),
        ("domain-c0.txt", "domain-shape"),
        ("two-mailbox.txt", "not-single"),
        ("quoted-local.txt", "quoted-local"),
        ("group-plain.txt", "not-single"),
        ("source-route.txt", "not-single"),
        ("second-angle.txt", "not-single"),
        ("domain-literal.txt", "domain-shape"),
        ("empty-label.txt", "domain-shape"),
        ("not-plain.txt", "not-plain"),
        ("unbalanced-paren.txt", "comment"),
        ("unclosed-quote.txt", "quoted-special"),
    ]

    EXPECTED = {'plain-ten.txt': 'plain=10 flagged=0\n',
     'ghsa-85x2-quoted-special.txt': 'line 1 quoted-special: '
                                     '<"a@evil>"@good>\n'
                                     'plain=0 flagged=1\n',
     'ghsa-8c8m-nested-comment.txt': 'line 1 comment: Victim (x(y) <evil@evil>) '
                                     '<v@victim>\n'
                                     'plain=0 flagged=1\n',
     'ghsa-m943-group-comment.txt': 'line 1 comment: Staff: "Ann;" (x) '
                                    '<ceo@victim>;\n'
                                    'plain=0 flagged=1\n',
     'ghsa-3q53-domain-comment.txt': 'line 1 comment: ceo@victim(x).evil\n'
                                     'plain=0 flagged=1\n',
     'domain-space.txt': 'line 1 domain-shape: ceo@victim .evil\n'
                         'plain=0 flagged=1\n',
     'ghsa-2g53-idn.txt': 'line 1 domain-shape: user@exẞample.example\nplain=0 flagged=1\n',
     'sigma-idn.txt': 'line 1 domain-shape: user@exΣample.example\nplain=0 flagged=1\n',
     'domain-c0.txt': 'line 1 domain-shape: user@exampl\\x01e.example\nplain=0 flagged=1\n',
     'two-mailbox.txt': 'line 1 not-single: ada@example, bob@example\n'
                        'plain=0 flagged=1\n',
     'quoted-local.txt': 'line 1 quoted-local: "user"@example\nplain=0 flagged=1\n',
     'group-plain.txt': 'line 1 not-single: Team: ada@example;\nplain=0 flagged=1\n',
     'source-route.txt': 'line 1 not-single: <@a,@b:user@example>\n'
                         'plain=0 flagged=1\n',
     'second-angle.txt': 'line 1 not-single: <ada@example> <bob@example>\n'
                         'plain=0 flagged=1\n',
     'domain-literal.txt': 'line 1 domain-shape: user@[192.0.2.1]\nplain=0 flagged=1\n',
     'empty-label.txt': 'line 1 domain-shape: user@.example\nplain=0 flagged=1\n',
     'not-plain.txt': 'line 1 not-plain: not-an-address\nplain=0 flagged=1\n',
     'unbalanced-paren.txt': 'line 1 comment: ada@example)\nplain=0 flagged=1\n',
     'unclosed-quote.txt': 'line 1 quoted-special: "ada@example\nplain=0 flagged=1\n'}

    def test_each_sample_one_id(self):
        for name, expected in self.CASES:
            with self.subTest(name=name):
                raw = (SAMPLES / name).read_bytes()
                text = raw.decode("utf-8")
                findings, plain, flagged = scan_text(text)
                self.assertEqual(plain, 0, name)
                self.assertEqual(flagged, 1, name)
                self.assertEqual(len(findings), 1, name)
                self.assertTrue(
                    findings[0].startswith("line 1 " + expected + ": "),
                    findings[0],
                )
                out, code = check_text(text)
                self.assertEqual(code, 1)
                self.assertEqual(out, self.EXPECTED[name])
                proc = _run(["samples/" + name])
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stdout.decode("utf-8"), self.EXPECTED[name])
                self.assertEqual(proc.stderr, b"")


class TestDisplayAndPriority(unittest.TestCase):
    def test_c0_escaped_in_display(self):
        value = "user@exampl\x01e.example"
        self.assertEqual(format_display(value), "user@exampl\\x01e.example")
        out, code = check_text(value + "\n")
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "line 1 domain-shape: user@exampl\\x01e.example\nplain=0 flagged=1\n",
        )

    def test_truncate_sixty_source_chars(self):
        value = "a" * 70 + "@example"
        # this is not-plain or... local is 70 a's, still atext, domain example.com
        # actually this IS plain form (local is atext atoms). skip.
        value = "not-plain-" + ("x" * 80)
        disp = format_display(value)
        self.assertEqual(len(value[:60]), 60)
        self.assertEqual(disp, value[:60])
        self.assertEqual(len(disp), 60)

    def test_priority_comment_over_quoted_special(self):
        # GHSA-m943 shape: comment wins over quoted special and group
        self.assertEqual(
            classify_value('Staff: "Ann;" (x) <ceo@victim>;'),
            "comment",
        )

    def test_line_numbers_include_ignored(self):
        text = "# skip\n\nada@example, bob@example\n"
        findings, plain, flagged = scan_text(text)
        self.assertEqual(plain, 0)
        self.assertEqual(flagged, 1)
        self.assertTrue(findings[0].startswith("line 3 not-single: "))

    def test_crlf(self):
        text = "ada@example\r\nbob@example\r\n"
        out, code = check_text(text)
        self.assertEqual(code, 0)
        self.assertEqual(out, "plain=2 flagged=0\n")


class TestCliErrors(unittest.TestCase):
    def test_not_utf8_exits_2(self):
        # Do not commit a non-UTF-8 fixture.
        proc = _run(["-"], input_bytes=b"ada@example\n\xff")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.stderr.decode(), "error: not UTF-8\n")

    def test_no_args_exits_2(self):
        proc = _run([])
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.stderr.decode(), "error: expected FILE\n")

    def test_option_like_path_exits_2(self):
        proc = _run(["--help"])
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.stderr.decode(), "error: expected FILE\n")

    def test_missing_exits_2(self):
        proc = _run(["samples/does-not-exist.txt"])
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.stderr.decode(), "error: missing\n")

    def test_directory_exits_2(self):
        proc = _run(["samples"])
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.stderr.decode(), "error: not a file\n")

    def test_stdin_plain(self):
        proc = _run(["-"], input_bytes=b"ada@example\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.decode(), "plain=1 flagged=0\n")

    def test_too_large_stdin(self):
        # 1,048,577 bytes, no file written
        proc = _run(["-"], input_bytes=b"a" * (1048576 + 1))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.stderr.decode(), "error: too large\n")


class TestFuzz(unittest.TestCase):
    def test_seeded_random_short_inputs(self):
        import random

        rng = random.Random(186)
        alphabet = (
            "abc@<>(),;:.\\\"' \t#[]+"
            + "".join(chr(i) for i in range(32))
            + "\u1e9e\u03a3"
        )
        for _ in range(2000):
            n = rng.randint(0, 40)
            text = "".join(rng.choice(alphabet) for _ in range(n))
            # may include newlines
            if rng.random() < 0.3:
                text = text + "\n" + "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 20)))
            try:
                out, code = check_text(text)
            except Exception as exc:  # pragma: no cover
                self.fail("crash on {!r}: {}".format(text, exc))
            self.assertIn(code, (0, 1))
            self.assertTrue(out.endswith("\n"))
            self.assertIn("plain=", out.splitlines()[-1])


if __name__ == "__main__":
    unittest.main()
