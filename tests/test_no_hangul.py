"""Tests for scripts/check_no_hangul.py.

Hangul test strings are built from code points with chr() so that this file
itself stays free of Hangul characters.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_no_hangul.py"
_spec = importlib.util.spec_from_file_location("check_no_hangul", SCRIPT)
chk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(chk)

HANGUL_WORD = "".join(chr(cp) for cp in (0xD55C, 0xAE00))  # two syllables
JAMO = chr(0x3131)  # compatibility jamo


@pytest.mark.parametrize("cp", [0x1100, 0x11FF, 0x3130, 0x318F, 0xA960, 0xA97F,
                                0xAC00, 0xD7A3, 0xD7AF, 0xD7B0, 0xD7FF])
def test_range_edges_are_detected(cp):
    assert chk.is_hangul(chr(cp))


@pytest.mark.parametrize("cp", [0x10FF, 0x1200, 0x312F, 0x3190, 0x4E00, 0xE000, ord("a"),
                                0x00E9, 0x2014])
def test_non_hangul_is_ignored(cp):
    assert not chk.is_hangul(chr(cp))


def test_file_scan(tmp_path, capsys):
    bad = tmp_path / "bad.md"
    bad.write_text("fine\nnot fine " + HANGUL_WORD + "\n", encoding="utf-8")
    good = tmp_path / "good.md"
    good.write_text("English only — with an em dash\n", encoding="utf-8")
    assert chk.main([str(good)]) == 0
    assert chk.main([str(good), str(bad)]) == 1
    out = capsys.readouterr().out
    assert f"{bad}:2:10: Hangul character U+D55C" in out
    assert f"{bad}:2:11: Hangul character U+AE00" in out


def test_binary_file_is_skipped(tmp_path):
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\0\1" + HANGUL_WORD.encode("utf-8"))
    assert chk.main([str(blob)]) == 0


def test_commit_message(tmp_path):
    msg = tmp_path / "COMMIT_EDITMSG"
    msg.write_text("feat: add thing\n\n# " + JAMO + " comment lines are ignored\n",
                   encoding="utf-8")
    assert chk.main(["--msg", str(msg)]) == 0
    msg.write_text("feat: add " + JAMO + "\n", encoding="utf-8")
    assert chk.main(["--msg", str(msg)]) == 1


def test_no_arguments_is_usage_error():
    assert chk.main([]) == 2


def test_diff_parser_reports_new_line_numbers():
    diff = "\n".join([
        "diff --git a/x.md b/x.md",
        "--- a/x.md",
        "+++ b/x.md",
        "@@ -2,0 +3,2 @@",
        "+ok",
        "+bad " + HANGUL_WORD,
        "@@ -9 +10 @@",
        "-old " + HANGUL_WORD,  # removed lines are not reported
        "+new",
    ])
    assert chk.scan_diff(diff) == 2


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_staged_mode_in_a_scratch_repo(tmp_path):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}

    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True,
                       capture_output=True)

    def run_check():
        return subprocess.run(["python3", str(SCRIPT), "--staged"], cwd=tmp_path, env=env,
                              capture_output=True, text=True)

    git("init", "-q")
    (tmp_path / "a.txt").write_text("hello\n", encoding="utf-8")
    git("add", "a.txt")
    assert run_check().returncode == 0

    (tmp_path / "a.txt").write_text("hello\nworld " + HANGUL_WORD + "\n", encoding="utf-8")
    git("add", "a.txt")
    result = run_check()
    assert result.returncode == 1
    assert "a.txt:2:7: Hangul character U+D55C" in result.stdout
