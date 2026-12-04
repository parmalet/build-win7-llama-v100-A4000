#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
方案 C（2026-12-04）：把 v1.0.0 的 mmq-few.cu 外层守卫改成 `#if 0`，
强制走文件末尾的 stub 分支（ggml_cuda_should_use_mmq_few 恒返回 false）。

目的：
  CUDA 11.4.3 的 nvcc + MSVC v142 在编译 mmq-few.cu 的 cp.async / MMA 段时，
  大量 `static constexpr __host__ __device__` 链式调用 + static_assert 会报
  "expression must have a constant value"（11.8 才修复）。
  改成 `#if 0` 后：
    - 文件仍参与编译 -> 两个导出函数仍有定义 -> 链接不断（不同于从 GLOB 排除）；
    - constexpr 段被预处理跳过 -> 11.4.3 编译通过；
    - 调用点经 should_use_mmq_few 恒 false 自动回落到 MMVQ/MMQ 常规路径；
    - few-row 只优化 batch 2-24，冒烟/单请求 (-np 1) 用不到，性能零损失。

用法：
  python win7-mmq-few-stub.py <llama.cpp-src-dir>

幂等：重复运行不会重复改写；自带 stub 分支完整性自检。
"""
import sys
from pathlib import Path

OLD = "#if !defined(GGML_USE_HIP) && !defined(GGML_USE_MUSA)"
MARKER = "#if 0  /* scheme-C-stub: nvcc11.4 constexpr workaround (Win7 2026-12-04) */"
STUB_SIGN = "few-row MMQ is not supported on HIP or MUSA"

# stub 分支里应有 should_use_mmq_few 返回 false —— 用它确认守卫改写后回落路径仍在
STUB_RET_FALSE = "return false;"


def fail(msg: str, code: int = 1):
    print("[mmq-few-stub] FAIL: " + msg)
    sys.exit(code)


def self_check(txt: str):
    """确认 stub 分支完整（否则链接/回落会出问题）。"""
    if STUB_SIGN not in txt:
        fail("stub branch marker not found: '%s' (wrong source layout?)" % STUB_SIGN, 5)
    # 确认 should_use_mmq_few 的 stub 版本返回 false
    idx = txt.find("bool ggml_cuda_should_use_mmq_few")
    if idx < 0:
        fail("ggml_cuda_should_use_mmq_few definition not found", 6)
    tail = txt[idx:idx + 400]
    if STUB_RET_FALSE not in tail:
        fail("stub should_use_mmq_few does not return false", 7)
    print("[mmq-few-stub] SELF-CHECK OK: stub branch present, should_use_mmq_few -> false.")


def main():
    if len(sys.argv) < 2:
        fail("usage: win7-mmq-few-stub.py <llama.cpp-src-dir>", 2)

    root = Path(sys.argv[1])
    target = root / "ggml" / "src" / "ggml-cuda" / "mmq-few.cu"
    if not target.is_file():
        fail("mmq-few.cu not found: %s" % target, 3)

    raw = target.read_text(encoding="utf-8")
    lines = raw.splitlines(keepends=True)

    # 幂等：已打过补丁则跳过改写，只做自检
    if any(MARKER in ln for ln in lines):
        print("[mmq-few-stub] ALREADY PATCHED (idempotent): outer guard is #if 0.")
        self_check(raw)
        return

    # 精确定位外层守卫整行：#else / #endif 行带前缀，strip 后不会等于 OLD，故唯一命中。
    hits = [i for i, ln in enumerate(lines) if ln.strip() == OLD]
    if len(hits) != 1:
        fail("expected exactly 1 outer guard line '%s', found %d at %s"
             % (OLD, len(hits), [h + 1 for h in hits]), 4)

    i = hits[0]
    eol = "\r\n" if lines[i].endswith("\r\n") else "\n"
    indent = lines[i][:len(lines[i]) - len(lines[i].lstrip())]
    lines[i] = "%s%s%s" % (indent, MARKER, eol)
    target.write_text("".join(lines), encoding="utf-8", newline="")
    print("[mmq-few-stub] PATCHED line %d: outer guard -> #if 0 (constexpr path skipped)." % (i + 1))

    # 回读自检
    self_check(target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
