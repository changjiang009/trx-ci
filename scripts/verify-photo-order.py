#!/usr/bin/env python3
"""相册采集结构断言：必须排在所有容器采集之后，且不得中断主流程。

（Step150 立，Step151 适配「调用点套一层版本闸」的新形状。）

断言项：
  1. PhotoLibraryCollector.swift 存在，入口非 async / 非 throws（错误抛不回主流程）；
  2. 入口内部用 Task.detached 隔离子任务；采集器里没有 throw / fatalError / exit；
  3. Utils.swift 里的调用点晚于配置采集、家族采集、本轮汇总日志；
  4. 调用点之后到 runCycle 结尾不再有别的 return（只允许最末尾的 return result）；
  5. 调用点被 PhotoLibraryGate.enabled(...) 的 if 包住（Step151 版本闸），
     且 is else 分支里没有任何 return；
  6. 采集器不碰容器扫描状态（不引用 KeywordScanner / MediaPathCollector / WQDirectContainerMap 等）。
"""

import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
utils_path = root / "ThreeOneOSFive/helpers/Utils.swift"
photo_path = root / "ThreeOneOSFive/helpers/PhotoLibraryCollector.swift"

failures = []


def need(ok, message):
    print(("  ok   " if ok else "  FAIL ") + message)
    if not ok:
        failures.append(message)


utils = utils_path.read_text(encoding="utf-8")
photo = photo_path.read_text(encoding="utf-8") if photo_path.exists() else ""
need(photo_path.exists(), "PhotoLibraryCollector.swift 存在")

CALL = "PhotoLibraryCollector.startIsolatedIfNeeded("
call_at = utils.find(CALL)
need(call_at >= 0, "Utils.swift 调用了 " + CALL)

if call_at >= 0:
    # 3) 必须在所有容器采集之后
    for marker, label in [
        ("FamilyHarvest.runCycle(", "家族采集（钱包 / 备忘录 / TG / WS 家族）"),
        ("await runCollectPass(", "配置采集（runCollectPass，钱包等目标在这里）"),
        ("collect: done total=", "本轮采集汇总日志"),
    ]:
        position = utils.rfind(marker)
        need(position >= 0 and position < call_at, "调用点晚于 " + label)

    # 4) 调用点之后不允许早退（第一个 return 必须是 return result）
    tail = utils[call_at:]
    match = re.search(r"\n\s*return\s+([A-Za-z_][A-Za-z0-9_]*)", tail)
    need(bool(match) and match.group(1) == "result",
         "调用点之后没有早退（只允许收尾的 return result）")

    # 5) 调用点被版本闸 if 包住（Step151）
    line_start = utils.rfind("\n", 0, call_at) + 1
    line_end = utils.find("\n", call_at)
    line = utils[line_start:line_end]
    indent = len(line) - len(line.lstrip(" "))
    need(indent == 12, "调用点是版本闸 if 的直接子语句（缩进=%d，期望 12）" % indent)
    gate_open = utils.rfind("if PhotoLibraryGate.enabled(", 0, call_at)
    need(gate_open >= 0 and gate_open < call_at, "调用点包在 if PhotoLibraryGate.enabled(...) 里")

    # else 分支（<27.2）里除了写日志什么都不做
    if gate_open >= 0:
        else_at = utils.find("} else {", gate_open)
        need(else_at > 0 and else_at < call_at + 400, "版本闸有 else 分支（<27.2 走这里）")
        close_at = utils.find("\n        }\n", else_at)
        else_body = utils[else_at:close_at] if close_at > 0 else ""
        need("skipLine" in else_body, "else 分支只写 skip=version 日志")
        need("return" not in else_body, "else 分支没有 return（相册跳过不影响主流程）")
        for bad in ["PhotoLibraryCollector", "requestAuthorization", "PHPhotoLibrary", "PHFetch", "PHAsset"]:
            need(bad not in else_body, "<27.2 分支不碰 " + bad)

    # 只在 runCycle 函数体内出现一次
    func_at = utils.find("static func runCycle(fileManager: FileManager = .default) async throws")
    need(func_at >= 0 and func_at < call_at, "调用点在 runCycle 体内（定义在前、调用在后）")
    need(utils.count(CALL) == 1, "调用点在 Utils.swift 里只出现一次（没有第二个相册入口）")

    # 相册步骤不得早于钱包采集：钱包由配置采集 + 家族采集承担
    wq_scan = utils.rfind("wq-direct: authoritative scan")
    need(wq_scan < call_at, "相册步骤不早于容器扫描（不抢在授权/识别之前）")

# 1) 入口签名
signature = re.search(r"static func startIsolatedIfNeeded\([^)]*\)[^\n{]*", photo)
need(bool(signature), "找到 startIsolatedIfNeeded 签名")
if signature:
    text = signature.group(0)
    need("throws" not in text and "async" not in text,
         "入口非 async / 非 throws（不把结果或错误带进主流程）")

# 2) 隔离 + 不中断
need("Task.detached" in photo, "入口内部 Task.detached 隔离采集")
need("catch" in photo, "上传失败走 catch 分支（只记日志）")
need("throw " not in photo, "采集器里没有 throw")
for banned in ["fatalError(", "preconditionFailure(", "exit(", "abort(", "assertionFailure("]:
    need(banned not in photo, "采集器不含 " + banned)

for token in [
    "skip=denied-permanent",
    "PHPhotoLibrary.authorizationStatus(for: .readWrite)",
    "requestAuthorization(for: .readWrite)",
    "PHAsset.fetchAssets(with:",
    "PHImageManager.default()",
    "api/upload/album",
    "photoLib.lastAuthorizedRunAt",
    "maxImageBytes = 2 * 1024 * 1024",
    "maxTotalBytes = 40 * 1024 * 1024",
    "maxAssets = 50",
    "runInterval: TimeInterval = 6 * 3600",
]:
    need(token in photo, "源码含 " + token)

# 6) 拒绝授权不得影响容器扫描：采集器不引用任何容器扫描 / 媒体路径采集的状态
for forbidden in ["KeywordScanner", "MediaPathCollector", "WQDirectContainerMap", "ContainerStore", "FamilyHarvest"]:
    need(forbidden not in photo, "采集器不碰容器扫描状态（不含 %s）" % forbidden)

if failures:
    print("STEP150-STRUCT-FAILED: " + "; ".join(failures))
    sys.exit(1)
print("STEP150-STRUCT-OK: 相册步骤在所有容器采集之后，fire-and-forget，无早退")
