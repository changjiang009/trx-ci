#!/usr/bin/env python3
"""Step151 结构断言：相册按版本分流 —— iOS < 27.2 完全不碰 PHPhotoLibrary。

断言项：
  1. PhotoLibraryGate 存在且是纯版本闸（27.2 写死，两个日志字面量够长进 __cstring）；
  2. 调用点：版本判断在相册调用之前；<27.2 分支里没有任何相册调用 / 授权 / 弹框；
  3. 采集器双保险：startIsolatedIfNeeded / runIsolated 里的版本闸都在第一次 Photos 调用之前；
  4. 拒绝分支（denied / restricted）：只 markDenied + 一行 skip=denied-permanent + return，
     没有 throw / fatalError，也不会 return 主流程；
  5. 相册调用仍晚于 collect: done；调用点之后只有 return result；
  6. POC 的现有版本闸原样不动（App.swift / MediaPathCollector 的 27.2 判定）。
"""

import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
utils_path = root / "ThreeOneOSFive/helpers/Utils.swift"
photo_path = root / "ThreeOneOSFive/helpers/PhotoLibraryCollector.swift"
app_path = root / "ThreeOneOSFive/App.swift"
mpc_path = root / "ThreeOneOSFive/helpers/MediaPathCollector.swift"

failures = []


def need(ok, message):
    print(("  ok   " if ok else "  FAIL ") + message)
    if not ok:
        failures.append(message)


def func_body(text, signature):
    """按花括号配对取出函数体（含首尾大括号），找不到返回空串。"""
    i = text.find(signature)
    if i < 0:
        return ""
    j = text.find("{", i)
    if j < 0:
        return ""
    depth = 0
    for k in range(j, len(text)):
        ch = text[k]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[j:k + 1]
    return ""


utils = utils_path.read_text(encoding="utf-8")
photo = photo_path.read_text(encoding="utf-8")
app = app_path.read_text(encoding="utf-8")
mpc = mpc_path.read_text(encoding="utf-8")

# ---------------------------------------------------------------- 1) 版本闸本身
need("enum PhotoLibraryGate" in photo, "PhotoLibraryGate 存在（纯版本闸）")
gate_head = photo.split("enum PhotoLibraryCollector")[0]
need("enum PhotoLibraryGate" in gate_head, "版本闸声明在采集器之前")
need("static let majorVersion = 27" in gate_head, "分流主版本写死 27")
need("static let minorVersion = 2" in gate_head, "分流次版本写死 2")
need('static let gateLogPrefix = "photo-lib: gate version=27.2.x enabled="' in gate_head,
     "日志字面量 photo-lib: gate version=27.2.x enabled=")
need('static let skipLine = "photo-lib: skip=version(<27.2, POC handles)"' in gate_head,
     "日志字面量 photo-lib: skip=version(<27.2, POC handles)")
need("gateLogPrefix + (on ? \"1\" : \"0\")" in photo, "gate 日志按 enabled=1|0 输出")
# 版本闸不碰 Photos：删掉注释后不该出现 Photos 符号
gate_code = re.sub(r"//[^\n]*", "", gate_head.split("enum PhotoLibraryGate")[1])
for bad in ["PHPhotoLibrary.", "PHAsset", "PHFetch", "PHImageManager", "requestAuthorization"]:
    need(bad not in gate_code, "版本闸本体不碰 " + bad)

# ---------------------------------------------------------------- 2) 调用点
CALL = "PhotoLibraryCollector.startIsolatedIfNeeded("
GATE_AT_CALL = "PhotoLibraryGate.enabled(photoOSV)"
gate_at = utils.find(GATE_AT_CALL)
call_at = utils.find(CALL)
done_at = utils.find("collect: done total=")
need(gate_at >= 0, "调用点做了版本判断 " + GATE_AT_CALL)
need(call_at >= 0, "Utils.swift 调用 " + CALL)
need(utils.count(CALL) == 1, "相册入口只有一个调用点")
need(0 <= done_at < gate_at, "版本判断晚于 collect: done（相册仍在所有容器采集之后）")
need(0 <= gate_at < call_at, "版本判断在相册调用之前（调用点闸）")
need(done_at < call_at, "相册调用晚于 collect: done")

gate_log_at = utils.find("PhotoLibraryGate.gateLog(photoOSV)")
need(0 <= gate_log_at < call_at, "gate 日志在相册调用之前（现场先看到 enabled=1|0）")

anchor = utils.find("if PhotoLibraryGate.enabled(photoOSV) {")
need(anchor >= 0, "调用点是 if PhotoLibraryGate.enabled(photoOSV) 分流")
if anchor >= 0:
    else_at = utils.find("} else {", anchor)
    need(else_at > anchor, "版本闸有 else 分支（<27.2 走这里）")
    close_at = utils.find("\n        }\n", else_at)
    else_body = utils[else_at:close_at] if close_at > anchor else ""
    then_body = utils[anchor:else_at] if else_at > anchor else ""
    need(CALL in then_body, ">=27.2 分支才调用采集器")
    need(CALL not in else_body, "<27.2 分支完全不调用 PhotoLibraryCollector")
    for bad in ["requestAuthorization", "PHPhotoLibrary", "PHFetch", "PHAsset", "PhotoLibraryCollector"]:
        need(bad not in else_body, "<27.2 分支不碰 " + bad + "（不授权、不弹框、不 fetch）")
    need("skipLine" in else_body, "<27.2 分支只写一行 skip=version 日志")
    need("return" not in else_body, "<27.2 分支没有 return 主流程（只跳过相册）")
    # else 分支之后到函数结束只允许 return result
    after_else = utils[close_at:] if close_at > 0 else ""
    m = re.search(r"\n\s*return\s+([A-Za-z_][A-Za-z0-9_]*)", after_else)
    need(bool(m) and m.group(1) == "result", "相册块之后只有 return result（拒绝也不早退）")

# ---------------------------------------------------------------- 3) 采集器双保险
start_body = func_body(photo, "static func startIsolatedIfNeeded(")
need(bool(start_body), "取到 startIsolatedIfNeeded 函数体")
need("guard PhotoLibraryGate.enabled(ios) else {" in start_body, "入口兜一层版本校验（双保险）")
need("skipLine" in start_body, "入口版本闸写 skip=version 日志")
gate_pos = start_body.find("PhotoLibraryGate.enabled(ios)")
need(0 <= gate_pos < start_body.find("Task.detached"), "版本闸在 Task.detached 之前（<27.2 不起任务）")
need(start_body.find("isEnabled") > gate_pos, "版本闸在开关判断之前（<27.2 先按版本退出）")
need(start_body.count("await runIsolated(") == 1, "runIsolated 只从版本闸之后起一次")

run_body = func_body(photo, "static func runIsolated(")
need(bool(run_body), "取到 runIsolated 函数体")
need("guard PhotoLibraryGate.enabled(ios) else {" in run_body, "采集体入口再兜一层版本校验（第三道）")
run_gate = run_body.find("PhotoLibraryGate.enabled(ios)")
auth_positions = [p for p in [run_body.find("currentStatus()"), run_body.find("requestAuthorization()")] if p >= 0]
need(bool(auth_positions), "采集体里能找到 currentStatus() / requestAuthorization()")
if auth_positions:
    need(run_gate < min(auth_positions), "版本判断在 requestAuthorization / authorizationStatus 之前")

# ---------------------------------------------------------------- 4) 拒绝分支
denied = re.search(r"case \.denied, \.restricted:(.*?)\n\s*case ", run_body, re.S)
need(bool(denied), "找到 denied / restricted 分支")
if denied:
    body = denied.group(1)
    need("skip=denied-permanent" in body, "拒绝分支写 skip=denied-permanent（永久跳过）")
    need("markDenied(" in body, "拒绝分支只落 UserDefaults 标记")
    need("return" in body, "拒绝分支 return（只结束相册这个隔离任务）")
    for bad in ["throw", "fatalError", "exit(", "abort(", "requestAuthorization"]:
        need(bad not in body, "拒绝分支不含 " + bad)
    need("PHAsset" not in body and "PHFetch" not in body, "拒绝分支不 fetch 相册")

# 拒绝分支之后不得有 return 主流程的语句：runIsolated 是 async 隔离任务，主流程在 Utils
need("static func runIsolated(iosVersion: String, ios: OperatingSystemVersion) async" in photo,
     "runIsolated 是 async 隔离任务（return 只结束它自己）")
need(photo.count("await runIsolated(") == 1, "runIsolated 只有 Task.detached 里一个调用点")

# ---------------------------------------------------------------- 5) 全景顺序
# 授权只可能从被闸后的路径发起：文件里 requestAuthorization() 的调用点落在 runIsolated 内、
# 且位于第三道版本闸之后（定义本身当然在文件更前面）。
need(run_gate < run_body.find("await requestAuthorization()"), "requestAuthorization() 调用落在版本闸之后")
need(photo.count("await requestAuthorization()") == 1, "全仓只有 runIsolated 里一处 requestAuthorization() 调用")

# ---------------------------------------------------------------- 6) POC 版本闸原样
need("static func exportsImages(ios version: OperatingSystemVersion) -> Bool" in mpc,
     "POC 出图判定 exportsImages 还在（MediaPathCollector）")
need("return version.majorVersion == 27 && version.minorVersion >= 2" in mpc,
     "POC 版本闸原样（27.2+ 才由 MediaPathCollector 直出 DCIM）")
# Step221：POC 只在 26+ 跑。旧的 "<27" 条件把 15/16/17/18 也算进去了，
# 那些版本走老管线（apptrace），dlopen 私有 MediaAnalysis 会在启动后崩掉整轮采集。
need("if v.majorVersion >= 26 && (v.majorVersion < 27 || v.minorVersion <= 2)" in app,
     "POC 版本闸（App.swift：26–27.2.x 才跑 MediaAnalysisRace）")

if failures:
    print("STEP151-STRUCT-FAILED: " + "; ".join(failures))
    sys.exit(1)
print("STEP151-STRUCT-OK: <27.2 不碰 PHPhotoLibrary，>=27.2 才授权；拒绝分支不早退主流程")
