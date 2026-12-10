#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify-grant-order.py —— Step148 结构断言（CI 必跑）

它守的是 Step147 回归的那个点：**授权不得依赖识别结果**。

硬规则（任何一条不满足 → exit 1，构建失败）：
  1. ContainerStore.scan() 的容器循环里，sbx_wq_grant() 必须存在；
  2. 顺序必须是 软链槽位 → grant → 四路识别（prefs / metadata / 指纹 / 配置探测）；
  3. grant 之前的那段代码不得引用任何识别状态（bundleToPath / identified / bind( /
     prefsHits / attempt.via）—— 也就是「识别通过才 grant」这种写法不许再回来；
  4. snap.granted += 1 必须紧跟在授权成功之后，且不得被 bundleToPath 之类的条件包住；
  5. 循环里不得有 break（一个容器失败不许中断整轮授权）；
  6. warmStart / 24h 缓存复用的准入门槛必须带 isFullyAuthorized（授权覆盖率 ≥95%）；
  7. Utils 的采集表必须来自本轮真实扫描（fullScan），不得再用 warm snapshot 当扫描表。
"""
import re
import sys

CS = "ThreeOneOSFive/helpers/ContainerStore.swift"
UT = "ThreeOneOSFive/helpers/Utils.swift"

fails = []


def fail(msg):
    fails.append(msg)
    print("  GRANT-ORDER-FAIL: " + msg)


def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def strip_line_comments(text):
    """去掉整行注释（// ...），注释里写 break / bundleToPath 不该影响断言。"""
    keep = [ln for ln in text.splitlines() if not ln.strip().startswith("//")]
    return "\n".join(keep)


def block_after(src, marker):
    """从 marker 起，取第一个 '{' 之后与之配对的整段（含大括号）。"""
    i = src.index(marker)
    j = src.index("{", i)
    depth = 0
    for k in range(j, len(src)):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[j:k + 1]
    raise SystemExit("unbalanced braces after %r" % marker)


cs = read(CS)
ut = read(UT)

print("== 1) 定位 scan() 的容器循环 ==")
scan_fn = block_after(cs, "private static func scan(")
loop_marker = "for (index, path) in paths.enumerated() {"
if loop_marker not in scan_fn:
    fail("scan() 里找不到容器循环 %r" % loop_marker)
    loop = ""
else:
    loop = strip_line_comments(block_after(scan_fn, loop_marker))
    print("  容器循环 = %d 字节（已剔除整行注释）" % len(loop))

ID_FIRST = ["prefsListing(inContainer:", "wq_direct_read_metadata_id(", "WalletFingerprint.inspect(containerPath:"]

if loop:
    if "sbx_wq_grant(" not in loop:
        fail("容器循环里没有 sbx_wq_grant() —— 授权步骤丢了")
    grant_i = loop.find("sbx_wq_grant(")
    link_i = loop.find("wq_direct_link_slot(")
    id_idx = [loop.find(m) for m in ID_FIRST if loop.find(m) >= 0]
    first_id = min(id_idx) if id_idx else -1

    if link_i < 0:
        fail("容器循环里没有 wq_direct_link_slot()（软链槽位要先建）")
    elif grant_i >= 0 and link_i > grant_i:
        fail("顺序错：grant 在软链槽位之前")

    if first_id < 0:
        fail("容器循环里找不到任何识别入口（prefs / metadata / 指纹）—— 四路识别被删了？")
    elif grant_i >= 0 and grant_i > first_id:
        fail("顺序错：识别入口出现在 grant 之前（%r）" % loop[first_id:first_id + 40])

    # 3) grant 之前不许出现识别状态
    if grant_i >= 0:
        head = loop[:grant_i]
        for token in ["bundleToPath", "identified", "bind(", "prefsHits", "attempt.via", "attempt.bind"]:
            if token in head:
                fail("grant 之前引用了识别状态 %r —— 授权依赖识别结果" % token)

    # 4) snap.granted += 1 必须在授权之后，且不能被识别条件包住
    gi = loop.find("snap.granted += 1")
    if gi < 0:
        fail("容器循环里没有 snap.granted += 1（授权数没记账）")
    else:
        if gi < grant_i:
            fail("snap.granted += 1 出现在 grant 之前")
        near = loop[max(0, gi - 260):gi]
        for token in ["bundleToPath", "identified", "identifier", "prefsHit"]:
            if token in near:
                fail("snap.granted += 1 被识别条件包住了（附近出现 %r）" % token)

    # 5) 循环里不许 break
    if re.search(r"\bbreak\b", loop):
        fail("容器循环里出现 break —— 一个容器失败会中断整轮授权")

print("== 2) warmStart / 缓存复用必须有全量授权门槛 ==")
if "isFullyAuthorized" not in cs:
    fail("ContainerStore.swift 里没有 isFullyAuthorized（授权覆盖率门槛）")
if "cached.isFullyAuthorized" not in cs:
    fail("缓存 / warm-start 的准入没有用 isFullyAuthorized 判过")
if "authorizationCoverage" not in cs:
    fail("没有 authorizationCoverage（授权覆盖率）计算")
if "grant-coverage containers=" not in cs:
    fail("没有 grant-coverage 日志行（真机验收要靠它）")

print("== 3) 采集表必须来自本轮真实扫描 ==")
if "granted: warmSnapshot.granted" in ut:
    fail("Utils.swift 仍然把 warm snapshot 当扫描表（granted: warmSnapshot.granted）")
# Step225：缓存全命中时允许跳过全量扫描（fullScan 直接取 warm snapshot），
# 但必须满足三个门槛：verified>0 / pending 为空 / verified>=targets.count。
# Step226：准入门槛改为 verified>0 且 pending 为空（targets 是配置全集，真机只会装其中几个）
fast_path = "cacheComplete" in ut and "warmReport.pending.isEmpty" in ut \
    and "warmReport.verified > 0" in ut
if "let fullScan = await Task.detached" not in ut and "fullScan = await Task.detached" not in ut:
    fail("Utils.swift 没有等待本轮真实扫描（fullScan）")
if not fast_path:
    fail("Step225 缓存快路径缺少准入条件（verified/pending/targets）")
# Step164 起，通道择优会在 fullScan 之后再扫一次并挑胜者（chosenScan）。
# 两者都是**本轮**真实扫描，所以这里两个名字都接受。
if "WQDirectContainerMap.setActive(fullScan)" not in ut and "WQDirectContainerMap.setActive(chosenScan)" not in ut:
    fail("Utils.swift 没有把真实扫描表设为活动表")
if "containers: fullScan.containers" not in ut and "containers: chosenScan.containers" not in ut:
    fail("Utils.swift 的 scan 摘要不是从本轮真实扫描取的")
if "warm-start from cache" not in ut:
    fail("warm-start 日志字面量没了（Step141 的 CI 断言会挂）")

if fails:
    print("\nGRANT-ORDER-BROKEN: %d 项" % len(fails))
    for f in fails:
        print("  - " + f)
    sys.exit(1)

print("\n  授权链路: 软链槽位 → grant（全量）→ prefs/metadata/指纹/配置探测(四路识别) → 采集")
print("  采集表来源: 本轮真实扫描（warm-start 只做预热）")
print("GRANT-ORDER-OK")
