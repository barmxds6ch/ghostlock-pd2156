# PD2156 GhostLock Exploit（vivo Y76s / MT6833 / Linux 4.14.186+）

CVE-2026-43499（GhostLock，futex PI UAF）在 **vivo Y76s（PD2156，MT6833 / 天玑700，
Android 11，内核 `4.14.186+`）** 上获取 root shell 的实现。

## 免责声明

本项目仅用于**授权的安全研究与教育目的**。请勿在非本人所有或未获明确授权的设备上运行。
运行利用可能导致内核崩溃、设备重启、数据丢失、变砖、保修失效或法律风险；
作者不承担任何滥用或损失的责任。

## AI 辅助适配声明

本 exp 由 **AI（DeepSeek Harness agent）辅助完成适配与重构**，不是经过人工逐行审计的
生产级工具。使用前请自行审查全部代码（设备偏移、UAF 链时序、fake-PGD 内存布局等）；
AI 生成的代码可能存在错误或只适用于特定固件，运行后果自负。

## 环境与效果

- 目标：vivo Y76s / PD2156 / MT6833 / Android 11 / kernel `4.14.186+` / PD2156_A_5.22.30
- 效果：`uid=0` root shell，SELinux `Permissive`；shell 运行在**动态注入的 `u:r:ksu:s0` 域**
- 所有修改均为 RAM 内临时补丁，**重启后完全恢复**

## 构建

需要 Android NDK（clang）。构建前需存在 `policy/policy_ksu.bin.gz`（仓库自带，gzip 压缩的 `u:r:ksu:s0` 策略，
运行时解压后加载；由 PD2156_A_5.22.30 工厂策略改名生成）：

```bash
cd path/to/this/project
mkdir -p build
NDK=/usr/lib/android-sdk/ndk/29.0.14206865
TC=$NDK/toolchains/llvm/prebuilt/linux-x86_64
$TC/bin/aarch64-linux-android30-clang --target=aarch64-linux-android30 \
  --sysroot=$TC/sysroot -I. -Isrc -Itargets/pd2156 \
  -DTARGET_CONFIG_H='"targets/pd2156/target.h"' \
  -O2 -fPIE -pie -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function \
  src/entry.c src/rootchain.c src/slide.c src/util.c src/policy_blob.S \
  -o build/libpayload.so -lz
```

## 运行

```bash
cd path/to/this/project
adb push build/libpayload.so /data/local/tmp/ghostlock_payload
adb shell chmod 755 /data/local/tmp/ghostlock_payload
adb shell /data/local/tmp/ghostlock_payload rootloop /data/local/tmp
```

## 说明

- 采用**动态策略注入**：第一次 chain hit 提权并置 permissive；
  第二次 chain hit 打补丁绕过 vendor 的策略重载门禁，然后加载**内嵌的策略**
  （`u:r:ksu:s0`，permissive），最后通过 `/proc/self/attr/exec` 让 `sh -i` 在
  `u:r:ksu:s0` 下执行。
- 注入失败时不再尝试其它域，保持当前域（仍 uid=0 + permissive）。
- 单个 boot 内每个阶段最多 8 次 chain 尝试；全部 miss 时 `adb reboot` 后重跑。
- 内嵌策略与设备固件绑定（`policy/policy_ksu.bin.gz` 由 PD2156_A_5.22.30 工厂策略改名并 gzip 压缩）；
  不同固件/内核需重新提取偏移与策略。

## License

**AGPL-3.0-only**，完整文本见 [LICENSE](LICENSE)。
第三方归属与修改说明见 [NOTICE](NOTICE)；Apache-2.0 全文见
[LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)。
本仓库即 `build/libpayload.so` 的对应源码（Corresponding Source）。
