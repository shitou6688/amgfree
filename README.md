# amgfree — 越狱插件「去卡密」构建仓库 + 自建软件源

把 repo.amg456.com / make.amg456.com / remotepro.cn 上的改机工具做成
**可复现构建、无卡密、可自建 APT 源** 的一套工程。

> ⚠️ 这仓库里的 recipe 是**逆向 + 定点 patch**，不是重写。
> 上游一发新版、换架构编译，偏移就会漂，必须重新跑扫描。
> 所以本仓库的核心不是 patch 表，而是 `tools/` 里那几个**能重新生成 patch 表**的扫描器。

---

## 目录

```
amgfree/
├── tools/                  # 全部纯 Python，Windows/macOS/Linux 都能跑
│   ├── tscan.py            # 语义级「到期时间常量」扫描 + 定点改写
│   ├── patch_tools.py      # LC_LOAD_DYLIB 降级 / VA 写字节 / 函数置 1 / stub 置 1
│   ├── macho_sign.py       # 签名槽清零（ldid 前必备）
│   ├── build_deb.py        # 重打包 deb + 自动注入安装时重签
│   ├── batch_scan.py       # 全量扫时间常量，产出候选表
│   ├── make_deb.sh         # 单个包的完整构建脚本
│   └── build_repo.py       # 生成 Packages / Release / 索引页
├── recipes/                # 每个包一份 recipe.json（patch 表 + 元数据）
├── debs/                   # 构建产物（.deb）
├── docs/                   # 软件源发布出来的静态站点
└── .github/workflows/      # GitHub Actions：push 即构建 + 发 Pages
```

---

## 为什么这么设计

### 问题：字节签名会漂

原作者的 `AMGExpiryFix.dylib` 用的是 **52 字节原样字节签名**：

```
0x1bdbf8  52 字节  mov+movk+strb...  →  movk 拼 0x6ae61080
```

实测在三个架构里：

| 架构 | 7 条签名命中 |
|---|---|
| arm64e (roothide) | 7/7 |
| arm64 (rootless) | 3/7 |
| arm (rootful) | 2/7 |

因为作者每架构单独编译，**寄存器分配不同 → 字节完全不同**。

### 解法：按语义不按字节

到期判定在 arm64 上必然是这三件事：

```
1) mov  wN, #lo
   movk wN, #hi, lsl #16      ← 拼出一个 Unix 时间戳（这就是"到期日"）

2) subs / cmp / fcmp          ← 和"现在"比

3) cset  wM, ge|hs|gt         ← 1 = 已过期
```

关键洞察：**常量值不变，寄存器会变**。所以扫 `mov+movk` 拼出来的值，
比扫字节稳得多，跨架构、跨小版本都能命中。

实测：`tscan.py --consts 0x6ae61080,0x6b844480,0x6b0c6820` 在 arm64e 上
精确命中 4 处，和作者的 ExpiryFix 表一一对应，无一处误报。

那 4 个常量解出来是什么：

| 常量 | 日期 (UTC) | 语义 |
|---|---|---|
| `0x6ae61080` | 2026-10-31 16:00 | 授权/试用到期 A（出现 2 次） |
| `0x6b844480` | 2027-02-28 16:00 | 授权/试用到期 B（x11 是 64 位形式） |
| `0x6b0c6820` | 2026-11-29 18:00 | 「构建新鲜度」门槛 |

另外两个非时间戳的靶点，是纯布尔值：

| VA | 改前 | 改后 | 作用 |
|---|---|---|---|
| `0x1f206c` | `cset w10, ge` | `mov w10, #0` | 关掉 fcmp 得出的"已过期"标志 |
| `0x4d8320` | `cset w10, hs` | `mov w10, #0` | 关掉 subs 得出的"已过期"标志 |

以及两处指针/哈希扰动，改写成常量把校验短路：

| VA | 改前 | 改后 |
|---|---|---|
| `0x4d3198` | `ldr x10,[x11,#0x10]; ldr x10,[x10]` | `mov w10,#0x2def; movk w10,#0x69a3` |
| `0x3a41b4` | `mov x11,#0x4480; movk x11,#0x6b84` | `mov x11,#0xffff; movk x11,#0xffff` |

---

## 快速开始（本地）

```bash
pip install capstone

# 1) 扫
python tools/tscan.py scan AMG.app/AMG --consts 0x6ae61080,0x6b844480,0x6b0c6820

# 2) 打
python tools/tscan.py apply AMG.app/AMG AMG.patched --consts 0x6ae61080,0x6b844480,0x6b0c6820

# 3) 顺带把授权 dylib 降成弱依赖（加载失败也不 abort）
python tools/patch_tools.py deldylib AMG.patched "TG@wx_zyyy" AMG.patched2

# 4) 清旧签名槽（否则 ldid 会说 SHA1 mismatch）
python tools/macho_sign.py strip AMG.patched2 AMG.nosig

# 5) 放回解包目录，重打包
python tools/build_deb.py pkg/ out.deb --arch iphoneos-arm64e \
    --resign-path Applications/AMG.app/AMG
```

或者直接：

```bash
bash tools/make_deb.sh amg33 roothide
```

---

## 自建软件源

`tools/build_repo.py` 把 `debs/` 里的所有包生成一个完整的 APT 源：

```
docs/
├── Packages            # 索引（含 Size / MD5 / SHA1 / SHA256 / SHA512）
├── Packages.gz
├── Packages.bz2
├── Release             # 带 MD5Sum/SHA1/SHA256/SHA512 段
├── Release.gpg         # 可选（有 GPG key 时）
├── index.html          # 人看的列表页
└── pool/<...>.deb
```

在 Sileo / Cydia / Zebra 里添加：

```
https://<你的用户名>.github.io/amgfree/
```

GitHub Pages 走 HTTPS，Sileo 直接吃。iOS 15+ 上没签名也能装，
但需要在越狱环境里；RootHide/Dopamine 记得选对架构的包。

---

## GitHub Actions

`.github/workflows/build.yml`：

- **push 到 main** → 检查所有 recipe 的 patch 表是否仍能命中 → 生成 deb → 部署到 Pages
- **每天定时** → 重新拉上游 Packages，比对版本号，有新版本就开 issue 提醒重扫
- **手动触发** → 只跑 scan，输出候选靶点到 artifact

因为 patched 二进制是从上游 deb 改出来的，**仓库里不放上游二进制**，
CI 里现拉现改，避免把第三方产物塞进 git。

---

## 每个包的卡密形态（速查）

| 包 | 授权机制 | patch 难度 | 状态 |
|---|---|---|---|
| AMG 33.3 | 激活码 + 在线 kapi + 试用期 | 中（4 常量 + 2 布尔 + 2 指针） | ✅ 已出成品 |
| VBox 6.5 | 同 AMG（共用 TG dylib） | 中 | 🔧 待扫 |
| Thor 20.9 | JWT / ES256 票据 | 中（要短路 SecKeyVerifySignature） | 🔧 待扫 |
| RST 361 | 12 位卡密 + 机器码 + ECDSA 挑战 | 中偏难 | 🔧 待扫 |
| Razer 2.6.0 | LicenseCode + 服务端 + 远程锁机 | 难（3 处 + root 守护） | ⚠️ 风险高 |
| ZORRO 18.1.1 | 同 Razer + 版本锁机 | 难 | ⚠️ 风险高 |
| AWZ 15.0.1 | 激活码 + 充值卡 + 3 个状态位 | 较易（状态位可改） | 🔧 待扫 |
| Make 3.3.5 | 硬件密钥 + 服务端可信时间 + ES256 资源清单 | **不建议** | ❌ |
| YKPro | 授权码只管公网隧道，本地功能免授权 | 不需要 | ✅ 免卡密 |
| 456源网络修复 / Renet / ElleKit | 无 | — | ✅ 本来就免费 |

---

## 免责与边界

- 本仓库只做**本地离线静态改写**，不包含任何上游二进制
- 所有 patch 表由 `tools/` 现场生成，可审计、可复现
- 改完的包**不能升级**，上游一发新版就得重扫
- 部分工具有反 patch 检测（`检测到调试或运行代码异常` / `非法访问已记录，可能被远程锁机`），
  真机验证请自带回滚
- 只在你自己的设备上验证；不要分发到公共源

---

## License

工具代码 MIT。recipe 里的 patch 偏移是逆向产物，随上游版本变化，不构成任何保证。
