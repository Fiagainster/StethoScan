# StethoScan · 隐写前置分诊工具

> 拖一个文件进来，几秒内告诉你：它真实是什么、可疑在哪、下一步该点哪个工具 —— 以及哪些路已经走死了。

版本：设计方案 v0.2（已落地）
日期：2026-11-27

> **落地后与 v0.1 的三处偏差**（以实际代码为准，下文保留原始推演）：
> 1. 名字定为 **StethoScan**（听诊 + 扫描），不用"路标"。GUI 产物 `StethoScan.exe`，CLI 为 `stethoscan-cli.exe`（Windows 文件名不分大小写，两者不能同名）。
> 2. **不集成外部工具**，改为只探测 + 指路。`rules/tools.toml` 由使用者自己填路径，装法写进 `README.md`。程序不下载、不捆绑任何第三方二进制。
> 3. 新增**格式无关兜底层**（`probes/generic.rs`）：内嵌 zlib 流、超大填充、熵塌陷。认不出的容器也照查，这是"泛化能力"的兜底。
>
> **v0.3 补充（实测纠偏）**：指路不能只给"通用提取命令"，得给**能一次出结果的那条**。起因是 BitcoinPay.png：PNG 后面挂着 159.8 KB 的 RAR5——实测这 159.8 KB 是**4 个 RAR5 首尾相接**，binwalk 的四段定位全部正确，只是它的 RAR5 提取器不支持、四条 extraction failed、零产物；而 `7z x` 能解但只解第一个包。两个工具各对一半。因此新增 `probes/extract.rs`，不做「RAR5 特例」，而是**先认族再选模板**：Archive（ZIP/RAR4/RAR5/7z，7z 能跳过前缀 → 先 `7z x` 整文件，多包时给按签名切段的命令）、Stream（gzip/bzip2/xz/zstd/PDF，单流必须从头解 → 先切后解）、Image（PNG/JPEG/GIF/BMP/WEBP/TIFF，图套图 → 切出来直接看，不推 binwalk）、Audio（WAV/MP3/FLAC/OGG/M4A，音套音 → 切出来听 + 看频谱）、Text（base64/hex/明文 → 切出来并给解一层编码的命令）、Unknown（切 + binwalk 兜底）。这套规则收敛了 L0 尾随、PNG `after_iend`、GIF `trailing`、gzip 尾随四处。
>
> **v0.4 补充（链路评测驱动）**：拿 NSSCTF [SWPU 2019]「神奇的二维码」完整跑了一遍六节点评测（详见 `bench/case_bitcoinpay/REPORT.md`），暴露出工具在「编码层 / 加密层 / 听觉层」几乎全沉默。据此新增 `probes/l1_archive.rs`（RAR4/RAR5 块解析：条目清单、加密标志、目录与服务头过滤）、`l5_text::b64_layers`（整文件 base64 判定 + 只数嵌套层数）、音频提示补摩斯路径。评测前后：0 全对 → 5 全对 / 1 半对。
>
> **硬约束（v0.4 追加，因为踩过一次）**：编码类探针**只报结构、不报载荷**。第一版 `whole_encoded` 把最多 32 层解到底、还把最内层的明文（一个口令）直接印在界面上，看起来就像为某道题定制的解题器，违背「只检测不提取」的定位。现在只给层数和解码命令，长度、可打印率、明文一律不出。判据也不再单独成立——纯十六进制不按 base64 报，解出乱码必须回退层数，避免「单层报成两层」这类假结论。

> **v0.5 补充（2026-12-13，Root-Me 全量回归驱动）**：拿 23 道题的 20 个真实样本跑了一遍，
> 暴露的不是「少几个算法」，而是五个结构缺口：元数据语义（EXIF/APNG）、载体不下钻、算法族窄、
> 探针之间不推理、提示进不来。据此新增：`meta.rs`（自写 TIFF/IFD，GPS）、`binary.rs`（ELF/PE +
> steg86 方向）、`anomaly.rs`（异常雷达 + 无条件位平面预览）、`descend.rs`（归档下钻）、
> `infer.rs`（证据串联）、`l4_mp4cov.rs`（mdat 无主区间）、`l5_shapes.rs` / `l5_fields.rs`（文本
> 形状与列分布）、`printer.rs`（MIC 黄点）、`derive.rs`（位平面/频谱/倒放派生视图）。**设计原则补一条：异常发现优先于算法匹配** —— 隐写
> 手法无穷，工具的第一职责是「指出哪里不对劲」，而不是「认得出是哪个算法」。评测基线见
> `docs/rootme-gap-plan.md`，回归入口 `bench/rootme/run.ps1`。
>
> **v0.5.1 删掉了题面提示层**：它只是 20 条词表的子串匹配，换个说法就漏、凑巧两个词就误报，
> 还会用关键词命中去写「已排除」。题面信息不该由词表代替人判断，工具只吃文件。同时按泛化审计
> 修了 5 处（短载荷 LSB 门槛、正文误判 base64、DOCX 内嵌签名、APNG 毫秒口径、平滑图误报异常），
> 并新增 `bench/generalize/` 作为防过拟合回归。
>
> **v0.6.0 补上两块最值钱的能力**：`jpeg_dct.rs` 解 baseline JPEG 的量化系数做频域卡方
> （JSteg 类；渐进式明确提示、不覆盖 F5/OutGuess），`audio_signal.rs` 自动解摩斯与 DTMF。
> 这两块都不靠猜：前者是「解出系数再统计」，后者是「包络/Goertzel 算出来后按码表还原」，
> 判据和阈值都写成了可测试的纯函数，泛化集里各有正例与负例。
>
> **v0.6.4 的教训：文本不假设位置。** 连续几题都栽在「只看预期位置」：
> 短尾随（<32 字节）、像素质数里的 PEM、OOXML 里的隐藏文字——文本层要主动扫，
> 并且按 ASCII 与 UTF-16LE 两种编码都扫；判据再收紧（前缀长度、字符集、多样性）防随机误报。
>
> **v0.6.3 的教训：自定义 chunk 也是文本载体。** 未知块不能只报「有块」，要先看块内容：
> 全是可打印字符/base64 就直接解一层摆出来。报「有块」只算发现，认得「块里是什么」才算指路。
>
> **v0.6.1 定了一条边界：识别工具痕迹，但不代替那个工具。** 以 SilentEye 为例：探针识别出
> 「固定步长写入 + 尾部 32 bit 长度头 + qCompress 载荷」这组结构后，只报方法与参数
> （预设 / bit × 声道 / 头位置 / 步长），提取交给 SilentEye 的 Decode。内部做一次解码自检，
> 只报「载荷可解、N 字符」，不铺开明文 —— 既证明识别不是猜的，也不把工具做成解码器集合。

---

## 1. 结论

| 项 | 决定 |
|---|---|
| 定位 | **检测 + 分诊 + 指路**。不提取、不解码、不爆破、不接 AI |
| 技术栈 | **Rust + egui（eframe）**，单文件 exe 约 10 MB，零运行时依赖，双击即开 |
| 工程结构 | `core`（检测库，无 UI 依赖）+ `cli`（终端/批量）+ `gui`（拖放界面）三 crate |
| 扩展方式 | 检测算法写在代码里；阈值、工具路径、提示文案放 TOML，热加载；**探针触发是表驱动的**（`probes/registry.rs` 的 `PROBES`），加格式 = 表里加一行 |
| 输出形态 | 一份排序过的「考察路径」+ 排除表 + 可点击的工具按钮 + Markdown 导出 |
| 明确不做 | 不做 binwalk 的活、不做 StegSolve 的活、不做 Aperi'Solve 的活，只做它们**前面**那一步 |

不选 Python 打包的理由见 §6.3，一句话：PyInstaller 出来 60–120 MB、冷启动 3–8 秒、Defender 常报毒，跟「轻量易用双击启动」是冲突的。

---

## 2. 现场调研：你手上已经有什么

扫描 `D:\SecurityTools` 与 PATH 的实际结果：

| 工具 | 状态 | 能拿来干什么 | 缺口 |
|---|---|---|---|
| `binwalk/binwalk.exe` | ✅ v3.1.0（Rust 重写版） | `-e` 提取、`-l` 输出 JSON、`-E` 熵图、`-a` 全偏移扫描 | 签名库比 v2 少；v2 的 matryoshka 递归弱 |
| `exiftool` 13.64 | ✅ 在 PATH | 完整 tag 表、`-b -ThumbnailImage` 无损抽缩略图 | 无 |
| `7z` | ✅ 在 PATH | 列目录 / 解压 / 探伪加密 | 无 |
| `StegSolve-1.4.jar` | ✅ + java 25 | 位平面肉眼扫描、Data Extract | 只能人眼看，无 CLI |
| `steghide/steghide.exe` | ✅ cygwin 构建 | WAV/JPEG/BMP 提数据（需口令） | 无「检测」能力，只能试 |
| `stego/*.py` | ✅ stegolsb / stegopit / stegopvd / stegoemd | PIT、PVD、LSB 变体提取 | 需手动指定参数，试错成本高 |
| 随波逐流 CTF 工具 V8 | ✅ GUI | 一把梭 | 有损导出缩略图、误报、不解释依据（你笔记里踩过两次） |
| python 3.13 | ✅ `D:\System\Python` | 跑上面那些脚本 | 无 |
| **ffmpeg / ffprobe** | ❌ **缺** | 视频抽轨、抽帧、转码 | **必须补**，视频方向全靠它 |
| zsteg / stegdetect / stegseek / foremost / pngcheck | ❌ 缺 | 见 §7.3 的取舍 | 部分建议自研替代，见下 |

**三个直接结论**

1. binwalk v3 有 `-l` JSON 日志，这是最容易干净的集成点：子进程跑一遍，解析 JSON，不解析人类可读输出。
2. 你缺的不是「更多工具」，是 ffmpeg 一个；其余缺口应该**用代码补，不用装软件补**。
3. 现有工具全部只能回答「这是什么」，没有一个回答「我该先干什么」。

---

## 3. 同类横评：这个位置有没有人占

| 项目 | 形态 | 覆盖 | 输出 | 致命短板 |
|---|---|---|---|---|
| **Aperi'Solve**（zeecka） | Web，需上传 | 仅图片 | 16 个分析器并行，逐个给「有/无结果」徽章 | 必须上传第三方；只做图；**结果是 16 份原始输出的平铺**，决策树还得人自己拼 |
| **stegoVeritas**（bannsec） | Python CLI | 图片为主 | 把变换图、LSB 图、carve 结果全 dump 到目录 | 一次生成几十上百个文件，人要在里面捞针 |
| **zsteg** | Ruby CLI | PNG/BMP | 位平面全组合扫描，命中就打印 | 只认 PNG/BMP；Windows 装 Ruby 麻烦 |
| **stegdetect / stegbreak** | C CLI | JPEG | 统计检测 + 爆破 | 2004 年的东西，Windows 上编译困难；**误报率高**（你笔记里就被它骗去爆 rockyou） |
| **binwalk v3** | Rust CLI | 全格式 | 签名 + 偏移 | 只回答「有没有嵌入文件」，不理解隐写 |
| **随波逐流** | Windows GUI | 全格式 | 一键报告 | 黑盒、有损、误报、不解释 |
| **我们** | Windows 单 exe | 全格式 | **排序后的下一步清单 + 排除表** | 不做提取，需要用户动手 |

**三条差异化，缺一条就没必要做**

1. **跨载体**。所有同类工具都是「图片专用」或「JPEG 专用」。你的题面里已经出现 PNG / JPEG / WAV / PDF / ZIP / HTML / TXT 七种载体，工具却要换五个。
2. **给结论，不给 dump**。Aperi'Solve 是把 16 个工具的输出铺开让你看；我们输出的是**剪过枝的决策树**——按 ROI 排好序，每条附证据和下一步。
3. **说「此路不通」**。这是最大的空白。你在 ch15 上花的时间，一半是在反复验证「这里没有」；在 ch16 上第一次判断 `FF D9` 位置判错了。现有工具从不告诉你它查了什么、否证了什么。

你笔记里那句话，我原样搬过来当设计哲学：

> 分水岭不在工具，在你有没有意识到「每行都带等号」这个形状本身就不正常。

工具的职责就是把这种「形状」变成机器能报出来的东西。

---

## 4. 检测矩阵

六层，从「文件是什么」到「人眼才看得见」。每条都给：判据 → 证据 → 命中后指哪。

### L0 文件本体（所有格式，必跑）

| 探针 | 判据 | 指路 |
|---|---|---|
| 真实类型 | 内置签名库 ~150 条，扫 offset 0 / 4 / 512；与扩展名比对 | 不一致 → HxD / Detect It Easy |
| 假头检测 | 头部合法但结构在 N 字节内解析失败（如 `%PDF-\x00obj`，PDF 头后直接 0x00 接 obj） | 判定「头部伪造，按裸密文处理」→ 试 AES/XOR，提示「真文件可能在偏移 X」 |
| 分块熵 | 4 KB 窗口香农熵曲线，找 >7.8 的高熵段和断崖点 | 高熵段 → `binwalk -E` 复核 |
| 真实 EOF | 按格式算**真正的**结尾：JPEG 走段结构跳过 EXIF 缩略图、PNG 到 IEND、MP4 到最后一个 atom、WAV 到 data chunk 尾 | 有尾随 → `binwalk -e -C out file` / `7z l` |
| 内嵌签名 | 全文件（大文件采样）搜 20 种：`PK\x03\x04` `Rar!` `7z\xbc\xaf` `\x1f\x8b` `\xfd7zXZ` `BZh` `\x28\xb5\x2f\xfd` `%PDF` `\x89PNG` `\xff\xd8\xff` `GIF8` `BM` `RIFF` `\x7fELF` `MZ` `SQLite format 3` | binwalk 交叉验证后给提取命令 |
| 大小 vs 载体容量 | 图片解码后的理论未压缩容量（W×H×3）与实际文件大小比值 >10 报警 | 说明「绝大部分字节与像素无关，图只是壳」 |
| 哈希 | SHA-256 + MD5（便于对库/写 WP） | — |

### L1 容器结构

**PNG**：chunk 全遍历。非白名单 chunk（`aoaa` 这类）、CRC 不符、**IHDR 声明尺寸与 IDAT 解压后实际行数不符**、`tEXt/iTXt/zTXt` 内容、`iCCP/pHYs/PLTE` 异常长度、IEND 后数据。
→ 非标 chunk / 高度不符 → TweakPNG 或直接给改 CRC 的脚本片段；tEXt → 直接显示全文。

**JPEG**：marker 全遍历。`COM`(FFFE) 段大小与内容、每块 base64 的 padding 比例、`APP1` EXIF 的 IFD0→IFD1 **嵌套层数**、多 `SOI`、`APPn` 私有段、EOI 后数据。
→ COM 异常 → 见 §5 盲区；IFD1 嵌套 → 给递归 `exiftool -b -ThumbnailImage -w %f_thumb.jpg` 命令链。

**GIF**：扩展块（comment / application）、帧数、trailer 后数据、多帧间差异。

**WAV**：RIFF chunk 遍历，`data` 之后是否还有 chunk、`LIST/INFO`、未知 chunk。
**MP3**：ID3v2 帧表（私有帧、超长帧）、ID3v1、APEv2 尾部。
**MP4/MOV**：atom 树遍历，`free`/`skip`/`uuid` 私有 box、`udta/©cmt`、轨道数与类型、`mdat` 之后数据。
**MKV**：EBML 未知元素、`Void`、`Tags`/`Attachments`。
**PDF**：`/EmbeddedFiles` 及大小写变体（`/Embeddedfiles`）、`/JavaScript`、`/OpenAction`、`/Launch`、增量更新段数（`%%EOF` 计数）、xref 断裂、不可见文字（字号 <3、白色填充、`Tr 3` 渲染模式）。
**ZIP**：注释字段、伪加密标志位、文件名藏串、条目数与本地头/中央目录不一致、CRC 冲突。

### L2 像素域

| 探针 | 判据 | 指路 |
|---|---|---|
| 位平面统计 | 24 个平面（8 bit × RGB）各自的 0/1 比例、熵、行/列自相关 | 只在**异常平面**给缩略图预览（不是全给） |
| 卡方攻击（PoV） | 相邻像素值对的出现频率是否被「拉平」 | p 值 >0.95 → 「LSB 疑似被替换，嵌入率约 X%」 |
| RS 分析 | 估计嵌入率，对乱序/随机嵌入也有效 | 与卡方交叉印证 |
| 标准 LSB 盲扫 | 8 平面 × 6 通道序 × MSB/LSB × 行/列 = 96 组合，找文件头与连续可打印串 | 命中 → 直接给 `zsteg` 等价命令或导出的 txt |
| 步长扫描 | 行列步长 1..8 组合（ch9 的偶数列就是这么抓到的） | 命中 → 提示「采样网格被打散」，给重采样脚本 |
| 已知算法盲扫 | PIT（R/G/B 三个指示通道）、PVD（单通道）、LSB 1–2 bit | 命中 → `python stegopit.py -i G file -v` / `python stegopvd.py extract file -c R -z` |
| 位平面结构 | QR 定位图案（1:1:3:1:1 同心方）、文本行水平投影周期性、大面积纯色块 | QR → QR Research / Qrazybox；纯色块 → 提示可能是 Piet 类图像程序 |
| 通道相关性 | R/G/B 差值图的平滑度（LSB 嵌入会破坏自然相关性） | 异常 → 提示「疑似位平面级嵌入」 |
| 调色板 | 颜色数极少且色块规整 | → 提示「图像本身可能是程序（Piet/像素画）」，给 npiet 在线链接 |

### L3 音频

不自己画频谱图（画了也是给你看，不如直接开 Audacity）。只做「值不值得开」的判断：

| 探针 | 判据 | 指路 |
|---|---|---|
| 样本 LSB 卡方 | steghide 嵌入后样本 LSB 分布被拉平 | p 高 → `steghide extract -sf file`；有口令线索 → `stegseek file rockyou.txt` |
| 容量比 | 时长 × 采样率 × 声道 的理论容量 vs 实际大小 | 异常 → 提示「有损压缩壳，优先看容器层」 |
| 容器层 | 同 L1：尾部数据、内嵌签名、LIST/INFO、ID3 私有帧 | binwalk / exiftool |
| 时长/参数异常 | 采样率非标、声道数异常、头部与数据长度矛盾 | 提示「可能是拼接/伪造」 |
| **人耳方向**（无法自动判，强制提示） | 音频一律附三条操作：①Audacity 看频谱图 ②效果→反向 ③效果→音高和节奏→滑动拉伸 | 附具体菜单路径，不给链接了事 |

### L4 视频

| 探针 | 判据 | 指路 |
|---|---|---|
| 容器遍历 | MP4 atom / MKV EBML 的私有 box、`udta`、标签 | exiftool / ffprobe（补装后） |
| 轨道清单 | 是否有多余音轨、字幕轨、数据轨 | `ffmpeg -i file` 全量信息 |
| 音轨剥离 | 有音轨就剥出来单独过 L3 | `ffmpeg -i in.mp4 -vn -acodec copy out.wav` |
| 尾部 / 内嵌签名 | 同 L0 | binwalk |
| 帧抽样 | 均匀抽 8 帧，逐帧过 L2 的位平面统计 | 异常帧 → `ffmpeg -i in.mp4 -vf "select=eq(n\,N)" -vframes 1 f.png` |
| 帧数 vs 时长 | 声明帧率与实际帧数矛盾 | 提示「有丢帧/补帧，可能是帧级隐写」 |

### L5 文本 / 文档

| 探针 | 判据 | 指路 |
|---|---|---|
| 零宽字符 | U+200B/200C/200D/FEFF/2060–2064 计数 | 有 → 按出现顺序二值化，直接给解码片段 |
| 全半角混用 | 同一文档内 A-Z 与 Ａ-Ｚ 混用比例 | → 提示 Twitter Secret Messages，给 holloway.nz/steg 链接 |
| 大小写不规则 | HTML 标签名 / 关键字的大小写非常规（`<dIv>`） | → 提示「大小写二值化」，给按字节校验整除的检查结果 |
| 空白编码 | 行尾空格/制表符数量分布、行首缩进 | → 二值化预览 |
| 藏头 | 每行/每句首字连读、标点上方字符 | 仅提示，交给人读 |
| 编码特征 | base64 长串（**含 padding 比例与每行独立可解性**）、base32、hex、Bacon、Morse、Brainfuck 字符占比 | base64 高分块 → 直接判「padding 隐写」，见 §5 |
| Office 三件套 | docx/xlsx/pptx 是 zip：隐藏条目、批注、修订、隐藏文字、`docProps` 异常 | `7z l` 列目录 |

### L6 压缩包

伪加密标志位、注释字段、文件名藏串、多余条目、CRC 与内容不符、条目大小声明与实际不符。
→ ZipCenOp（伪加密）/ `7z l -slt` 详表。

---

## 5. 三桶输出：这是产品的全部价值

每条命中都归到三个桶之一。用户看到的第一屏就是这个分类，不是一串工具名。

| 桶 | 判据 | 呈现方式 |
|---|---|---|
| **A · 点一下就有** | 本地有对应工具，且能自动跑 | 一个按钮，预填参数，点了直接启动（`java -jar StegSolve.jar file`） |
| **B · 得你自己看** | 信息在人眼里，不在字符串里 | 操作步骤（「StegSolve → Data Extract → 勾 R/G/B 的 bit 0 → MSB First」）+ 一键打开文件 |
| **C · 工具盲区** | 现有工具不覆盖，得自己写脚本或想算法 | 说清**形状特征**，指出「为什么工具帮不上」，给出可写的方向 |

C 桶才是真正拉开差距的地方。按你笔记里的实战，至少要能识别这六种盲区：

| 盲区 | 机器可判的「形状」 | 提示什么 |
|---|---|---|
| 采样网格被打散 | 标准 96 种 LSB 组合全否证，但步长扫描有命中 | ch9：只读偶数列，113×225 退化后就是普通 LSB |
| base-N padding 冗余位 | 每行独立可解 + 行长不齐 + 75% 行带 `=` + 总长与「正文应有长度」严重不符 | ch15：7523 个块、14990 个白送 bit |
| 容器结构被伪造 | 头部合法、结构解析在第 N 字节断裂、真文件在偏移 X | ch14：假 PDF 头 + 匿名流 + AES-CBC |
| 声明尺寸被截断 | IHDR 高度 × 宽度 × 3 ≠ IDAT 解压后字节数 | ch13：512 声明 vs 562 实际，多的 50 行正好是黑带 |
| 自引用 IV | 密文起点前正好压着 16 字节文件头 | Angecryption 第四层 |
| 自研算法 | 已知算法全否证，但统计量（卡方/RS）异常 | ch12：完全平方 PVD |

**排除表同样要展示**。每条否证都带「怎么查的」：

```
已排除
  ✗ 尾随附加文件     真实 EOF = 0xA697D+2 = 文件长度，之后 0 字节
  ✗ 标准 LSB（96 组）8 平面 × 6 通道序 × 2 位序 × 行/列，无文件头、无 ≥8 连续可打印串
  ✗ EXIF 嵌套缩略图  IFD1 存在但无第二层
  ✗ 内嵌可执行/压缩  20 种签名全扫，0 命中（binwalk 交叉验证一致）
```

**排序规则**：`score = 严重度权重 × 置信度 × 成本折扣`。同分时「点一下就能出结果」的排前面。误报治理：置信度低于 0.5 的降级为「供参考」，不进主列表；单一统计量（只看卡方）最高只能给到 0.7，必须两个独立探针交叉才给 0.9+。这条是直接针对 stegdetect 误报的补丁。

---

## 6. 架构

### 6.1 数据流

```
拖入文件
   ↓  mmap，不整读进内存
FileCtx { bytes, 真实类型, 扩展名, 大小, 配置 }
   ↓  按类型选探针子集（L0 恒跑，其余按格式）
探针并行（rayon）→ Vec<Finding>
   ↓  去重、交叉印证、置信度合并
分诊引擎（排序 + 分桶 + 排除表汇总）
   ↓
报告（GUI 渲染 / CLI 打印 / Markdown 导出）
```

### 6.2 探针接口

```rust
pub struct FileCtx {
    pub bytes: Arc<Mmap>,        // memmap2，大文件不占内存
    pub format: Format,          // 由 L0 判定
    pub ext: String,
    pub path: PathBuf,
    pub cfg: Arc<Config>,
    pub cache: OnceCell<DecodedImage>, // 位平面探针共用一次解码
}

pub struct Finding {
    pub id: &'static str,          // "img.png.ihdr_height_mismatch"
    pub bucket: Bucket,            // A / B / C
    pub severity: Severity,
    pub confidence: f32,           // 0.0–1.0
    pub title: String,
    pub evidence: Vec<Evidence>,   // { kind, offset, bytes_hex, detail }
    pub actions: Vec<Action>,
}

pub enum Action {
    Launch { tool: ToolId, args: Vec<String> },  // 已装 → 按钮
    Command { shell: String, note: String },     // 复制命令
    Visual { tool: ToolId, steps: Vec<String> }, // 打开 + 操作路径
    Blindspot { reason: String, shape: String }, // 工具盲区
    Install { name: String, url: String },
}

pub trait Probe: Send + Sync {
    fn id(&self) -> &'static str;
    fn layer(&self) -> Layer;                    // L0..L6
    fn accepts(&self, ctx: &FileCtx) -> bool;
    fn run(&self, ctx: &FileCtx) -> Vec<Finding>;
}
```

### 6.3 技术栈对比（为什么是 Rust + egui）

| 方案 | exe 体积 | 冷启动 | 依赖 | DnD | 位平面预览 | 维护 |
|---|---|---|---|---|---|---|
| **Rust + egui** | ~10 MB | <0.3 s | 零 | 原生 | 直接贴 egui texture | 你会 Rust |
| Rust + Tauri | ~6 MB + 内核 | ~0.8 s | WebView2 | 需写 JS | 可以 | 要维护前端，收益不大 |
| Python + PySide6 + PyInstaller | 60–120 MB | 3–8 s | 打包内置 | 原生 | Pillow | 最快写，但交付差 |
| Python + Tkinter | 15–25 MB | 1–2 s | 内置 | 需 tkinterdnd2 | 凑合 | UI 弱，无缩略图栅格 |
| Go + Fyne | 20 MB | 0.5 s | cgo 编解码 | 有 | 一般 | 图像库不如 `image` crate |
| C# WinForms | 20 MB | 0.4 s | .NET 自带 | 原生 | 好 | 你不写 C#，不能选 |

选 egui 的额外好处：位平面预览就是「解码 → 生成灰度图 → 上传成 texture」，二十行以内，不用起 webview、不用开第二个进程。

**工程结构**

```
隐写工具/
├─ DESIGN.md
├─ README.md
├─ Cargo.toml            # workspace
├─ crates/
│  ├─ stetho-core/       # 探针 + 分诊引擎，纯库，可单测
│  │  ├─ src/lib.rs          # analyze()：L0 → 降级判定 → 注册表 → 分诊 → 文案覆盖
│  │  ├─ src/rules.rs        # 三张表的外部加载（阈值 / 文案 / 工具）
│  │  ├─ src/probes/
│  │  │  ├─ registry.rs      # ★ ProbeSpec 表：格式 → 探针，加格式只改这里
│  │  │  ├─ l0_file.rs       # L0 原始字节（唯一不进注册表的一层，必须在 decode 之前）
│  │  │  ├─ generic.rs       # 兜底：内嵌签名 / zlib / 填充 / 熵塌陷
│  │  │  ├─ l1_*.rs          # L1 容器层（png/jpeg/media/docs/archive）
│  │  │  ├─ l2_pixel.rs l2_scan.rs  # L2 像素层
│  │  │  ├─ l3_audio.rs      # L3 音频 / L4 视频音轨
│  │  │  ├─ l5_text.rs       # L5 文本层
│  │  │  ├─ extract.rs       # 尾随段五族模型（Archive/Stream/Image/Audio/Text）
│  │  │  └─ parse.rs         # 容器解析公共件
│  │  └─ src/triage.rs       # 合并、交叉印证、去重、排序
│  ├─ stetho-cli/        # stethoscan-cli <file|dir> --md/--json
│  └─ stetho-gui/        # eframe 应用
└─ rules/
   ├─ tools.toml         # 本地工具注册表（路径 / 启动模板 / 自检命令）
   ├─ probes.toml        # 全部数值阈值
   └─ hints.toml         # finding_id → 标题 / 说明 / 命令
```

三张表都是「外部文件优先，读不到就用 `include_str!` 编进来的默认表」，所以裸 exe 零配置可跑，改参数不用重编译。

签名表（`util.rs` 的 `MAGICS`/`EMBED_SIGS`）、扩展名分组（`l0_file.rs` 的 `EXT_GROUPS`）、通道组合（`l2_scan.rs` 的 `CHANNEL_SETS`）仍是编译期常量数组：加一条是抄一行，但改完要重编译。没外置成 TOML 是因为签名要按字节精确匹配，进 TOML 得转 hex 再解回来，多一层会出错的地方。

`core` 不依赖 UI 是硬约束：这样能先出 CLI 验证检测准不准，再套界面；以后也能被别的工具引用。

---

### 6.4 探针注册表：扩展点只有一个

分派不写在 `analyze()` 里，写在表里：

```rust
pub struct ProbeSpec {
    pub exts: &'static [&'static str],  // 触发扩展名，空数组 = 不限格式
    pub gate: Gate,                     // Always / Image / ImageNoDegrade / NoDegrade / TextLike
    pub run: fn(&FileCtx, &mut Sink),
}

pub const PROBES: &[ProbeSpec] = &[
    ProbeSpec { exts: &[], gate: Gate::Always, run: adapters::generic },
    ProbeSpec { exts: &["png"], gate: Gate::Always, run: adapters::png },
    // ……
    ProbeSpec { exts: &[], gate: Gate::ImageNoDegrade, run: adapters::pixel },
    ProbeSpec { exts: &["wav", "mp3", "mp4", …], gate: Gate::NoDegrade, run: adapters::audio },
    ProbeSpec { exts: &[], gate: Gate::TextLike, run: adapters::text },
];
```

三条约定，避免以后又滑回 `match`：

1. **顺序即执行顺序**。兜底层必须排第一，文本层排最后，`registry::tests::table_order_is_respected` 锁住。
2. **探针签名统一成 `fn(&FileCtx, &mut Sink)`**。各家原来返回 `Vec<Finding>` / `(Vec<Finding>, Vec<Exclusion>)` / `(Vec<Finding>, Vec<Preview>)` 的差异，由 `mod adapters` 的薄壳吸收，探针本身不为了进表而改签名。
3. **L0 不进表**。它只看原始字节，必须在 `ctx.decode()` 之前跑，不能跟其他层混在一遍循环里。

新增一个格式的完整代价：写探针 + `mod.rs` 加 `pub mod` + 表里加一行 + `MAGICS` 加一条签名 = **4 处，其中 3 处是照抄**。

阈值和文案不进代码：阈值在 `rules/probes.toml`，逐条读 `rules::th()`；文案按 `finding.id` 在 `rules/hints.toml` 里覆盖，在分诊**之后**应用（分诊按 title 去重，先覆盖会把两个不同发现改成同名）。

---

## 7. 指路机制

### 7.1 工具注册表

```toml
[[tools]]
id    = "stegsolve"
name  = "StegSolve"
paths = ["D:/SecurityTools/StegSolve-1.4.jar"]   # 从上往下试，只写命令名就去 PATH 找
cmd   = ["java", "-jar", "{self}", "{file}"]     # {self}/{file}/{outdir} 由调用方替换
probe = ["{cmd0}", "-version"]                   # 自检；GUI 类程序留空
site  = "https://github.com/Giotino/stegsolve"
note  = "位平面肉眼扫描、Data Extract"

[[tools]]
id    = "binwalk"
name  = "binwalk v3"
paths = ["D:/SecurityTools/binwalk/binwalk.exe"]
cmd   = ["{self}", "-e", "-C", "{outdir}", "{file}"]
probe = ["{self}", "--help"]
```

探测结果在 GUI 里分两种：有按钮（已装）/ 灰色只给官网和装法（未装）。不隐藏——用户得知道「这个方向我少一把武器」。程序不下载、不捆绑、不静默安装。

### 7.2 集成 / 外挂 / 指路：三分类判据

这是架构里唯一需要事先定死的规矩，不然会滑向「什么都自己写」或「什么都调外部」。

| 类型 | 判据 | 例子 |
|---|---|---|
| **自己实现** | 需要给出**有限、可解释的结论**，且毫秒级能算完 | 卡方、RS、位平面统计、签名扫描、容器解析、零宽计数 |
| **外挂调用** | 需要**大量覆盖**或**产生大量输出**，且有干净接口 | binwalk（100+ 签名）、exiftool（完整 tag 表）、7z、ffmpeg |
| **只指路** | 结论只在**人眼/人耳**里，机器算不出「对不对」 | StegSolve 位平面、Audacity 频谱、npiet 在线 |

按这条规矩，你缺的那几个工具该怎么处理就清楚了：

| 缺的 | 处理 | 理由 |
|---|---|---|
| **ffmpeg** | **装**（gyan.dev 静态包，解压即用） | 视频抽轨/抽帧不可替代 |
| zsteg | **不装，自己写** | 我们要做的 96 组合盲扫就是它的核心；多装一个 Ruby 环境就为这点事不值 |
| stegdetect | **不装，移植算法** | Windows 编不出来；它的价值就是卡方+RS，我们本来就要写，还能顺手治它的误报 |
| stegseek | **装**（有 win64 预编译） | 真要爆 steghide 时它比 stegcracker 快两个数量级，不是我们该做的活 |
| foremost | **不装** | binwalk `-e` 已覆盖 |
| pngcheck | **可选装** | 但 PNG chunk 校验我们自己做，只在需要「权威复核」时提示 |

### 7.3 报告导出

一键导出 Markdown，格式对齐你写 WP 的习惯：

```markdown
# ch15.jpg 分诊报告

真实类型：JPEG (baseline)  大小：682,367 B  熵：7.94

## 命中
### 1. COM 段疑似 base-N padding 隐写  [置信 0.93] [工具盲区]
证据：COM 段 672,851 B（占 98.6%）｜7,523 个块｜75% 带 `=`
指路：现有工具（zsteg/exiftool/binwalk/随波逐流）全部无效，原因见下
形状：每行独立可解、行长不齐、几乎每行带 padding

## 已排除
...

## 下一步
1. ...
```

---

## 8. 交互

单窗口，三栏，拖进去就开跑：

```
┌────────────────────────────────────────────────────────────┐
│  [ 拖文件到这里 ]                    大小/类型/熵/耗时      │
├──────────────────┬─────────────────────────────────────────┤
│ 考察路径（排序）  │  选中项的详情                            │
│                  │  ┌ 证据 ────────────────────────────┐   │
│ ● A 尾随 ZIP     │  │ 偏移 0x1C61  magic PK\x03\x04     │   │
│   4.3 MB         │  │ 长度 4,346,783 B                  │   │
│ ● C COM 段 padding│  └──────────────────────────────────┘   │
│ ● B 位平面 bit0  │  ┌ 下一步 ──────────────────────────┐   │
│ ○ ✗ 尾随数据     │  │ [用 7z 打开] [复制命令] [看原图]  │   │
│ ○ ✗ 标准 LSB     │  └──────────────────────────────────┘   │
│                  │   位平面预览（仅异常平面，可点开大图）    │
├──────────────────┴─────────────────────────────────────────┤
│  [导出 Markdown]  [在资源管理器中显示]  [重跑]              │
└────────────────────────────────────────────────────────────┘
```

三个刻意的设计决定：

1. **只呈现有证据的位平面**。Aperi'Solve 给你 27 张图让你自己看，我们只把被统计量点名的平面贴出来，其余折叠。这是「不 dump」原则的落地。
2. **排除项也要占位**。打叉的行不隐藏，可展开看否证证据。用户需要相信「查过了」。
3. **不弹处理进度动画**。小于 50 MB 的文件目标 3 秒内出结果，超过就显示分段进度条 + 「正在做哪一层」，不做假动画。

**大文件策略**：>200 MB 自动进快速模式——只扫头 32 MB + 尾 32 MB + 容器结构 + MP4/WAV 目录，跳过 strings 全扫和逐帧分析；>2 GB 只做 L0 与容器层。快速模式下报告顶部明确标注「已降级，未做全量扫描」，不假装查全了。

---

## 9. 验收用例

用你笔记里的真实样本当回归集，这五道题过不了就不算能打：

| # | 样本 | 应有的判定 | 关键点 |
|---|---|---|---|
| 1 | `ch9.png` | 标准 LSB 96 组全否证 → 步长扫描命中步长 2 → 桶 C（采样网格被打散） | 必须能说「否证」而不只是「没找到」 |
| 2 | `ch13.png` | PIT 三通道盲扫 → G 通道命中 → 桶 A：`stegopit.py -i G` | 三个指示通道都要试 |
| 3 | `ch14.pdf` | 假 PDF 头（`%PDF-\x00obj\nstream`）→ 结构在第 16 字节断裂 → 桶 C + 报告真 PDF 偏移 | 不能因为「能解析出 PDF 版本」就放过 |
| 4 | `ch15.jpg` | COM 段 672 KB / 7523 块 / 75% 带 `=` → 桶 C（base-N padding） | 这是最有价值的一条，现有工具全瞎 |
| 5 | `ch16.jpg` | EOI 在 0x1C5F（不是缩略图那个）→ 尾随 4,346,783 B → `PK\x03\x04` → 桶 A：7z | 必须按段结构算真 EOF，不能取第一个 FF D9 |

再加两个反向用例（应当**不**报警）：一张正常相机 JPEG、一个正常 MP3。误报率是这类工具的死穴。

---

## 10. 分期

| 阶段 | 内容 | 产出 |
|---|---|---|
| **v0.1** | L0 全量 + L1（PNG/JPEG/WAV/MP4/PDF/ZIP）+ L2 位平面统计与 96 组盲扫 + 分诊引擎 + CLI + Markdown 导出 | `stegtriage.exe --md`，先用终端验证准不准 |
| **v0.2** | egui 界面 + 三栏布局 + 位平面预览 + 工具注册表 + 一键启动 | 双击可用的单 exe，日常主力 |
| **v0.3** | 卡方/RS、步长扫描、PIT/PVD、QR 结构检测、L3 音频、L5 文本、批量/目录模式 | 盲区识别能力补齐 |
| **v0.4** | 视频抽帧、GIF/BMP/TIFF、Office 三件套、规则表外置化 | 全格式覆盖 |

v0.1 就能验证最核心的假设：**能不能准确判断「有没有」和「往哪走」**。判断力不行，界面再漂亮也没用。

---

## 11. 风险与取舍

| 风险 | 应对 |
|---|---|
| 误报毁掉信任 | 置信度上限规则（单探针 ≤0.7，双探针交叉才 ≥0.9）；误报率进回归测试 |
| 探针越加越多，变成第二个随波逐流 | 每个探针必须给「证据 + 指路」，给不出的一律不进主列表；定期砍掉低命中率探针 |
| 大文件卡死 | 分级降级策略 + 明确标注「已降级」 |
| 外部工具输出格式变动 | 只解析结构化输出（binwalk `-l` JSON、exiftool `-j`），不解析人类可读文本 |
| Windows 上编译/分发 | release + `strip` + `opt-level="z"`；不依赖 VC 运行库（静态链接） |
| 定位漂移成「分析工具」 | 硬规矩：**不产出提取物、不解码、不爆破**。工具只负责让你更快找到该按哪个键 |

---

## 12. 需要你拍板的三件事

1. **技术栈**：Rust + egui 是否认可？（备选：先 Python 出 CLI 验证检测逻辑，再移植 Rust——多花一道工，但 v0.1 能更快跑起来）
2. **命名**：暂定「路标 / StegSignpost」，可换。
3. **v0.1 范围**：先只做「图片 + 通用字节层」，还是按上表一次性铺到 PDF/ZIP/视频？后者周期长一倍。
