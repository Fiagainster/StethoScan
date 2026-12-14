# StethoScan · 隐写题的开场判断

拖一个文件进去，几秒内告诉你三件事：**里面有没有东西**、**大概在哪一层**、**下一步按哪个键**；
以及**哪些路已经走死了**。

**它只是开场那一步，不是万能平台，也不是解题器。** 认出是某个工具的痕迹（SilentEye 之类）时，它给方法和参数，提取仍交给那个工具 —— 不重复造轮子。

- 不提取、不解码、不爆破 —— 真正的活儿交给 StegSolve、binwalk、7z、steghide、CyberChef；
- 不给「这个文件里一定是 X」的结论 —— 只给方向、证据和否证；
- 不认识的算法，也照样能报「哪里不对劲」—— 异常发现优先于算法匹配；
- 面向 CTF 与取证练习里「下载到一个文件、不知道从哪下手」的那十几秒。

实测口径：Root-Me 隐写术 24 个考点、20 个可拿到样本的题，工具对其中 **22 个文件级判定项给出 20 个正确方向**，
误导 0 次、反例集误报 0 次（`bench/rootme/`，可复现）；另有一组 25 个自造样本的泛化自测（`bench/generalize/`）。

---

## 快速开始

> 发行版：<https://github.com/Fiagainster/StethoScan/releases>（`StethoScan-0.5.0-win64.zip`，含 GUI + CLI + 规则表）

双击 `StethoScan.exe`，把文件拖进窗口。

也支持命令行：

```bat
StethoScan.exe                    :: 空白界面，手动拖
StethoScan.exe --settings         :: 直接打开「外部工具」设置
StethoScan.exe D:\samples\ch16.jpg    :: 打开即分析

stethoscan-cli.exe ch16.jpg                :: 终端里看（无 GUI）
stethoscan-cli.exe ch16.jpg --md out.md    :: 顺便存一份 Markdown
stethoscan-cli.exe ch16.jpg --derive       :: 生成位平面 / 频谱图 / 倒放·减速音频
stethoscan-cli.exe D:\samples\             :: 整个目录批量（带汇总表）
stethoscan-cli.exe --tools                 :: 看外部工具状态与解析到的路径
stethoscan-cli.exe --tools --probe         :: 再逐个跑一遍自检（推荐装完工具后跑）
```

拖进去的文件如果是 ZIP / 7z / RAR，会**自动下钻**：成员解到临时目录，逐个跑同一套探针，
结论挂在「包内成员」下面（加密成员跳过；总量、成员数、嵌套深度都有上限）。

> Windows 文件名不区分大小写，所以 GUI 叫 `StethoScan.exe`，命令行叫 `stethoscan-cli.exe`，两者不会互相覆盖。

---

## 结果怎么看

每条命中都挂在三个桶之一：

| 桶 | 含义 | 你该做什么 |
|---|---|---|
| **A** 一点就有 | 本地有工具能直接出结论 | 点"启动 xxx"，或复制命令 |
| **B** 得你自己看 | 结论只存在于人眼里（频谱图、位平面、帧） | 按它给的步骤看一遍 |
| **C** 工具盲区 | 现成工具不覆盖这个形状 | 大概率要自己写几行脚本 |

列表底下还有一个 **已排除** 折叠区。这是它和同类工具最大的区别：不只说"发现了什么"，还说"**这条路走过了，不通**"，以及为什么不通。

置信度 0.9 以上基本可以直接照做；0.5 上下的属于"值得看一眼"，别当结论。

---

## 异常优先：不认识算法也要能报

隐写手法是无穷的，靠「认得出是哪个算法」永远追不上。所以工具分两层干活：

1. **先发现异常**——「这不像自然图像 / 正常文件」比「这是 EMD」重要。比如：
   - APNG 的 13 个帧延迟分子全都落在可打印 ASCII 区间（`70 76 65 71…` → `FLAG:P3PoFRoG`）
   - 一个 18 万行的表里，某一列只有 1990 个不同值、格式清一色 `AA99`
   - 一个 mp4 的 mdat 里有 1.9 MB 没有任何 sample 引用，`stco` 还整体平移了同样的字节数
   - 平坦区域（8×8 块内像素差 ≤ 1）的最低位却在乱翻
   - 页面扫描件上散布着孤立小黄点
2. **再谈算法**——认出来就给参数和命令；认不出来就交代「哪里不对劲、可以怎么验」。

图片一律附 **R/G/B × bit0/bit1 六张位平面预览**（GUI 里直接显示，CLI 用 `--derive` 存 PNG）。
机器不替你判断「这是不是字」，但会把该看的东西摆到眼前——这正是人肉 StegSolve 在做的事。

---

## 泛化自测：不只有那 25 个样本

`bench/generalize/` 是一组**和 Root-Me 语料无关**的合成样本（脚本生成，可复现）：
标准 LSB、EMD n=2/3、APNG 毫秒口径、exiftool 写入的 GPS、Whitespace、字段编码、尾随 ZIP，
外加干净照片 / DOCX / 随机二进制三个负例。

```bat
pwsh -File bench\generalize\run.ps1
```

算法用例故意换尺寸、换文本、换参数（含构造的 JSteg 系数、摩斯、DTMF）；负例要求「一条算法/异常都不许报」。当前 **25 / 25** 通过。
这一组是专门用来防过拟合的：如果哪天某个阈值只对某道题有效，这里会先红。

---

## 它能查什么

| 层 | 看什么 | 典型手法 |
|---|---|---|
| L0 字节 | 扩展名与实际类型不符、假头、魔数被改、尾随数据、内嵌签名、混合熵；**假头 + 内嵌真文件 → 算出「前 N 字节是裸密文」**；**字面 flag / PEM 密钥块 / UTF-16LE 文本**（不假设位置，含 IEND 后短尾随） | 改后缀、手工拼包、一图一包、Angecryption、文本直接塞像素/块里 |
| L0 元数据 | EXIF / IFD（PNG `eXIf`、JPEG APP1、TIFF 共用一套解析）：**GPS 坐标**、Software、时间、注释；嵌套缩略图层数 | 地点题、工具指纹、注释里写口令 |
| L0 通用兜底 | 内嵌 zlib 流、超大填充区、熵塌陷 | 与格式无关，认不出的容器也照查 |
| L1 容器 | PNG chunk/CRC/高度不符/tEXt/**APNG 帧延迟**、JPEG COM/EXIF、GIF/WAV/MP3/MP4 结构与尾随、PDF 增量更新与隐形文字、ZIP 伪加密、gzip 尾随、**OOXML 隐藏文字（docx `w:vanish`/白字、xlsx 隐藏表/隐藏行列）** | 结构夹带、嵌套、重排线索、时间轴编码 |
| L1 归档 | ZIP 直接解成员；7z/RAR 调外部 7z。成员逐个分析，加密成员跳过 | 下载下来就是一个包 |
| L2 像素 | LSB 卡方、位平面一致性、颜色数、标准 LSB 盲扫（384 组）、步长采样、PIT、PVD、**EMD（n=2..4）** | 常规与半常规空域隐写 |
| L2 频域 | **DCT 系数卡方**（解 baseline JPEG 的量化系数，看 JSteg 类「系数 LSB 被替换」的成对拉平） | 频域隐写，像素层完全看不出 |
| L2 异常雷达 | 平坦区低位乱翻、整通道没有奇数值、奇偶列结构不同；**无条件生成 R/G/B × bit0/bit1 六张位平面预览** | 认不出算法时的「哪里不对劲」 |
| L2 打印机点 | 整页扫描件上的孤立黄点（MIC） | 打印机序列号 / 时间戳 |
| L3 音频 | 样本 LSB 卡方、频谱图/倒放/变速三件事、视频剥音轨；**摩斯 / DTMF 自动解码**；**SilentEye 痕迹识别**（给预设与参数，解码交给 SilentEye）；`--derive` 可直接生成四份派生音频 | 音频藏字、倒放成话、滴滴答答、拨号音、工具隐写 |
| L4 视频 | atom 树、轨道、**mdat 里没有被 sample table 引用的区间**（+ stco 整体平移） | 整文件当加密卷宿主 |
| L5 文本 | 零宽字符、全角字母、西里尔同形字、HTML 大小写比特流、行尾空白（**判 Whitespace 程序 / SNOW**）、base64 形状、**表格某一列的分布异常 → 4 字符→2 字节**、Multi-Tap、数字→ASCII | 文本夹带、字段编码 |
| L6 二进制 | ELF/PE 架构与 `.text` 定位；指令级隐写（steg86 / hydan）方向与版本坑 | 二进制隐写 |

上限：单文件超过 160 MB 自动降级，只跑结构层，不逐像素。

---

## 外部工具：为什么需要你自己装

StethoScan 不捆绑、不下载、不静默安装任何第三方工具。原因很简单：这些工具的许可证、版本、路径在每台机器上都不一样，替用户决定只会出事。

所以它做的事是：**探测本机有没有**。有就给一个"启动"按钮，没有就告诉你叫什么、去哪装。

### 用设置面板配（推荐）

顶栏点「设置」，或直接 `StethoScan.exe --settings`。面板里每个工具一行：

- **状态点**：绿色实心 = 本机已找到，灰色空心 = 没找到
- **路径框**：显示当前生效的首选路径。装在别处就点「浏览」选文件，或者直接把路径粘进去
- **实际 …**：小字显示最终解析到的可执行文件（`7z` 这类命令名会展开成真实路径）
- **测试**：跑一次自检。有 `probe` 的工具会真实执行一条版本命令（`exiftool -ver`、`ffmpeg -version`、`java -version`），结果显示在路径框下面；GUI 类程序（Audacity/HxD）不配 `probe`，只校验文件存在
- **保存**：写回配置文件，右下角显示写到哪（悬停看完整路径）

路径框里的改动**即时生效**：状态点、`实际 …`、`测试` 立刻按新路径算，不用先点保存。改过没保存时，底部会亮一行「有未保存改动」；关掉窗口不保存就丢弃。

面板底部「全部测试」会把所有已找到的工具过一遍，一条命令的等价物是：

```bat
stethoscan-cli.exe --tools --probe
```

典型输出：

```
外部工具  11 / 15 已就位
配置来源  D:\Project\隐写工具\rules\tools.toml
──────────────────────────────────────────────────────────
[已找到] ExifTool            D:\System\exiftool-13.64_64\exiftool.exe
         自检通过 │ 13.64
[已找到] 7-Zip               D:\System\7-Zip\7z.exe
         自检通过 │ 7-Zip 26.04 (x64) ...
[未找到] FFmpeg              视频抽轨、抽帧、转码
```

自检失败时给的是**真实原因**，不是笼统的"不可用"。比如脚本类工具常见这一条：

```
[已找到] stegopit (PIT)     D:/SecurityTools/stego/stegopit.py
         自检失败 │ ModuleNotFoundError: No module named 'PIL'
```

意思是「脚本找到了，但 `cmd` 里用的那个 python 没装 Pillow」。PATH 上的 `python` 和装了 Pillow 的 `python` 往往不是同一个——把三处 `cmd` 的第一项改成解释器全路径（如 `D:/System/Python/python.exe`）即可。`probe` 里的 `{cmd0}` 会自动跟随 `cmd` 的第一项，改一处就够。

> 保存会重写整个 `tools.toml`，但保留文件顶部的说明注释块。手工写的行内注释会丢，字段说明以本文件为准。

### 各工具装法（Windows）

**7-Zip** —— 装完在 `C:\Program Files\7-Zip\7z.exe`，通常自动进 PATH。
<https://www.7-zip.org/>

**ExifTool** —— 下载 zip 解压，得到一个 `exiftool(-k).exe`。把文件名改成 `exiftool.exe`，目录加进 PATH，或者直接在 `tools.toml` 里写死路径。
<https://exiftool.org/>

**binwalk v3** —— v3 是 Rust 重写版，直接下 release 里的 `binwalk.exe`。注意 v3 的参数和网上大量 v2 教程不一样（抽包用 `-e -C 目录`）。它自己不解析 RAR，提取时要 spawn 外部 `unrar`，没装就只剩一句 `program not found`，见「局限」一节。
<https://github.com/ReFirmLabs/binwalk/releases>

**UnRAR**（可选）—— 只在你希望 `binwalk -e` 能提 RAR 时才需要。下 `unrarw64.exe`（自解压），用 7z 解出 `UnRAR.exe`，改名 `unrar.exe` 放进 PATH。实测：未加密 RAR5 能提，加密段仍失败且整次分析从 65 ms 拖到 15 s。
<https://www.rarlab.com/rar_add.htm>

**FFmpeg** —— 下 `ffmpeg-release-essentials.zip`，解压后把 `bin` 目录加进 PATH。视频题刚需，没有它抽不了音轨、出不了频谱图。
<https://www.gyan.dev/ffmpeg/builds/>

**StegSolve** —— Java 程序，需要 JRE。下载 `StegSolve-1.4.jar` 就行，启动命令是 `java -jar StegSolve-1.4.jar`。主要用它的位平面浏览和 Data Extract。
<https://github.com/Giotino/stegsolve>

**steghide** —— 官方只发源码和少数平台的二进制。Windows 版一般从 GitHub 上别人编好的包拿，解压后把 `steghide.exe` 和同目录的 DLL 放一起。
<https://steghide.sourceforge.net/>

**stegcracker** —— steghide 口令爆破，纯 Python，`pip install stegcracker` 即可。它是命令行工具、不属于"装在哪"的路径配置，所以默认表里不列；要用自己开终端跑。

**stegseek** —— 比 stegcracker 快几千倍，但**官方不支持 Windows 原生构建**，只能 WSL 或 Docker。你在 Linux/WSL 里要用的话：`sudo apt install ./stegseek_0.6-1.deb`，然后把它加回 `tools.toml` 即可，Windows 这边不必强求。
<https://github.com/RickdeJager/stegseek>

**Audacity** —— 看频谱图、反向、变速变调。装完在 `C:\Program Files\Audacity\Audacity.exe`。
<https://www.audacityteam.org/download/>

**Sonic Visualiser** —— 比 Audacity 更适合看频谱细节，几 Hz 的差别也能分辨。
<https://www.sonicvisualiser.org/>

**HxD** —— 十六进制编辑器，改文件头、切尾随段时用。
<https://mh-nexus.de/en/hxd/>

**Detect It Easy** —— 文件类型与壳识别，比 `file` 命令细。
<https://github.com/horsicq/Detect-It-Easy>

**QR Research** —— 二维码识别，自带容错和纠错级别调整。

**Python 脚本类**（`stegopit.py` / `stegopvd.py` / `stegolsb.py`，作者 dhondta）—— 装 Python 3 后直接 `python xxx.py`，需要 Pillow。
<https://github.com/dhondta>

### 尾随归档为什么先给 7z

一图藏一包（PNG/JPEG 后面挂整个压缩包）是最常见的一类题。遇到这种，StethoScan 给的第一条命令是 `7z x 图片名 -oout -y`，而不是 `binwalk -e`。

原因是一次实测。样本 `MISC-神奇的二维码-BitcoinPay.png`，PNG 在偏移 28932 结束，后面挂 159.8 KB 的 RAR5。**这 159.8 KB 里其实是 4 个 RAR5 首尾相接**（`Rar!\x1a\x07\x01\x00` 在文件里恰好出现 4 次），binwalk 的判定是对的：

```
# binwalk：4 段全部定位正确，但它的 RAR5 提取器不支持，一条都提不出来
0x7104   RAR archive, version: 5, total size: 102 bytes     ← encode.txt
0x716A   RAR archive, version: 5, total size: 65192 bytes   ← flag.jpg + 嵌套加密 rar
0x17012  RAR archive, version: 5, total size: 4994 bytes    ← flag.doc（20 层 base64）
0x18394  RAR archive, version: 5, total size: 93363 bytes   ← 加密包，里面是 good.mp3
[-] Extraction of rar data at offset 0x7104 failed!
[-] Extraction of rar data at offset 0x716A failed!
[-] Extraction of rar data at offset 0x17012 failed!
[-] Extraction of rar data at offset 0x18394 failed!
产物目录：空

# 7z：一条命令，但只解第一个包
$ 7z x "MISC-神奇的二维码-BitcoinPay.png" -oout -y
Offset = 28932
Everything is Ok          → 只得到 encode.txt
```

所以两个工具各对一半：**binwalk 定位准、提取不行；7z 能解、但只看第一个包**。于是给的是「先 `7z x` 拿第一个包，同时明确告诉你后面还有几个、按签名切出来再逐个解」。

`7z` 会自己跳过前面的图片头找到归档起点，这一步不用先切字节。RAR5 别指望 `binwalk -e`：不是它认错，是它把解压甩给外部 `unrar`，Windows 上没这个命令，四条 `extraction failed` 就是全部产出（详见「局限」一节）。

### 泛化规则：先认族，再选命令

尾随段不止「压缩包」一种，所以这里不是给 RAR5 开特例，而是按真实类型分五族，每族一套动作模板：

| 尾随段是 | 断成 | 首选命令 | 为什么 |
|---|---|---|---|
| ZIP / RAR4 / RAR5 / 7z | 归档 | `7z x 图片名 -oout -y` | 有中央目录/块链，7z 能从任意偏移起解，跳过前缀 |
| gzip / bzip2 / xz / zstd / PDF | 单流 | 先 `python -c` 按偏移切，再解切出的段 | 单流格式必须从自己的魔数开始解，带前缀认不出 |
| PNG / JPEG / GIF / BMP / WEBP / TIFF | 图片 | 切出来存成 `tail.png` 直接看 | 图套图，压缩包那套工具用不上 |
| WAV / MP3 / FLAC / OGG / M4A | 音频 | 切出来存成 `tail.wav`，播一遍 + 看频谱 | 音套音，频域隐写只能人眼看 |
| 可打印文本 / base64 / hex | 文本 | 切出来存成 `tail.txt`，附带解一层的命令 | 尾随段经常就是一小段编码串 |
| 认不出 | 未知 | 切出来 + `binwalk -e` | 兜底 |

切出来的文件按真实类型命名（`tail.rar` 而不是 `tail.bin`），双击才知道用什么打开。

还有一个容易被忽略的坑：**尾随段里可能是好几个包首尾相接**（上面那个样本就是 4 个）。这时候 7z 只会解第一个，剩下的静默丢掉。所以扫到多个归档尾标记（ZIP 数 EOCD，RAR/7z 数归档签名）时，会额外给出按签名切段的命令：

```bash
python -c "import re,os;d=open(r'图片.png','rb').read();o=[m.start() for m in re.finditer(b'Rar!\x1a\x07\x01\x00',d)];os.makedirs('seg',exist_ok=True);[open('seg/%d.rar'%i,'wb').write(d[s:e]) for i,(s,e) in enumerate(zip(o,o[1:]+[len(d)]))];print([hex(x) for x in o])"
# → seg/0.rar seg/1.rar seg/2.rar seg/3.rar，再逐个 7z x
```

ZIP 的多包不用这么切（签名在每个条目里都有，数不清），交给 `binwalk -e` 按中央目录切。

最后提醒一句：包里解出来的东西常常不是终点。尾随包里装的经常就是一小段文本、一个口令、一个网址——几十字节的可打印串，默认它还有一层编码，解完再看是不是还要往下走。

### 路径怎么配

配置写在 `rules/tools.toml`。程序按这个顺序找：

1. 环境变量 `STETHOSCAN_RULES` 指向的文件
2. exe 同目录的 `rules/tools.toml` ← **就是「保存」写的地方**
3. exe 上一级目录的 `rules/tools.toml`
4. `%APPDATA%\StethoScan\tools.toml`
5. 都没有，用编译进程序的默认表

刻意不看当前工作目录：双击运行和命令行运行的 cwd 不一样，读同一份配置才可预期。

每一项长这样：

```toml
[[tools]]
id    = "exiftool"                       # 内部引用名，别改
name  = "ExifTool"                       # 界面上显示的名字
paths = ["D:/Tools/exiftool/exiftool.exe", "exiftool"]
cmd   = ["{self}", "-a", "-u", "-g1", "{file}"]
probe = ["{self}", "-ver"]               # 「测试」按钮跑这条
site  = "https://exiftool.org"
note  = "完整元数据；抽缩略图用 -b -ThumbnailImage"
```

- `paths` 是候选列表，从上往下试。写绝对路径就用绝对路径；只写命令名（如 `exiftool`）会去 PATH 里找。
- `cmd` 是启动模板，三个占位符：`{self}` 换成解析到的可执行文件，`{file}` 换成当前分析的文件，`{outdir}` 换成输出目录。
- `probe` 是自检模板，两个占位符：`{self}` 同上，`{cmd0}` 换成 `cmd` 的第一项。脚本类工具用 `{cmd0}` 就能跟着解释器走，不必在两处各写一遍 python 路径。
- `probe` 留空时只校验文件存在，不执行——**GUI 程序别配 probe**，否则一点测试就弹窗。
- 找不到就显示"未找到"，并给出安装地址——不会替你去下。

改完存盘，重新打开程序即生效，不用重新编译。

---

## 关于黑框

`StethoScan.exe` 是 release 编译，声明了 Windows 子系统，双击只有窗口，没有控制台。

- `cargo run` / debug 产物仍会挂一个控制台，方便看 panic 信息，这是故意的。
- 点「启动 7z」「启动 StegSolve」这类按钮时也不会闪黑框：所有子进程都带 `CREATE_NO_WINDOW`。
- `stethoscan-cli.exe` 本来就得有控制台，那是它的界面。

## 自己编译

```bat
cargo build --release
```

产物：

- `target\release\StethoScan.exe` —— GUI，无控制台窗口，约 4.2 MB
- `target\release\stethoscan-cli.exe` —— 命令行，约 1.7 MB

工程结构：

```
crates/
  stetho-core/   检测库，不依赖任何 UI
    src/rules.rs         规则加载：阈值 + 文案，外部文件优先
    src/descend.rs       归档下钻（ZIP 自己解，7z/RAR 走外部 7z）
    src/infer.rs         证据串联（假头 + 内嵌真文件 → 密文区间）
    src/derive.rs        派生视图（位平面 / 频谱 / 倒放·减速）
    src/probes/
      registry.rs        探针注册表：哪个格式跑哪些探针，全在这张表里
      meta.rs            EXIF / GPS（PNG eXIf、JPEG APP1、TIFF）
      jpeg_dct.rs        频域：baseline JPEG 系数解码 + JSteg 卡方
      audio_signal.rs    音频信号：摩斯 / DTMF 自动解码
      anomaly.rs         异常雷达 + 无条件位平面预览
      l4_mp4cov.rs       MP4 mdat 无主区间
      binary.rs          ELF/PE 指令级隐写方向
      printer.rs         打印机隐形点（MIC）
      l5_shapes.rs       形状解码（Multi-Tap / 数字→ASCII / 4 字符→2 字节）
      l5_fields.rs       表格/日志列分布异常
text_sweep.rs      字面 flag / PEM / UTF-16LE 文本（不假设位置）
office_hidden.rs   OOXML 隐藏文字：vanish / 白字 / 隐藏表 / 隐藏行列
      l0_file.rs ...     其余各层探针，签名统一成 fn(&FileCtx, &mut Sink)
  stetho-cli/    终端入口
  stetho-gui/    egui 界面
rules/
  tools.toml     外部工具注册表
  probes.toml    检测阈值
  hints.toml     finding 文案覆盖
```

---

## 加一个格式 / 改一句文案

三张外置表，改完下次分析就生效，**不用重新编译**：

| 表 | 管什么 | 改它需要重编译吗 |
|---|---|---|
| `rules/tools.toml` | 本机有哪些外部工具、装在哪、怎么启动 | 不用 |
| `rules/probes.toml` | 所有数值阈值（体积降级线、zlib 尝试次数、像素上限、base64 层数上限……） | 不用 |
| `rules/hints.toml` | 按 finding id 覆盖标题 / 说明 / 命令 | 不用 |

### 加一个格式支持

探针触发是表驱动的，`lib.rs` 里没有 `match`。以「BMP 的容器层检查」为例：

```rust
// crates/stetho-core/src/probes/registry.rs
pub const PROBES: &[ProbeSpec] = &[
    // ……
    ProbeSpec { exts: &["bmp"], gate: Gate::Always, run: adapters::bmp },
];
```

配套三件事：写探针函数（返回值随便，`fn(&FileCtx, &mut Sink)` 的适配壳在 `mod adapters` 里）、`mod.rs` 加 `pub mod`、`util.rs` 的 `MAGICS` 加一条签名让魔数认得出来。**共 4 处**，其中 3 处是照抄。

`gate` 是运行前提，现成的有 `Always` / `Image` / `ImageNoDegrade` / `NoDegrade` / `TextLike`。像素层探针不填 `exts`（空数组 = 不限格式），靠 `ImageNoDegrade` 拦住非图片。

### 改阈值

改 `rules/probes.toml` 对应那一段就行。验证过：把 `[text] max_layers` 从 32 改成 2，同一份 20 层 base64 的文件，报数从 `20` 变成 `≥ 2`，没重新编译。

阈值只决定「说不说」，不决定「准不准」——调高是让它少说话，不会让结论变可靠。

### 改文案

```toml
["text.whole_encoded"]
title = "整份文件就是一层编码"
actions = ["certutil -decode in.txt out.bin"]
```

id 怎么找：`stethoscan-cli 文件 --json out.json`，看 `findings[].id`。id 是稳定契约，不随文案变。

两个坑写在 `hints.toml` 头部：id 里带点，`[archive.encrypted]` 和 `["archive.encrypted"]` 两种写法都认（TOML 会把前者解析成两层嵌套，程序摊平了）；`actions` 非空会**替换**原有动作，想保留就加 `keep_actions = true`。

### 没外置的部分

签名表（`util.rs` 的 `MAGICS` / `EMBED_SIGS`）、扩展名分组（`l0_file.rs` 的 `EXT_GROUPS`）、通道组合（`l2_scan.rs` 的 `CHANNEL_SETS`）仍然写在代码里。这些是**编译期常量数组**，加一条也是抄一行，但改完要重新编译。没做成 TOML 的原因是签名得按字节精确匹配，放进 TOML 要转义成 hex 再解回来，多一层出错的地方，收益不值。

---

## 局限

这一节把已知的限制一次说全。分三类：默认跑不通的（缺依赖或只有 Linux 版）、命令要换写法的、工具本身做不到的。

前提先说清楚：**这套工具在 Windows 上不需要 WSL**。下面列这些，是为了说明「网上抄来的命令为什么报错」，不是说这题在 Windows 上做不了——每一条都给了替代路径，其中 binwalk 那条是实测验证过的。

### A. 默认跑不通：缺依赖或只在 Linux 上有的

| 什么 | 报错 / 原因 | Windows 怎么办 |
|---|---|---|
| `binwalk -e` 提取 RAR（没装 unrar） | `Failed to spawn external extractor for 'rar' signature: program not found`。binwalk v3 自己不解 RAR，它 spawn 外部 `unrar` | 两条路：① 装 UnRAR.exe 并进 PATH（实测可行，见下）；② 直接 `7z x 图片名 -oout -y` |
| `unrar x -p密码 xxx.rar` | 网上 WP 的标准写法，`unrar` 是 RARLAB 的 **Linux** 命令行工具 | `7z x "xxx.rar" -p密码 -oout -y` |
| `stegseek` | 官方不发 Windows 原生构建，只能 WSL / Docker | 没有等价物。先在 Windows 上确认 steghide 里真有东西，再考虑开 WSL |
| `base64 -d` | GNU coreutils。cmd 没有；Git Bash 自带 | PowerShell：`[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Get-Content -Raw x.txt)))` |
| `zsteg` | Ruby gem，Windows 上要凑齐 Ruby + gem 环境 | StegSolve 的 Data Extract 手动试，或改用 Python 脚本 |
| `foremost` / `scalpel` / `photorec` | Linux 取证工具链 | `binwalk` 定位 + 按偏移用 Python 切；看不见的再用 HxD |
| `xxd` / `strings` / `file` | 随 Linux 发行版 | Git Bash（装了 Git 就有）；或 HxD / DIE |

关于 UnRAR：Windows 其实有 RARLAB 的命令行版 `UnRAR.exe`，装上之后 binwalk 就能提 RAR 了。**这条我们实测验证过**：把 `UnRAR.exe` 改名为 `unrar.exe` 放进 PATH 后，对同一张图跑 `binwalk -e`，四段里未加密的三段全部成功（`encode.txt`、`flag.jpg`、嵌套 rar、`flag.doc` 都出来了），只有加密的那段失败：

```
[+] Extraction of rar data at offset 0x7104 completed successfully   ← encode.txt
[+] Extraction of rar data at offset 0x716A completed successfully   ← flag.jpg + 嵌套 rar
[+] Extraction of rar data at offset 0x17012 completed successfully  ← flag.doc
[-] Extraction of rar data at offset 0x18394 failed!                 ← 加密段
Analyzed 1 file for 85 file signatures in 15.2 seconds
```

注意最后那行耗时：正常只要 65 ms，因为加密段让 unrar 折腾了十几秒。所以宁可走 `7z`——它不依赖 unrar、能带 `-p` 解加密包、也不会因为一个加密段拖慢整批。

装法（只影响 binwalk，不影响本工具）：

```bat
:: 下 rarlab 的 unrarw64.exe（自解压），用 7z 解出 UnRAR.exe
7z x unrarw64.exe -ounrar
:: 改名为 unrar.exe，放进一个已在 PATH 的目录
copy unrar\UnRAR.exe C:\Windows\unrar.exe
```

### B. Windows 能跑，但命令得换写法

| 网上常见的 | Windows 写法 |
|---|---|
| `binwalk -e xxx.png` | `7z x "xxx.png" -oout -y`（RAR / ZIP / 7z 都能吃整图） |
| `unrar x -p<密码> a.rar` | `7z x "a.rar" -p<密码> -oout -y` |
| `while base64 -d f > t; do mv t f; done` | Git Bash 能直接跑；cmd 里用工具给的 python 一行循环 |
| `sox` 出频谱 | `ffmpeg -i a.mp3 -lavfi showspectrumpic=s=1600x900 spec.png` |
| `audacity` | 有 Windows 版，一样用 |

两个容易踩的细节：

- **`7z` 的 `-p` 后面不能有空格**。`-p123456` 对，`-p 123456` 会把口令当成文件名。
- **路径带中文或空格**要加引号；`7z` 对 `&`、`^`、`%` 这类字符敏感，尽量整体加引号。

### C. 工具本身做不到（跟平台无关）

- **不内置解码器**。需要写代码才能解的手法，它只给形状和思路，不产出明文。
- **只报结构，不报内容**。比如「整个文件是 base64，套了 N 层」只给层数和解码命令，不会把解出来的字符串印在界面上——解码那一步是使用者自己跑的。同理，位平面、COM 段里读到的文本只给短预览当证据，不当答案。
- **整文件是十六进制时不报**。hex 字符集是 base64 的子集，硬按 base64 解只会得到乱码；与其给个假结论，不如沉默，用 `HxD` 或 `bytes.fromhex` 自己看。
- **结构解析只覆盖** PNG / JPEG / GIF / WAV / MP3 / MP4 / PDF / ZIP / RAR / GZIP。BMP / TIFF / WEBP / AVI / MKV 只有字节层（尾随、内嵌签名、熵、填充），没有像素级或帧级分析。
- **音频：只自动解摩斯和 DTMF**。工具会生成频谱图、倒放、0.55×、倒放+减速四份派生音频（`--derive` 或 GUI「派生」）；「频谱上写了什么」「倒放出来是什么」仍要靠人看人听。
- **频域只覆盖 baseline JPEG 的 JSteg 类**。渐进式（SOF2）不解，会明确提示；F5 / OutGuess 需要另外的判据；低嵌入率检出率会下降。
- **不解析二维码内容**。图上有个二维码它只当图片看，扫码得另找工具。
- **下钻但不串链**。ZIP/7z/RAR 会自动解出成员逐个分析（深度 2、加密成员跳过），但不会把「A 文件解出来的口令」自动喂给「B 文件」——`ch16` 那种 step1→step4 的链，仍要人把口令递过去。这是当前架构最实在的上限。
- **判定层错误会传导**。`real_eof` 判错（比如 JPEG 数据里出现假的 `FFD9`），后面所有动作都跟着错，而且是自信地错。
- **超过 160 MB 降级**：跳过像素级与熵扫描，只做字节层。
- **统计类判据封顶**。卡方、熵这类单打独斗置信度最高 0.7，必须有结构性证据交叉印证才能到 0.9 以上。宁可漏报，不制造恐慌。
- **不爆破口令**，也不内置隐写算法实现。
- 面向 CTF 与教学样本。恶意样本请先在隔离环境里处理。

### D. 照抄网上的 WP 会卡在哪

以 NSSCTF [SWPU 2019]「神奇的二维码」为例（完整评测见 `bench/case_bitcoinpay/REPORT.md`），WP 的流程是 `binwalk -e` 分离 → `unrar x -p...` 解压 → 循环 base64。原样搬到 Windows：

1. **没装 unrar 时，第一步就断**。`binwalk -e` 报 `program not found`，四条 extraction failed，产物目录是空的。
2. **装了 unrar 能跑通前三段**（实测），但加密的第 4 段仍然失败——而那正是 `good.mp3` 所在的包。这一步绕不过去，得换能带 `-p` 的 `7z`。
3. `unrar x -p...` 在 cmd 里没有这个命令；Windows 的 `UnRAR.exe` 参数写法也不同。
4. 循环 base64 依赖 bash。

工具现在给出的完整 Windows 路径：

```bat
:: 1. 拿第一个包（同时会提示后面还有几个）
7z x "图片.png" -oout -y

:: 2. 按签名把 4 段切出来（工具给的就是这条）
python -c "import re,os;d=open(r'图片.png','rb').read();o=[m.start() for m in re.finditer(b'Rar!\x1a\x07\x01\x00',d)];os.makedirs('seg',exist_ok=True);[open('seg/%d.rar'%i,'wb').write(d[s:e]) for i,(s,e) in enumerate(zip(o,o[1:]+[len(d)]))];print([hex(x) for x in o])"

:: 3. 逐个解；加密的带 -p，口令来自上一层解出来的明文
7z x seg\1.rar -oout2 -y
7z x seg\3.rar -oout4 -p<上一步解出来的口令> -y
```

全程 cmd / PowerShell 可跑，不需要 WSL。**记住那条密码陷阱**：`7z x` 解加密包不带 `-p` 不会报错，会静默把文件写成 0 字节。

另一类陷阱是「命令能跑、退出码 0，但产物是坏的」（实测见 `bench/case_ch17/REPORT.md`）：从 MP4 里剥音轨，网上清一色给 `ffmpeg -i x.mp4 -vn -acodec copy out.wav`。音轨是 AAC 时 ffmpeg 照写不误，产出 fmt 标签 `0x00FF` 的假 WAV——RIFF 头是真的、里面装的是压缩流，Audacity 打开就是噪声，而且看不出哪里错了。正确写法是转码：

```bat
ffmpeg -i keypass.mp4 -vn -c:a pcm_s16le -ar 44100 out.wav
```

工具现在会读 MP4 的 `stsd` 判断音轨编码，按编码给对应的命令（PCM 才给 copy）。反过来，拿到一个「WAV」也别直接信：先看 fmt 标签是不是 1（PCM），不是就先转码——工具对这类文件会直接报 `wav.non_pcm`。
