# smp2mp3

把廉价蓝牙音响 / 儿童故事机 / 学习机 / 念佛机 / 睡眠音响（多为杰理 Jieli SoC 方案）里的 `.smp` 音频还原成任何播放器都能播的 `.mp3`。

> 详细逆向分析过程（密钥是怎么找到的、帧头为什么"说谎"、4116 个文件如何全部转换成功）见 [SMP_DECRYPT.md](SMP_DECRYPT.md)。
> 详细 reverse-engineering write-up (how the key was found, why the frame headers "lie", and how all 4116 files were recovered): see [SMP_DECRYPT.md](SMP_DECRYPT.md).

---

## 中文

### 这是什么

`.smp` 文件**不是**一种新的音频格式，它本质上就是一段 MP3 音频流，但被两层手段保护了起来，所以只有那台机器能放：

1. **XOR 加密**：整段流被一个 4 字节密钥循环异或（本库为 `89 6B A5 22`）。密文对任何 MP3 解码器都是乱码。
2. **非标准帧头**：固件给 MPEG-2 流写入的 version 位是标准规范里的"保留（非法）"值 `10`，标准解析器会直接拒绝；固件自己的解码器则认这套"假头"。

`smp2mp3.py` 把这两层都处理掉，输出**只包含解密后 MP3 流本体**的 `.mp3`（丢弃前置 ID3v2 tag 和尾部 MP3GAIN/APETag 元数据），并**原样保留固件帧头**（因为本机解码器栈只认固件头，见 `SMP_DECRYPT.md` §3.3 的实验）。

### 内置密钥

| 密钥（hex） | 设备 |
|---|---|
| `896BA522` | 万章蓝牙音响（本项目 `cont/` 全部文件） |
| `9E249649` | 火火兔早教机 |
| `1A428607` | 另一款故事机 |

密钥不同时可用 `--key` 指定，或用十六进制编辑器自行提取（见下文）。

### 安装

仅需 Python 3，**无任何第三方依赖**。

### 用法

```bash
python3 smp2mp3.py cont --outdir dist        # 整目录批量转换
python3 smp2mp3.py file.smp                  # 单文件 → file.mp3
python3 smp2mp3.py dir/ dir2/ --outdir mp3/  # 多目录批量，输出到同一目录
python3 smp2mp3.py file.smp --key 896ba522   # 强制指定密钥
python3 smp2mp3.py file.smp -o out.mp3 --force  # 自定义输出并覆盖
python3 smp2mp3.py cont -q                   # 安静模式
```

批量模式下，已存在的输出默认跳过（`SKIP`），`--force` 可覆盖；不同目录同名文件会自动加父目录名区分。

### 工作原理

每个文件走三级流水线：

1. **fast path** —— 若整个文件就是一张干净的帧网格（文件大小为 168 的整数倍，且 ≥99.9% 的 168B 块以合法同步字开头），直接整文件 XOR 输出，无需扫描（覆盖 707 个干净文件）。
2. **slow path** —— 否则对每个候选密钥：在密文里正则扫描"被密钥加密后的同步字"（全部 32 个合法值 × 4 种相位）→ 每个候选起点用 24 帧"试走"判定真实 MPEG 版本（因为帧头 version 位不可信）→ 全量走格，坏帧触发 ≤300 B 重同步窗口（预算 `max(8, 16+n/500)` 次），距文件尾 <2048 B 的坏帧视为 trailer 并截断 → 多个候选都能走通时取覆盖帧数最多者，tag 前缀自然丢弃。
3. **fallback** —— 以上都不匹配时，尝试当作未加密 MP3 处理。

性能：不做逐字节循环，按 4 个相位各做一次 `bytes.translate`，全库 4116 个文件转换仅约 27 秒。

### 验证结果

- `dist/` 全部 4116 个输出经 `ffmpeg -v error -f null` 解码：**0 个文件产生任何错误行**；
- 21 个抽样文件做语音特征分析（RMS / 过零率 / 有声占比）全部确认为真实语音；
- Apple 原生 `afinfo` 可正常打开特殊文件（VBR、Layer II），macOS 播放器直接可播；
- 结果：`4116 converted, 0 skipped, 0 failed`。

### 目录结构

| 路径 | 内容 |
|---|---|
| `cont/` | 原始 `.smp` 文件（本仓库含示例） |
| `smp2mp3.py` | v3 解密工具 |
| `SMP_DECRYPT.md` | 完整逆向分析文档 |

### 换一台设备：怎么找密钥

1. 用十六进制编辑器打开该设备的 `.smp`，看前 168 字节（通常恰好一个 MP3 帧）；
2. 找高频重复的 4 字节组（大量 `0xFF` 明文字节会变成常量密文），或与已知 MP3 帧头 `FF Ex …` 逐字节异或；
3. `python3 smp2mp3.py file.smp --key <8位hex>` 验证：状态行出现 `key=… MPEG-2 56kbps/24kHz Nf M:SS OK` 即正确。

### 已知限制

1. 约 6% 的文件是 11.025 kHz / 16–32 kbps 低音质档，听感比 44.1k 档"闷"——原始编码如此，非转换损失；
2. MPEG-2 文件的帧头 version 位是标准保留值，本机及主流播放器可正常播放，极个别严格遵循标准的播放器可能异常；
3. 全库唯一的 Layer II 文件（0031）帧头声称 MPEG-1 但帧网格尺寸只匹配 MPEG-2.5，严格标准播放器解析它可能异常（工具已按帧网格正确归类）。

---

## English

### What it is

A `.smp` file is **not** a new audio format. It is an ordinary MP3 audio stream locked behind two layers of protection, which is why only the original device can play it:

1. **XOR encryption** — the whole stream is XORed with a repeating 4-byte device key (`89 6B A5 22` for this library). The ciphertext is noise to any MP3 decoder.
2. **Non-standard frame headers** — the firmware writes the "reserved (illegal)" version bits `10` for its MPEG-2 streams, so standard parsers reject the frames, while the device's own decoder accepts its own "lying" headers.

`smp2mp3.py` removes both layers and writes a plain `.mp3` containing **only the decrypted stream** (leading ID3v2 tags and trailing MP3GAIN/APETag metadata are dropped). The firmware's original frame headers are kept untouched, because this machine's decoder stack accepts the firmware headers and rejects the "corrected" standard ones (experiment in `SMP_DECRYPT.md` §3.3).

### Built-in keys

| Key (hex) | Device |
|---|---|
| `896BA522` | Wanzhang Bluetooth speaker (all files in `cont/`) |
| `9E249649` | Huohuotu early-education machine |
| `1A428607` | Another story machine |

Use `--key` for other devices, or extract the key yourself with a hex editor (see below).

### Requirements

Python 3 only. **No third-party dependencies.**

### Usage

```bash
python3 smp2mp3.py cont --outdir dist        # batch convert a directory
python3 smp2mp3.py file.smp                  # single file -> file.mp3
python3 smp2mp3.py dir/ dir2/ --outdir mp3/  # multiple dirs, one output dir
python3 smp2mp3.py file.smp --key 896ba522   # force a specific key
python3 smp2mp3.py file.smp -o out.mp3 --force  # custom output, overwrite
python3 smp2mp3.py cont -q                   # quiet mode
```

In batch mode, existing outputs are skipped by default (`SKIP`); `--force` overwrites. Same-named files from different directories are disambiguated automatically.

### How it works

Each file goes through a three-stage pipeline:

1. **fast path** — if the whole file is one clean frame grid (size is a multiple of 168 and ≥99.9% of the 168-byte blocks start with a valid sync), XOR the whole file and output it; no scanning needed (covers 707 clean files).
2. **slow path** — otherwise, for each candidate key: regex-scan the ciphertext for "key-encrypted sync words" (all 32 legal values × 4 phases) → trial-walk 24 frames from each candidate start to determine the real MPEG version (the header version bits cannot be trusted) → walk the full grid, with a ≤300-byte resync window on bad frames (budget `max(8, 16+n/500)`), and treat a bad frame within 2048 bytes of EOF as the trailer and cut there → when several candidates survive, the one covering the most frames wins, so the tag prefix is naturally dropped.
3. **fallback** — if nothing matches, try the file as an unencrypted MP3.

Performance: instead of a byte-by-byte loop, it does one `bytes.translate` per key phase; converting all 4116 files takes about 27 seconds.

### Verification

- All 4116 outputs in `dist/` decoded with `ffmpeg -v error -f null`: **zero files produced any error line**;
- 21 sampled files analyzed for speech features (RMS / zero-crossing rate / voiced ratio) — all confirmed as real speech;
- Apple's native `afinfo` opens the special files (VBR, Layer II) fine, so macOS players play them directly;
- Result: `4116 converted, 0 skipped, 0 failed`.

### Layout

| Path | Contents |
|---|---|
| `cont/` | original `.smp` files (examples in this repo) |
| `smp2mp3.py` | v3 decryption tool |
| `SMP_DECRYPT.md` | full reverse-engineering write-up |

### Finding the key for a different device

1. Open a `.smp` from that device in a hex editor and look at the first 168 bytes (usually exactly one MP3 frame);
2. Look for a high-frequency repeating 4-byte group (many `0xFF` plaintext bytes become constant ciphertext), or XOR it byte-by-byte against a known MP3 frame header `FF Ex …`;
3. Verify with `python3 smp2mp3.py file.smp --key <8 hex chars>` — a status line like `key=… MPEG-2 56kbps/24kHz Nf M:SS OK` means it's correct.

### Known limitations

1. About 6% of the files are low-quality 11.025 kHz / 16–32 kbps streams and sound "muffled" compared with the 44.1 kHz ones — that is the original encoding, not a conversion loss;
2. The MPEG-2 files carry the reserved version bits in their frame headers. This machine's stack and most mainstream players handle them fine, but a strictly standards-compliant player may choke on individual files;
3. The library's only Layer II file (0031) claims MPEG-1 in its header but its frame grid only matches MPEG-2.5; a strict player may parse it oddly (the tool classifies it by the grid and handles it correctly).
