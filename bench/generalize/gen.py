#!/usr/bin/env python3
"""生成一批「不在 Root-Me 语料里」的合成样本，用来检验工具是不是只对那 20 个文件有效。

每个生成器都按公开算法的**一般形式**实现，参数（尺寸、文本、通道、n、偏移）故意和语料不同：
  - LSB：320×240、随便一段口令、RGB 三通道
  - LSB 偏移：前 200 个像素不写，载荷从中间开始（已知的盲扫起点限制，用来量化）
  - EMD n=2 / n=3：另一段文本、另一种组大小
  - APNG：5 帧延迟 = HELLO 的 ASCII
  - EXIF GPS：用 exiftool 写一组巴黎坐标
  - Whitespace：行尾空白组成的变长程序（bit 不整除 8）
  - 字段编码：3000 行、id 只有 50 种 AA99
  - 尾随 ZIP：PNG 后面挂一个真 zip
  - 负例：真实照片、DOCX（zip 套 XML）、随机二进制、干净 PNG
"""
import io
import math
import os
import random
import sys
import zipfile

import numpy as np
from PIL import Image

OUT = sys.argv[1] if len(sys.argv) > 1 else "out"


def base_img(w=320, h=240, seed=1):
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:h, 0:w]
    r = (60 + 150 * x / w).astype(np.int16)
    g = (80 + 120 * y / h).astype(np.int16)
    b = (100 + 80 * (x + y) / (w + h)).astype(np.int16)
    a = np.stack([r, g, b], -1) + rng.integers(-4, 5, (h, w, 3))
    return np.clip(a, 0, 255).astype(np.uint8)


def save(a, name):
    Image.fromarray(a, "RGB").save(os.path.join(OUT, name))


def emb_lsb(a, payload, offset_px=0):
    bits = "".join(f"{b:08b}" for b in payload)
    flat = a.reshape(-1, 3)
    i = 0
    for bit in bits:
        px = offset_px + i // 3
        if px >= len(flat):
            break
        c = i % 3
        flat[px][c] = (flat[px][c] & 0xFE) | int(bit)
        i += 1
    return a


def emb_emd(a, payload, n=2):
    m = 2 * n + 1
    k = 3
    digits = []
    for b in payload:
        v = b
        ds = []
        for _ in range(k):
            ds.append(v % m)
            v //= m
        digits.extend(reversed(ds))
    h, w = a.shape[:2]
    di = 0
    inv = pow(n, -1, m)  # n 在模 m 下可逆（gcd(n, 2n+1)=1）
    for y in range(h):
        x = 0
        while x + n <= w and di < len(digits):
            g = [int(a[y, x + i, 0]) for i in range(n)]
            f = sum((i + 1) * g[i] for i in range(n)) % m
            t = ((digits[di] - f) * inv) % m
            val = g[-1] + t
            if val > 255:
                val = g[-1] - (m - t)
            a[y, x + n - 1, 0] = max(0, min(255, val))
            di += 1
            x += n
    return a


def make_apng(path, msgs=b"HELLO"):
    frames = []
    for i in range(len(msgs)):
        a = base_img(64, 64, seed=10 + i)
        frames.append(Image.fromarray(a, "RGB"))
    frames[0].save(
        path,
        save_all=True,
        append_images=frames[1:],
        duration=[int(c) for c in msgs],
        loop=0,
    )


def main():
    random.seed(7)
    os.makedirs(OUT, exist_ok=True)

    # 1. 标准 LSB（文本）
    a = base_img(seed=2)
    save(emb_lsb(a.copy(), b"GENERIC_LSB_SAMPLE_2026"), "lsb_text.png")

    # 2. LSB 但载荷不从第 0 个像素开始
    a = base_img(seed=3)
    save(emb_lsb(a.copy(), b"OFFSET_LSB_SAMPLE", offset_px=200), "lsb_offset200.png")

    # 3. EMD n=2
    a = base_img(400, 300, seed=4)
    save(emb_emd(a.copy(), b"EMD n2 generic sample text!", n=2), "emd_n2.png")

    # 4. EMD n=3
    a = base_img(400, 300, seed=5)
    save(emb_emd(a.copy(), b"EMD n3 generic sample text!", n=3), "emd_n3.png")

    # 5. APNG：帧延迟里放 HELLO
    make_apng(os.path.join(OUT, "apng_hello.png"))

    # 6. EXIF GPS（用 exiftool 写）
    a = base_img(seed=6)
    jpg = os.path.join(OUT, "exif_gps.jpg")
    Image.fromarray(a, "RGB").save(jpg, quality=90)
    os.system(
        f'exiftool -q -overwrite_original -GPSLatitude=48.8584 -GPSLatitudeRef=N '
        f'-GPSLongitude=2.2945 -GPSLongitudeRef=E -Software=GenericCam "{jpg}"'
    )

    # 7. Whitespace 程序（行尾空白，bit 不整除 8）
    lines = []
    total = 0
    for i in range(60):
        nbits = 3 + (i % 4)  # 3..6
        bits = [random.randint(0, 1) for _ in range(nbits)]
        tail = "".join("\t" if b else " " for b in bits)
        lines.append(f"line {i:02d} of a poem that is cover text{tail}")
        total += nbits
    if total % 8 == 0:
        lines[-1] += " "
        total += 1
    with open(os.path.join(OUT, "whitespace.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    # 8. 字段编码：3000 行、id 只有 50 种 AA99
    with open(os.path.join(OUT, "fields.csv"), "w", encoding="utf-8") as f:
        for i in range(3000):
            f.write(f'id="AA{i % 50:02}", city="City {i % 700}", tmp="{i % 30}"\n')

    # 9. 尾随 ZIP
    a = base_img(seed=9)
    png = os.path.join(OUT, "tail_zip.png")
    Image.fromarray(a, "RGB").save(png)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            zipfile.ZipInfo("secret.txt", date_time=(2026, 1, 1, 0, 0, 0)),
            "hidden in trailing zip\n",
        )
    with open(png, "ab") as f:
        f.write(buf.getvalue())

    # 负例 1：干净照片
    Image.fromarray(base_img(800, 600, seed=11), "RGB").save(
        os.path.join(OUT, "neg_photo.jpg"), quality=88
    )
    # 负例 2：DOCX（zip 套 xml）
    docx = os.path.join(OUT, "neg_doc.docx")
    with zipfile.ZipFile(docx, "w") as z:
        z.writestr(
            zipfile.ZipInfo("[Content_Types].xml", date_time=(2026, 1, 1, 0, 0, 0)),
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        z.writestr(
            zipfile.ZipInfo("word/document.xml", date_time=(2026, 1, 1, 0, 0, 0)),
            '<?xml version="1.0"?><w:document xmlns:w="x"><w:body><w:p><w:r><w:t>hello</w:t></w:r></w:p></w:body></w:document>',
        )
    # 负例 3：随机二进制
    with open(os.path.join(OUT, "neg_random.bin"), "wb") as f:
        f.write(random.Random(99).randbytes(30000))
    # 负例 4：干净 PNG
    Image.fromarray(base_img(seed=12), "RGB").save(os.path.join(OUT, "neg_clean.png"))

    # 5. 音频：摩斯 / DTMF / 单音负例
    make_wav(os.path.join(OUT, "morse.wav"), morse_samples("SOS TEST", 8000), 8000)
    make_wav(os.path.join(OUT, "dtmf.wav"), dtmf_samples("1234567890", 8000), 8000)
    make_wav(os.path.join(OUT, "neg_tone.wav"), sine(440.0, 1500.0, 8000, 0.5), 8000)
    make_silenteye(os.path.join(OUT, "silenteye.wav"), "flag{silenteye_sample}")
    make_lsb_offset(os.path.join(OUT, "lsb_offset.png"), "flag{lsb_after_header}")
    make_chunk_base64(os.path.join(OUT, "chunk_base64.png"), "flag{base64_in_custom_chunk}")
    make_tail_flag(os.path.join(OUT, "tail_flag.png"), "flag{after_iend}")
    make_hidden_docx(os.path.join(OUT, "hidden_doc.docx"), "flag{hidden_vanish}")
    make_pem_bmp(os.path.join(OUT, "pem_in_bmp.bmp"))
    make_hidden_xlsx(os.path.join(OUT, "hidden_sheet.xlsx"))
    make_utf16_flag(os.path.join(OUT, "utf16_flag.bin"), "flag{utf16_hidden}")


def sine(freq, ms, sr, amp=0.5):
    n = int(sr * ms / 1000.0)
    return [amp * math.sin(2 * math.pi * freq * i / sr) for i in range(n)]


def silence(ms, sr):
    return [0.0] * int(sr * ms / 1000.0)


def make_wav(path, samples, sr):
    import struct

    data = b"".join(struct.pack("<h", max(-32768, min(32767, int(v * 32767)))) for v in samples)
    with open(path, "wb") as f:
        f.write(b"RIFF")
        f.write(struct.pack("<I", 36 + len(data)))
        f.write(b"WAVEfmt ")
        f.write(struct.pack("<IHHIIHH", 16, 1, 1, sr, sr * 2, 2, 16))
        f.write(b"data")
        f.write(struct.pack("<I", len(data)))
        f.write(data)


MORSE_CODE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
    "8": "---..", "9": "----.",
}


def morse_samples(text, sr, dot_ms=60.0, freq=700.0):
    out = []
    words = text.split()
    for wi, word in enumerate(words):
        for ci, ch in enumerate(word):
            code = MORSE_CODE.get(ch.upper())
            if not code:
                continue
            for si, sym in enumerate(code):
                dur = dot_ms if sym == "." else dot_ms * 3
                out += sine(freq, dur, sr, 0.6)
                if si + 1 < len(code):
                    out += silence(dot_ms, sr)
            if ci + 1 < len(word):
                out += silence(dot_ms * 3, sr)
        if wi + 1 < len(words):
            out += silence(dot_ms * 7, sr)
    out += silence(200, sr)
    return out


DTMF_FREQ = {
    "1": (697, 1209), "2": (697, 1336), "3": (697, 1477),
    "4": (770, 1209), "5": (770, 1336), "6": (770, 1477),
    "7": (852, 1209), "8": (852, 1336), "9": (852, 1477),
    "*": (941, 1209), "0": (941, 1336), "#": (941, 1477),
}


def dtmf_samples(digits, sr):
    out = []
    for d in digits:
        r, c = DTMF_FREQ[d]
        n = int(sr * 0.08)
        out += [
            0.35 * math.sin(2 * math.pi * r * i / sr) + 0.35 * math.sin(2 * math.pi * c * i / sr)
            for i in range(n)
        ]
        out += silence(40, sr)
    return out


def make_lsb_offset(path, message, w=160, h=160):
    """R 通道 bit0 藏 base64，载荷前故意放 4 字节长度头 —— 回归「载荷不从第 0 字节开始」。"""
    import base64
    import struct
    import zlib

    payload = len(message).to_bytes(4, "big") + base64.b64encode(message.encode())
    payload += b"\x00" * 64
    bits = []
    for byte in payload:
        for k in range(7, -1, -1):  # MSB first
            bits.append((byte >> k) & 1)

    rows = []
    pi = 0
    for y in range(h):
        row = bytearray()
        for x in range(w):
            r = (x * 2 + y) % 200 + 20
            g = (x + y * 2) % 180 + 30
            b = (x ^ y) % 160 + 40
            if pi < len(bits):
                r = (r & 0xFE) | bits[pi]
                pi += 1
            row += bytes([r, g, b])
        rows.append(b"\x00" + bytes(row))  # filter type 0

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(b"".join(rows), 9)))
        f.write(chunk(b"IEND", b""))


def _tiny_png_bytes(w=48, h=48):
    import struct
    import zlib

    rows = []
    for y in range(h):
        row = bytearray()
        for x in range(w):
            row += bytes([x * 5 % 256, y * 5 % 256, (x + y) * 3 % 256])
        rows.append(b"\x00" + bytes(row))

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
            + chunk(b"IEND", b""))


def make_tail_flag(path, message):
    """IEND 后面直接跟一句 flag（短尾随文本，<32 字节）。"""
    open(path, "wb").write(_tiny_png_bytes() + b"\r\n" + message.encode() + b"\r\n")


def make_hidden_docx(path, message):
    """最小 docx：一段 w:vanish 隐藏文字。"""
    import zipfile

    document = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:body><w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>' + message + '</w:t></w:r></w:p></w:body></w:document>')
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr("word/document.xml", document)


def make_pem_bmp(path):
    """24 位 BMP，像素数据里放一段 PEM 私钥文本。"""
    import struct

    w, h = 16, 16
    pem = (b"-----BEGIN RSA PRIVATE KEY-----\r\n"
           b"MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\r\n"
           b"-----END RSA PRIVATE KEY-----\r\n")
    pixels = bytearray(w * h * 3)
    pixels[:len(pem)] = pem
    for i in range(len(pem), len(pixels)):
        pixels[i] = (i * 7) % 256
    pad = (4 - (w * 3) % 4) % 4
    raw = bytearray()
    for y in range(h):
        raw += pixels[y * w * 3:(y + 1) * w * 3] + b"\x00" * pad
    with open(path, "wb") as f:
        f.write(b"BM" + struct.pack("<IHHI", 54 + len(raw), 0, 0, 54))
        f.write(struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(raw), 2835, 2835, 0, 0))
        f.write(raw)


def make_hidden_xlsx(path):
    """最小 xlsx：workbook 里有一个隐藏工作表。"""
    import zipfile

    wb = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
          '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/>'
          '<sheet name="Secret" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>')
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr("xl/workbook.xml", wb)


def make_utf16_flag(path, message):
    """UTF-16LE 文本（模拟 .doc/.xls 正文里的 flag）。"""
    open(path, "wb").write(b"\x00\x01\x02\x03" + message.encode("utf-16-le") + b"\x00\x00")


def make_chunk_base64(path, message, w=48, h=48):
    """PNG 的非标准 chunk 里放一段 base64 —— 回归「自定义块里的文本要认出来」。"""
    import base64
    import struct
    import zlib

    rows = []
    for y in range(h):
        row = bytearray()
        for x in range(w):
            row += bytes([x * 5 % 256, y * 5 % 256, (x + y) * 3 % 256])
        rows.append(b"\x00" + bytes(row))

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    b64 = base64.b64encode(message.encode())
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(b"".join(rows), 9)))
        f.write(chunk(b"zZzZ", b64))
        f.write(chunk(b"IEND", b""))


def make_silenteye(path, message, sr=8000, seconds=6.0, bits=3, channels=2):
    """按 SilentEye 0.4 的 WAV 算法造一个载密样本（normal 预设：3bit × 2 声道、头在尾）。

    关键点：它按「字节交换」读写，所以 16 位 little-endian 文件里，数据实际落在
    每个采样的高字节低 3 位。载荷是 qCompress：4 字节大端原始长度 + zlib。
    """
    import struct
    import zlib

    data = b"2" + message.encode("utf-8")  # Data 格式 2 = UTF8
    comp = zlib.compress(data)
    payload = len(data).to_bytes(4, "big") + comp
    nf = int(sr * seconds)
    # 底噪 + 两个正弦，像一段音乐
    frames = []
    for i in range(nf):
        t = i / sr
        v = 0.35 * math.sin(2 * math.pi * 440 * t) + 0.2 * math.sin(2 * math.pi * 660 * t)
        s = int(v * 32767)
        frames.append([s & 0xFFFF] * channels)

    mask = (1 << bits) - 1

    def write_bits(idx, raw):
        bit_i = 0
        for i in idx:
            for c in range(channels):
                v = 0
                for k in range(bits):
                    bit = (raw[bit_i // 8] >> (bit_i % 8)) & 1 if bit_i // 8 < len(raw) else 0
                    v |= bit << k
                    bit_i += 1
                # 高字节低 bits 位 = 数据（对应 SilentEye 的字节交换）
                hi = (frames[i][c] >> 8) & 0xFF
                hi = (hi & ~mask) | (v & mask)
                frames[i][c] = (frames[i][c] & 0xFF) | (hi << 8)

    hdr_frames = (32 + channels * bits - 1) // (channels * bits)
    write_bits(range(nf - hdr_frames, nf), len(payload).to_bytes(4, "little"))
    need = (len(payload) * 8 + channels * bits - 1) // (channels * bits)
    step = nf // need
    write_bits([k * step for k in range(need)], payload)

    pcm = b"".join(struct.pack("<H", f) for row in frames for f in row)
    with open(path, "wb") as f:
        f.write(b"RIFF")
        f.write(struct.pack("<I", 36 + len(pcm)))
        f.write(b"WAVEfmt ")
        f.write(struct.pack("<IHHIIHH", 16, 1, channels, sr, sr * channels * 2, channels * 2, 16))
        f.write(b"data")
        f.write(struct.pack("<I", len(pcm)))
        f.write(pcm)


if __name__ == "__main__":
    main()
