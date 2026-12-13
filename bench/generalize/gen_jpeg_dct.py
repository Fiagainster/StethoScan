#!/usr/bin/env python3
"""构造两张「系数可控」的 JPEG，用来端到端验证 DCT 卡方检测。

思路：借一张真 JPEG 的文件头（DQT/SOF0/DHT/SOS），把熵编码数据换成我们自己的系数，
这样不需要实现 DCT/IDCT，也能得到「系数分布已知」的合法 JPEG。

输出：
  jpeg_natural.jpg  系数按 Laplacian 衰减（自然图的样子）
  jpeg_jsteg.jpg    同样的系数，但把所有 |v|>=2 的 AC 系数最低位换成随机比特（JSteg 的痕迹）
"""
import os
import random
import struct

from PIL import Image

OUT = os.path.join(os.path.dirname(__file__), "samples")


def parse_header(d):
    """返回 (header_bytes, dqt, sof, dht_tables, sos_components)"""
    assert d[:2] == b"\xff\xd8"
    i = 2
    segs = []
    while i < len(d):
        assert d[i] == 0xFF, hex(i)
        m = d[i + 1]
        if m == 0xD9:
            break
        ln = struct.unpack(">H", d[i + 2 : i + 4])[0]
        segs.append((m, d[i : i + 2 + ln]))
        i += 2 + ln
        if m == 0xDA:
            break
    return segs


def build_huff(bits, vals):
    """标准 canonical Huffman：符号 -> (code, 位长)"""
    codes = {}
    code = 0
    k = 0
    for l in range(1, 17):
        n = bits[l - 1]
        for _ in range(n):
            codes[vals[k]] = (code, l)
            code += 1
            k += 1
        code <<= 1
    return codes


def parse_dht(seg):
    """seg 是整段（含 marker/len）；返回 {class: {id: (bits, vals, codes)}}"""
    out = {0: {}, 1: {}}
    p = 4
    while p + 17 <= len(seg):
        tc = seg[p]
        cls, tid = tc >> 4, tc & 15
        bits = list(seg[p + 1 : p + 17])
        n = sum(bits)
        vals = list(seg[p + 17 : p + 17 + n])
        out[cls][tid] = (bits, vals, build_huff(bits, vals))
        p += 17 + n
    return out


def category(v):
    return abs(v).bit_length()


def bits_for(v, size):
    if size == 0:
        return ""
    return format(v if v > 0 else v + (1 << size) - 1, "0%db" % size)


class Writer:
    def __init__(self):
        self.bits = []

    def put(self, code, n):
        for k in range(n - 1, -1, -1):
            self.bits.append((code >> k) & 1)

    def put_str(self, s):
        self.bits.extend(int(c) for c in s)

    def bytes(self):
        # 补 1 到字节边界（JPEG 惯例）
        while len(self.bits) % 8:
            self.bits.append(1)
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            b = 0
            for k in range(8):
                b = (b << 1) | self.bits[i + k]
            out.append(b)
            if b == 0xFF:
                out.append(0x00)
        return bytes(out)


def make_block_coeffs(rng, jsteg):
    """一块 8x8 的量化后系数：DC 小，AC 按位置衰减"""
    c = [0] * 64
    c[0] = rng.randint(-40, 40)
    for k in range(1, 64):
        scale = 12.0 / (k ** 0.8)
        v = int(rng.expovariate(1.0 / max(scale, 0.3)))
        if rng.random() < 0.45:
            v = 0
        if rng.random() < 0.5:
            v = -v
        c[k] = max(-600, min(600, v))
    if jsteg:
        # JSteg：跳过 0/±1，其余系数最低位换成随机比特
        for k in range(1, 64):
            if abs(c[k]) >= 2:
                c[k] = (abs(c[k]) & ~1) | rng.randint(0, 1)
                if rng.random() < 0.5:
                    c[k] = -c[k]
    return c


def encode_block(w, coeffs, dc_codes, ac_codes, pred):
    diff = coeffs[0] - pred
    size = category(diff)
    code, n = dc_codes[size]
    w.put(code, n)
    w.put_str(bits_for(diff, size))
    run = 0
    for k in range(1, 64):
        v = coeffs[k]
        if v == 0:
            run += 1
            continue
        while run > 15:
            code, n = ac_codes[0xF0]
            w.put(code, n)
            run -= 16
        s = category(v)
        rs = (run << 4) | s
        code, n = ac_codes[rs]
        w.put(code, n)
        w.put_str(bits_for(v, s))
        run = 0
    if run > 0:
        code, n = ac_codes[0x00]
        w.put(code, n)
    return coeffs[0]


def main():
    os.makedirs(OUT, exist_ok=True)
    # 1. 借一张 256x256 真 JPEG 的文件头（Pillow 默认 4:2:0）
    tmp = os.path.join(OUT, "_jpeg_header_src.jpg")
    Image.new("RGB", (256, 256), (128, 128, 128)).save(tmp, quality=90)
    d = open(tmp, "rb").read()
    segs = parse_header(d)
    header = b"\xff\xd8" + b"".join(s for _, s in segs)
    dhts = {}
    sof = None
    for m, s in segs:
        if m == 0xC4:
            for cls, tabs in parse_dht(s).items():
                dhts.setdefault(cls, {}).update(tabs)
        elif m in (0xC0, 0xC1):
            sof = s
    assert sof is not None, "没找到 SOF"
    # SOF0: P(1) Y(2) X(2) Nf(1) [Ci(1) HV(1) Tq(1)]*
    h = struct.unpack(">H", sof[5:7])[0]
    w_ = struct.unpack(">H", sof[7:9])[0]
    nf = sof[9]
    comps = []
    for i in range(nf):
        ci, hv, tq = sof[10 + i * 3 : 13 + i * 3]
        comps.append((hv >> 4, hv & 15, tq))
    max_h = max(c[0] for c in comps)
    max_v = max(c[1] for c in comps)
    mcus_x = (w_ + 8 * max_h - 1) // (8 * max_h)
    mcus_y = (h + 8 * max_v - 1) // (8 * max_v)
    print("header:", w_, "x", h, "comps", comps, "mcus", mcus_x, mcus_y)

    for name, jsteg in (("jpeg_natural.jpg", False), ("jpeg_jsteg.jpg", True)):
        rng = random.Random(2024 if jsteg else 2025)
        wr = Writer()
        pred = [0] * len(comps)
        for _my in range(mcus_y):
            for _mx in range(mcus_x):
                for ci, (hh, vv, _tq) in enumerate(comps):
                    # 亮度用 0 号表，色度用 1 号表（和头里 DHT 对应）
                    tid = 0 if ci == 0 else 1
                    dc_codes = dhts[0].get(tid, dhts[0][0])[2]
                    ac_codes = dhts[1].get(tid, dhts[1][0])[2]
                    for _ in range(hh * vv):
                        coeffs = make_block_coeffs(rng, jsteg)
                        pred[ci] = encode_block(wr, coeffs, dc_codes, ac_codes, pred[ci])
        data = wr.bytes()
        out = header + data + b"\xff\xd9"
        path = os.path.join(OUT, name)
        open(path, "wb").write(out)
        print(name, len(out), "bytes")

    os.remove(tmp)


if __name__ == "__main__":
    main()
