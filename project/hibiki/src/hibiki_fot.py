"""
create hibiki font image (fot-xxxx_lst)
  v0.1, developed by devseed

tested games:
  まほ×ろば
"""

import sys
import shlex
import argparse
from pathlib import Path

#region util
import math
import struct
import logging
from io import BytesIO
from dataclasses import dataclass
from typing import List, Union

import numpy as np
from PIL import Image, ImageDraw, ImageFont
@dataclass
class tbl_t:
    tcode : bytes = b""
    tchar : str = ""

@dataclass
class tile_t:
    w: int
    h: int
    bpp: int = 0
    size: int = 0

def save_tbl(tbl: List[tbl_t], outpath=None, *, encoding='utf-8')  -> List[str]:
    lines = []
    for t in tbl:
        raw_str = ""
        for d in t.tcode: raw_str += f"{d:02X}"
        line = ("{:s}={:s}\n".format(raw_str, t.tchar))
        lines.append(line)
    if outpath:
        with open(outpath, "wt", encoding=encoding) as fp:
            fp.writelines(lines)
    return lines

def load_tbl(inpath: str, *, encoding='utf-8') ->  List[tbl_t]:
    """
    tbl file format "tcode=tchar",
    :param inobj: can be path, or lines[], in the end, no \r \n
    :return: [(charcode, charstr)]
    """

    tbl: List[tbl_t] = []
    with open(inpath, "rt", encoding=encoding) as fp:
        lines = fp.readlines()

    for line in lines:
        if len(line) <= 0: continue
        indicator = line[0]
        if indicator == "#": continue
        if line.find("==") == -1: t1, tchar = line.split('=')
        else: t1 = line.split('=')[0]; tchar = '='
        tcode = bytearray(len(t1)//2)
        for i in range(len(t1)//2): tcode[i] = int(t1[2*i: 2*i+2], 16)
        tbl.append(tbl_t(bytes(tcode), tchar))

    return tbl

def make_cp932_tbl(range_full=True, text_fallback="♯", out_failed: List[int]=None) -> List[tbl_t]:
    def _process(high, low):
        tcode = struct.pack('<BB', high, low)
        try:
            tchar = tcode.decode('sjis')
        except  UnicodeDecodeError:
            tchar = text_fallback
            if out_failed!=None: out_failed.append(len(tbl))
        tbl.append(tbl_t(tcode, tchar))

    tbl = []
    for low in range(0x20, 0x7f): # asci
        tcode = struct.pack('<B', low)
        tbl.append(tbl_t(tcode, tcode.decode("sjis")))

    for high in range(0x81, 0xa0): # 0x81-0x9F
        for low in range(0x40, 0xfd):
            if low==0x7f: continue
            _process(high, low)

    # 0xE0-0xEF, sometimes 0xE0~-0xEA
    end = 0xf0 if range_full is True else 0xeb
    for high in range(0xe0, end):
        for low in range(0x40, 0xfd):
            if low==0x7f: continue
            _process(high, low)

    logging.info(f"make tbl cp932 with {len(tbl)} chars")
    return tbl

def make_cp936_tbl(range_kanji=False) -> List[tbl_t]:
    tbl: List[tbl_t] = []
    if range_kanji is False:
        for low in range(0x20, 0x7f): # asci
            tcode = struct.pack('<B', low)
            tbl.append(tbl_t(tcode, tcode.decode("gb2312")))

        for low in range(0xa1, 0xfe): # Punctuation
            tcode = struct.pack('<BB', 0xa1, low)
            tbl.append(tbl_t(tcode, tcode.decode("gb2312")))

        for low in range(0xa1, 0xfe): # fullwidth charactor
            tcode = struct.pack('<BB', 0xa3, low)
            tbl.append(tbl_t(tcode, tcode.decode("gb2312")))

        for low in range(0xa1, 0xf4): # hirakana
            tcode = struct.pack('<BB', 0xa4, low)
            tbl.append(tbl_t(tcode, tcode.decode("gb2312")))

        for low in range(0xa1, 0xf7): # katakana
            tcode = struct.pack('<BB', 0xa5, low)
            tbl.append(tbl_t(tcode, tcode.decode("gb2312")))

    for high in range(0xb0, 0xf8): # Chinese charactor
        for low in range(0xa1, 0xff):
            if high == 0xd7 and 0xfa <= low <= 0xfe: continue
            tcode = struct.pack('<BB', high, low)
            tbl.append(tbl_t(tcode, tcode.decode("gb2312")))

    logging.info(f"make tbl cp936 with {len(tbl)} chars")
    return tbl

def make_image_font(tbl: List[tbl_t], ttfpath: str,
        tileinfo: tile_t, *, ntilerow=64,
        render_overlap=3, render_size=0, render_shift=(0, 0)) -> np.ndarray:
    """
    :param tblobj: tbl object
    :param ttfobj: ttf font path or bytes
    :param tile: (w, h)
    :param ntilerow: how many glphy in a row
    :param render_overlap: render multi times to increase brightness
    :param render_size: font size in each render glphy
    :param render_shift: (x, y) in each render glphy
    :return: img
    """

    n = len(tbl)
    w = ntilerow*tileinfo.w
    h = math.ceil(n/ntilerow)*tileinfo.h
    img = np.zeros((h, w, 4), dtype=np.uint8)
    logging.info(f"render font to image ({w}X{h}), {n} glphys {tileinfo.w}x{tileinfo.h}")

    if render_size==0: render_size=min(tileinfo.w, tileinfo.h)
    font = ImageFont.truetype(ttfpath, render_size)
    pil = Image.fromarray(img)
    pil.readonly = False # this to make share the memory
    draw = ImageDraw.Draw(pil)

    for i, t in enumerate(tbl):
        x = render_shift[0] + (i%ntilerow)*tileinfo.w
        y = render_shift[1] + (i//ntilerow)*tileinfo.h
        draw.text((x,y), t.tchar, fill=(255,255,255,255), font=font, align="center")
    if render_overlap > 1: # alpha blending for overlap
        alpha = img[..., 3].astype(np.float32)/255.0
        for i in range(render_overlap-1):
            alpha = alpha + (1-alpha)*alpha
        img[..., 3] = (alpha*255).astype(np.uint8)

    return img
#endregion

def make_fot(tbl: List[tbl_t], ttfpath, outpath=None, encoding="utf-8", glphy_size=26, grid_size=34, image_size=1024):
    outdir = Path(outpath).parent
    outname = Path(outpath).stem

    # make lst
    outpath = outdir / Path(outname + "_lst.txt")
    lstlines = []
    lstlines.append(f"{glphy_size}\t{grid_size}\t{grid_size}\n")
    lstlines.extend([f"{t.tchar}\t{glphy_size}\n" for t in tbl])
    print(f"[make_fot] make {outpath.name} with {len(tbl) } glphys")
    with open(outpath, "wt", encoding=encoding, newline="\r\n") as fp:
        fp.writelines(lstlines)

    # make img
    ntilerow = image_size // grid_size
    npageglphy = ntilerow * ntilerow
    npage = (len(tbl) + npageglphy - 1) // npageglphy
    tileinfo = tile_t(grid_size, grid_size)
    render_shift = ((grid_size - glphy_size)//2,  (grid_size - glphy_size)//2)

    for i in range(npage):
        outpath = outdir / Path(outname + f"_img_{i}.png")
        tmptbl = tbl[i * npageglphy: (i+1) * npageglphy]
        print(f"[make_fot] make {outpath.name} with {len(tmptbl)} glphys")
        tmpimg  = make_image_font(tmptbl, ttfpath, tileinfo, ntilerow=ntilerow,
                        render_size=glphy_size, render_shift=render_shift)
        fontimg = np.zeros([image_size, image_size, 4], dtype=np.uint8)
        fontimg[:tmpimg.shape[0],:tmpimg.shape[1], :] = tmpimg
        Image.fromarray(fontimg).save(outpath)

    return lstlines

def cli(cmdstr=None):
    p = argparse.ArgumentParser(description="create hibiki font, v0.1, by devseed")
    p.add_argument("method", choices=["make"])
    p.add_argument("inpath", help="cp932, cp936, or xxx.tbl")
    p.add_argument("ttfpath", help="ttf font path")
    p.add_argument("-o", "--outpath", default="out")
    p.add_argument("-e", "--encoding", default="utf-8")
    p.add_argument("--glphy-size", type=int, default=26)
    p.add_argument("--grid-size", type=int, default=34)
    p.add_argument("--image-size", type=int, default=1024)

    if cmdstr is None and len(sys.argv) < 2:
        p.print_help()
        return

    args = p.parse_args(shlex.split(cmdstr, posix=False) if cmdstr is not None else None)
    if args.method == "make":
        inpath, outpath = args.inpath, args.outpath
        if inpath == "cp932": tbl = make_cp932_tbl()
        elif inpath == "cp936": tbl = make_cp936_tbl()
        else: tbl = load_tbl(inpath)
        tbl = list(filter(lambda x: x.tchar!="♯", tbl))
        make_fot(tbl, ttfpath=args.ttfpath, outpath=outpath,
            encoding=args.encoding, glphy_size=args.glphy_size,
            grid_size=args.grid_size, image_size=args.image_size)
    else: raise ValueError(f"unsupport method {args.method}")

if __name__ == "__main__":
    cli()