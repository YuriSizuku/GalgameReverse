"""
pack or unpack hibiki (yane) dat files
  v0.2, developed by devseed

tested games:
  まほ×ろば
"""

import os
import sys
import shlex
import mmap
import struct
import argparse
from dataclasses import dataclass

def iscjk(c: str): 
    if not hasattr(iscjk, 'ranges'):
        iscjk.ranges = [
            range(ord(u"\u2000"), ord(u"\u206f") + 1), # general punctuation
            range(ord(u"\u3000"), ord(u"\u303f") + 1), # cjk symbols and punctuation
            range(ord(u'\u3040'), ord(u'\u309f') + 1), # jp hiragana
            range(ord(u"\u30a0"), ord(u"\u30ff") + 1), # jp katakana
            range(ord(u"\u4e00"), ord(u"\u9fff") + 1), # cjk unified ideographs

            range(ord(u"\u2e80"), ord(u"\u2eff") + 1), # cjk radicals (中日韩汉字部首补充), 
            range(ord(u"\u3300"), ord(u"\u33ff") + 1), # cjk compatibility (中日韩兼容字符), ㌀
            range(ord(u"\u3400"), ord(u"\u4dbf") + 1), # cjk unified Ideographs Extension (中日韩统一表意文字扩展区), 㐀
            range(ord(u"\uf900"), ord(u"\ufaff") + 1), # cjk compatibility ideographs(中日韩兼容表意文字), 豈
            range(ord(u"\ufe30"), ord(u"\ufe4f") + 1), # cjk compatibility forms (中日韩兼容形式), ︰
            range(ord(u"\uff00"), ord(u"\uffef") + 1), # halfwidth and fullwidth Forms (半角及全角字符), ！	
        ]
    return any(ord(c) in r for r in iscjk.ranges)

def hascjk(s: str) -> bool:
    return any(iscjk(c) for c in s)

@dataclass
class hibikidat_entry:
    name: str = "" # namebuf 0x100, sjis
    flag: int = -1
    fsize: int = 0
    offset: int = 0
    _entry_size = 266
    _buf = bytearray(_entry_size)

    def tobytes(self):
        buf = self._buf
        namebytes = self.name.encode("sjis")
        buf[:len(namebytes)] = namebytes
        buf[len(namebytes)] = 0
        struct.pack_into("<HII", buf, 256, self.flag, self.fsize, self.offset)
        for i in range(len(buf)): buf[i] ^= 0x80
        return buf

    def frombytes(self, data: bytes):
        buf = self._buf
        for j in range(len(data)): buf[j] = data[j] ^ 0x80
        end = buf.find(b"\x00")
        self.name = buf[:end].decode("sjis")
        self.flag, self.fsize, self.offset = struct.unpack_from("<HII", buf, 256)

DEFAULT_CONTEXT_KEY = bytes.fromhex("5d 8c dd 37 8f 2a 33 1c ec 32 09 c9 48 11 50 f8 94 5d 91 ea f1 e6 9e 09 52 32 6d 74 75 f7 52 45 c4 89 17 49 e9 c0 83 b0 b3 08 23 a0 ca 99 2e 59 10 14 11 e4 b6 c4 86 c9 3e 0f 44 ca 1b 52 14 5d 23 5b ea dc 1e 60 69 7d 46 6b c9 67 d9 d3 c5 e1 63 3c e5 e3 60 bd e0 a8 de 01 53 cb 01 48 9f d2 0e 54 b6 2e 1b b4 d6 48 de 5d b0 05 3b b5 99 a6 cf 62 7c e4 e4 eb b3 87 e9 c4 43 1c 2e 9d be 45 9f c3 3c 4d 06 83 91 67 4a a2 56 2b c3 b9 9f a3 6a 73 f3 1c 70 32 32 43 dd ea 90 2d 1a 71 83 6d a6 7e 09 73 60 ba 84 f4 e1 2e 42 35 3f a8 f0 4d be 33 41 e8 5b 84 c2 53 b0 33 81 eb be a3 08 48 36 3c db 63 d8 06 e0 9d 99 55 0b 01 4f c8 a2 ac 73 b0 f0 a2 6a 14 a0 a9 d0 9e e1 77 b4 e7 cd d6 09 c1 3a fb a9 b6 16 c8 76 a9 9a 71 e0 f6 7b d1 ca 58 45 2b f2 28 36 2e ef 9f 6a 49 3c bc b5 cf ce 2c ae")

def crypt_context(inbuf, outbuf, context_key):
    hsize = min(len(context_key), len(inbuf))
    for i in range(hsize):
        outbuf[i] = inbuf[i] ^ context_key[i]
    outbuf[hsize:] = inbuf[hsize:]
    return hsize

def parse_dat(data: memoryview, show_log=True):
    n = int.from_bytes(data[:2], "little", signed=False)
    n = n ^ 0x8080

    entry_size = 266
    data_offset = 2 + entry_size * n
    entries: list[hibikidat_entry] = []
    if show_log: print(f"[parse_dat] n={n} data_offset=0x{data_offset:x} total_size=0x{len(data):x}")

    for i in range(n):
        cur = 0x2 + i*entry_size
        entry = hibikidat_entry()
        entry.frombytes(data[cur: cur+entry_size])
        if show_log: print(f"[parse_dat] {i+1}/{n} name='{entry.name}'"
            "flag={entry.flag} fsize=0x{entry.fsize:x} offset=0x{entry.offset:x}")
        entries.append(entry)

    return entries

def list_dat(inpath, outpath=None):
    fp = open(inpath, "rb")
    data = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
    entries = parse_dat(data, show_log=False)

    lines = []
    line = "no,name,flag,fsize,offset"
    lines.append(line + "\n"); print(line)
    for i, entry in enumerate(entries):
        line = f"{i+1},{entry.name},{entry.flag},0x{entry.fsize:x},0x{entry.offset:x}"
        lines.append(line + "\n"); print(line)
    data.close()
    fp.close()

    if outpath:
        with open(outpath, "wt", encoding="utf-8", newline="\n") as fp:
            fp.writelines(lines)

def nm_dat(inpath, outpath, filter_cjk=False):
    nmset = set()
    inpaths = []
    if os.path.isdir(inpath):
        indir = inpath
        for root, dirs, files in os.walk(indir):
            for f in files:
                if os.path.splitext(f)[1] != ".dat": continue
                inpaths.append(os.path.join(root, f))
    else: indir = os.path.dirname(inpath); inpaths.append(inpath)
    
    for i, inpath in enumerate(inpaths):
        rpath = os.path.relpath(inpath, indir)
        fp = open(inpath, "rb")
        data = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        entries = parse_dat(data, show_log=False)
        subnmset = {e.name for e in entries}
        if filter_cjk:
            subnmset = set(filter(lambda x: hascjk(x), subnmset))
        print(f"[nm_dat] {i+1}/{len(inpaths)} rpath={rpath} nnames={len(subnmset)}")
        nmset |= subnmset
        data.close()
        fp.close()
    
    print(f"[nm_dat] nfiles={len(inpaths)} totla_names={len(nmset)}")
    if outpath:
        with open(outpath, "wt", encoding="utf-8", newline="\n") as fp:
            fp.writelines([t + "\n" for t in list(nmset)]) 

    return nmset

def unpack_dat(inpath, outdir="out", lstpath=None, context_key=DEFAULT_CONTEXT_KEY):
    fp = open(inpath, "rb")
    data = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)

    if lstpath and os.path.exists(lstpath):
        with open(lstpath, "rb") as fp2:
            lstdata = fp2.read()
        entries = parse_dat(lstdata, show_log=False)
    else: entries = parse_dat(data, show_log=False)
    for i, entry in enumerate(entries):
        name, flag, fsize, offset = entry.name, entry.flag, entry.fsize, entry.offset
        print(f"[unpack_dat] {i+1}/{len(entries)} name='{name}' flag={flag} fsize=0x{fsize:x} offset=0x{offset:x}")
        assert offset + fsize <= len(data), f"offset(0x{offset:x}) + fsize (0x{fsize:x}) > datsize (0x{len(data):x})"
        context = memoryview(bytearray(fsize))
        crypt_context(data[offset: offset + fsize], context, context_key)
        outpath = os.path.join(outdir, name)
        with open(outpath, "wb") as fp2:
            fp2.write(context)

    data.close()
    fp.close()

def pack_dat(indir, outpath, context_key=DEFAULT_CONTEXT_KEY):
    entries: list[hibikidat_entry] = []
    for root, dirs, files in os.walk(indir):
        for f in files:
            inpath = os.path.join(root, f)
            name = os.path.relpath(inpath, indir)
            fsize = os.stat(inpath).st_size
            entries.append(hibikidat_entry(name, 65535, fsize, 0))

    # update offset
    cur = 2 + 266 * len(entries)
    for entry in entries:
        entry.offset = cur
        cur += entry.fsize

    with open(outpath, "wb") as fp:
        fp.write(struct.pack("<H", len(entries) ^ 0x8080))
        for entry in entries: # write index
            fp.write(entry.tobytes())
        for i, entry in enumerate(entries): # write context
            name, flag, fsize, offset = entry.name, entry.flag, entry.fsize, entry.offset
            print(f"[pack_dat] {i+1}/{len(entries)} name='{name}' flag={flag} fsize=0x{fsize:x} offset=0x{offset:x}")
            inpath = os.path.join(root, entry.name)
            context = bytearray(entry.fsize)
            with open(inpath, "rb") as fp2:
                fp2.readinto(context)
            crypt_context(context, context, context_key)
            fp.write(context)

def cli(cmdstr=None):
    p = argparse.ArgumentParser(description="pack or unpack hibiki dat file, v0.2, by devseed")
    p.add_argument("method", choices=["list", "nm", "pack", "unpack"])
    p.add_argument("inpath", help="file path or dir path")
    p.add_argument("-o", "--outpath", default="out")
    p.add_argument("--lstpath", default=None, help="specific the lst file, usually in arc/init.dat")
    p.add_argument("--keypath", default=None, help="specific key binary file")
    p.add_argument("--filter-cjk", action="store_true", help="filter the name with cjk")
    if cmdstr is None and len(sys.argv) < 2:
        p.print_help()
        return

    args = p.parse_args(shlex.split(cmdstr, posix=False) if cmdstr is not None else None)
    inpath, outpath, method = args.inpath, args.outpath, args.method
    context_key = DEFAULT_CONTEXT_KEY
    if args.keypath:
        with open(args.keypath, "rb") as fp:
            context_key = fp.read()
    if method == "list":
        list_dat(inpath, outpath)
    elif method == "nm":
        nm_dat(inpath, outpath, args.filter_cjk)
    elif method == "unpack":
        if not os.path.exists(outpath): os.makedirs(outpath)
        unpack_dat(inpath, outpath, lstpath=args.lstpath, context_key=context_key)
    elif method == "pack":
        pack_dat(inpath, outpath)

if __name__ == "__main__":
    cli()

"""
history:
v0.1, initial version to support unpack, pack, list
v0.2, add nm for list all the names in dat
"""