"""
export or import texts in hibiki (yane) ks files
  v0.2.6, developed by devseed

tested games:
  まほ×ろば
"""

import re
import shlex
import argparse

# region util functions
from typing import List, Tuple, Union
from dataclasses import dataclass
@dataclass
class ftext_t:
    addr: int = 0
    size: int = 0
    text: str = ""

@dataclass
class jtable_t: # jump table
    addr: int = 0
    addr_new: int = 0
    toaddr: int = 0
    toaddr_new: int = 0

def save_ftext(ftexts1: List[ftext_t], ftexts2: List[ftext_t],
        outpath: str = None, *, encoding="utf-8", width_index = (5, 6, 3)) -> List[str]:
    """
    format text, such as ●num|addr|size● text
    :param ftexts1[]: text dict array in '○' line,
    :param ftexts2[]: text dict array in '●' line
    :return: ftext lines
    """

    width_num, width_addr, width_size = width_index
    if width_num==0: width_num = len(str(len(ftexts1)))
    if width_addr==0: width_addr = len(hex(max(t.addr for t in ftexts1))) - 2
    if width_size==0: width_size = len(hex(max(t.size for t in ftexts1))) - 2

    lines = []
    fstr1 = "○{num:0%dd}|{addr:0%dX}|{size:0%dX}○ {text}\n" \
            % (width_num, width_addr, width_size)
    fstr2 = fstr1.replace('○', '●')
    if not ftexts1: ftexts1 = [None] * len(ftexts2)
    if not ftexts2: ftexts2 = [None] * len(ftexts1)
    for i, (t1, t2) in enumerate(zip(ftexts1, ftexts2)):
        if t1: lines.append(fstr1.format(num=i, addr=t1.addr, size=t1.size, text=t1.text))
        if t2: lines.append(fstr2.format(num=i, addr=t2.addr, size=t2.size, text=t2.text))
        lines.append("\n")

    if outpath:
        with open(outpath, "wt", encoding=encoding, newline="\n") as fp:
            fp.writelines(lines)

    return lines

def load_ftext(inpath: Union[str], *,
        encoding="utf-8") -> Tuple[List[ftext_t], List[ftext_t]]:
    """
    format text, such as ●num|addr|size● text
    :param inobj: can be path, or lines[], in the end, no \r \n
    :return: ftexts1[]: text dict array in '○' line,
             ftexts2[]: text dict array in '●' line
    """

    ftexts1, ftexts2 = [], []

    with open(inpath, "rt", encoding=encoding) as fp:
        lines = fp.readlines()

    if len(lines) > 0: lines[0] = lines[0].lstrip("\ufeff") # remove bom
    for line in lines:
        line = line.rstrip("\n").rstrip("\r")
        if len(line) <= 0: continue
        indicator = line[0]
        if indicator == "#": continue
        if indicator not in {"○", "●"}: continue
        _, t1, *t2 = line.split(indicator)
        t2 = "".join(t2)
        ftext = ftext_t(-1, 0, t2[1:])
        try:
            _, t12, t13 = t1.split('|')
            ftext.addr, ftext.size = int(t12, 16), int(t13, 16)
        except ValueError: pass
        if indicator=='○': ftexts1.append(ftext)
        else: ftexts2.append(ftext)

    return ftexts1, ftexts2

# endregion

def extract_text(inpath, outpath, encoding="utf-8"):
    with open(inpath, 'rt', encoding=encoding, newline="\n") as fp:
        lines = fp.readlines()

    i = 0
    ftexts: list[ftext_t] = []
    while i < len(lines):
        text, addr = "", i
        line = lines[i].lstrip().rstrip('\n').rstrip('\r')

        if line == "" or line[0] == ";": pass

        # *pxx|@nm t="エニス"|...[np]
        elif m := re.search(r"\*p(.+?)\|", line):
            i += 1
            name = None
            while i < len(lines):
                line = lines[i].rstrip('\n').rstrip('\r')
                if line == "" or line[0] == ";": pass
                elif m := re.search('@nm t="(.+?)"', line):
                    name = m.group(1)
                elif line.endswith("[r]"):
                    text += line
                elif line.endswith("[np]"):
                    text += line
                    if name: text = f"[[{name}]] {text}"
                    break
                elif line.startswith("*p"):
                    i -= 1
                    break
                i += 1

        # @exlink txt="こなつと久遠の様子を見よう" storage="07_c.ks
        # @exlink storage="24_b.ks" txt="掃除しようかな"
        elif m := re.search(r'@exlink (.+?) txt="(.+?)"', line):
            text = f'@exlink {m.group(1)} txt="{m.group(2)}"'

        i += 1
        if len(text): ftexts.append(ftext_t(addr, i - addr, text))

    if outpath: save_ftext(ftexts, ftexts, outpath)
    return ftexts

def insert_text(ftextpath, orgpath, outpath, fromcp="utf-8", tocp="utf-8", noruby=False):
    with open(orgpath, 'rt', encoding=fromcp) as fp:
        lines = fp.readlines()
    ftexts1, ftexts2 = load_ftext(ftextpath)
    assert len(ftexts1) == len(ftexts2), f"ftexts1 {len(ftexts1)} != ftexts2 {len(ftexts2)}"

    for i, (f1, f2) in enumerate(zip(ftexts1, ftexts2)):
        assert f1.addr == f2.addr and f1.size == f2.size, f"in {i}, {f1} != {f2}"
        addr, size = f1.addr, f1.size
        try:
            if f2.text.find("[[")>=0:
                name2 = f2.text.split("[[")[1].split("]]")[0]
                texts2 = f2.text.split("]] ")[1].split("[r]")
            else:
                name2 = None
                texts2 = f2.text.split("[r]")
        except IndexError:
            print(f"fail ]], addr=0x{addr:x} text={f2.text}")

        if noruby:
            for i, t in enumerate(texts2):
                t = t.replace("[・]", "")
                texts2[i] = re.sub(r"\[(.+?)'(.+?)\]", r"\1", t)

        line = lines[addr]

        # *p
        if m := re.search(r"\*p(.+?)\|", line):
            j = 0
            for i in range(1, size):
                line = lines[addr + i]
                if line == "" or line[0] == ";": pass
                elif m := re.search('@nm t="(.+?)"', line):
                    name1 = m.group(1)
                    try:
                        lines[addr + i] = line.replace(name1, name2)
                    except TypeError:
                        print(f"fail [[, addr=0x{addr:x} text={f2.text}")
                elif line.rstrip("\n").rstrip("\r").endswith("[r]"):
                    if j < len(texts2) and not texts2[j].endswith("[np]"):
                        lines[addr + i] = texts2[j] + "[r]\n"
                        j += 1
                    else: lines[addr + i] = "\n"
                elif line.rstrip("\n").rstrip("\r").endswith("[np]"):
                    if texts2[-1].endswith("[np]"): lines[addr + i] = texts2[-1] + "\n"
                    else: lines[addr + i] = "\n"

        # @exlink
        if f1.text.startswith("@exlink"):
            lines[addr] = line.replace(f1.text, f2.text)

    if outpath: # ks must be \r\n
        with open(outpath, "wt", encoding=tocp, errors="ignore", newline="\r\n") as fp:
            fp.writelines(lines)
    return lines

def cli(cmdstr=None):
    parser = argparse.ArgumentParser(description = 'extract or insert text in hibiki ks text')
    parser.add_argument('method', type=str, default="", choices=["extract", "insert"])
    parser.add_argument('inpath', type=str)
    parser.add_argument("--refer", "-r", type=str, default="", help="origin file path for reference")
    parser.add_argument("--fromcp", type=str, default="utf-8", help="origin ks encoding")
    parser.add_argument("--tocp", type=str, default="utf-8", help="output ks encoding")
    parser.add_argument('--noruby', action="store_true", help='remove ruby text for importing')
    parser.add_argument('--outpath', '-o', type=str, default="out", help='outpath')
    args = parser.parse_args(shlex.split(cmdstr, posix=False) if cmdstr is not None else None)

    method, inpath, outpath = args.method, args.inpath, args.outpath
    fromcp, tocp  = args.fromcp, args.tocp
    if method=="insert":
        if outpath=="": outpath = inpath+'.ks'
        insert_text(inpath, args.refer, outpath, fromcp=fromcp, tocp=tocp, noruby=args.noruby)
    elif method=="extract":
        if outpath=="": outpath = inpath+'.txt'
        extract_text(inpath, outpath, encoding=fromcp)

if __name__=='__main__':
    cli()

"""
history
v0.1, initial version for natrual vacatino
v0.2, refract code structure
v0.2.1, add --fromcp --tocp, update import method of [r], [np]
v0.2.2, support --noruby
v0.2.3, add check and exception message
v0.2.4, fix missing [\r] in translation
v0.2.5, fix exlink with txt attribute only at first
v0.2.6, fix *pxx|@xxx|...[np]
"""