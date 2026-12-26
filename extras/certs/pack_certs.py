#!/usr/bin/env python3
import glob
import os
import shutil
import sys

src_dir, dst_dir = sys.argv[1], sys.argv[2]
os.makedirs(dst_dir, exist_ok=True)
files = sorted(glob.glob(os.path.join(src_dir, "*.cer")))
for f in files:
    shutil.copy2(f, dst_dir)
with open(os.path.join(dst_dir, "CA_LIST.cer"), "wb") as out:
    for f in files:
        with open(f, "rb") as inp:
            out.write(inp.read())
