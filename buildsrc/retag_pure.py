"""Retag a wheel built without its C extension as py3-none-any.

Refuses a wheel that holds any compiled file. Usage: retag_pure.py <wheel> <outdir>
"""
import base64, hashlib, os, re, sys, zipfile

src, outdir = sys.argv[1], sys.argv[2]
name, ver = os.path.basename(src).split("-")[:2]
with zipfile.ZipFile(src) as z:
    files = {i.filename: z.read(i) for i in z.infolist()}
if any(f.endswith((".so", ".pyd", ".dylib")) for f in files):
    sys.exit("retag_pure: %s holds compiled code" % src)
info = "%s-%s.dist-info/" % (name, ver)
wheel = files[info + "WHEEL"].decode()
wheel = re.sub(r"(?m)^Root-Is-Purelib: .*$", "Root-Is-Purelib: true", wheel)
wheel = re.sub(r"(?m)^Tag: .*\n", "", wheel).rstrip("\n") + "\nTag: py3-none-any\n"
files[info + "WHEEL"] = wheel.encode()
rec = []
for f, data in files.items():
    if f == info + "RECORD":
        continue
    h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    rec.append("%s,sha256=%s,%d" % (f, h, len(data)))
rec.append(info + "RECORD,,")
files[info + "RECORD"] = ("\n".join(rec) + "\n").encode()
out = os.path.join(outdir, "%s-%s-py3-none-any.whl" % (name, ver))
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(files):
        z.writestr(f, files[f])
print(out)
