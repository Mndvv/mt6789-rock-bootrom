import sys

d = open('/home/stark/rock-lk-oss/lk.img', 'rb').read()
base = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0xb27c0
size = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x6c5
c1 = d[base + 512:base + 512 + size]
print('len', len(c1), 'head', c1[:16].hex())

def parse(b, o, end, ind=0, maxd=6):
    while o < end:
        s = o
        t = b[o]; o += 1
        l = b[o]; o += 1
        if l & 0x80:
            n = l & 0x7f
            l = int.from_bytes(b[o:o+n], 'big')
            o += n
        val = b[o:o+l]
        extra = ''
        if t == 0x06:
            vals = []; x = 0
            for by in val:
                x = (x << 7) | (by & 0x7f)
                if not (by & 0x80):
                    vals.append(x); x = 0
            extra = '.'.join(map(str, vals))
        elif t == 0x03:
            extra = f'unused={val[0] if val else None} len={l}'
        elif t in (0x02, 0x04, 0x0c, 0x13, 0x17, 0x05, 0x01):
            extra = val[:40].hex()
        print('  ' * ind + f'@{s:04x} tag={t:02x} len={l} {extra}')
        if t in (0x30, 0x31) and ind < maxd:
            parse(b, o, o + l, ind + 1, maxd)
        o += l

parse(c1, 0, len(c1))
