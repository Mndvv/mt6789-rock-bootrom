import sys

def parse(b, o, end, ind=0):
    while o < end:
        start = o
        t = b[o]; o += 1
        l = b[o]; o += 1
        if l & 0x80:
            n = l & 0x7f
            l = int.from_bytes(b[o:o+n], 'big')
            o += n
        val = b[o:o+l]
        if t == 0x06:
            vals = []; x = 0
            for byte in val:
                x = (x << 7) | (byte & 0x7f)
                if not (byte & 0x80):
                    vals.append(x); x = 0
            print('  ' * ind + f'@{start:04x} OID len={l} ' + '.'.join(map(str, vals)))
        elif t == 0x03:
            print('  ' * ind + f'@{start:04x} BITSTR len={l} unused={val[0] if val else None} head={val[1:9].hex()} full={val[1:].hex()[:64]}')
        elif t in (0x30, 0x31):
            print('  ' * ind + f'@{start:04x} ' + ('SEQ' if t == 0x30 else 'SET') + f' len={l}')
            parse(b, o, o + l, ind + 1)
        elif t == 0x04:
            print('  ' * ind + f'@{start:04x} OCTSTR len={l} {val[:20].hex()}')
        else:
            print('  ' * ind + f'@{start:04x} tag={t:02x} len={l} {val[:24].hex()}')
        o += l

for path in sys.argv[1:]:
    d = open(path, 'rb').read()
    c = d[0xb3090 + 512:0xb3090 + 512 + int.from_bytes(d[0xb3090 + 4:0xb3090 + 8], 'little')]
    print('====', path, 'len', len(c), 'head', c[:16].hex())
    parse(c, 0, len(c))
