import sys, struct
sys.path.insert(0,'/tmp/pydeps')
d=open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()

def bl_targets():
    """Scan every 2-byte offset for Thumb BL pairs; return {target: [sites]}."""
    out={}
    for off in range(0, len(d)-3, 2):
        hw1, hw2 = struct.unpack_from('<HH', d, off)
        if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0xD000:
            continue
        S = (hw1 >> 10) & 1
        if (hw2 >> 14) != 3:  # J1 J2 must be 11 for BL (not BLX: bit12=1)
            continue
        if not (hw2 & 0x1000):  # bit12 set = BL, clear = BLX
            continue
        J1 = (hw2 >> 13) & 1; J2 = (hw2 >> 11) & 1
        I1 = ~(J1 ^ S) & 1; I2 = ~(J2 ^ S) & 1
        imm10 = hw1 & 0x3FF; imm11 = hw2 & 0x7FF
        imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
        if S: imm |= 0xFE000000  # sign extend
        if imm & 0x80000000: imm -= 0x100000000
        target = (off + 4 + imm) & 0xFFFFFFFF
        out.setdefault(target, []).append(off)
    return out

if __name__ == '__main__':
    t = bl_targets()
    import pickle
    pickle.dump(t, open('/tmp/reinv3/bl.pkl','wb'))
    for a in sys.argv[1:]:
        addr = int(a, 0)
        sites = t.get(addr, [])
        print('BL callers of %08x: %s' % (addr, [hex(s) for s in sites]))
