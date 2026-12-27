import struct, re
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
def u32(a): return struct.unpack_from("<I",ROM,a)[0]&0xffffffff
def u16(a): return struct.unpack_from("<H",ROM,a)[0]
print("table@0x15a28: 10 entries x 12 bytes?")
base=0x15a28
for i in range(10):
    o=base+i*12
    print(i, hex(o), "flags=%#x ptr=%#x cnt=%#x"%(u32(o),u32(o+4),u32(o+8)))
    p=u32(o+4); c=u32(o+8)
    if 0<=p<len(ROM) and c<0x40:
        for j in range(c):
            s=u32(p+j*8); e=u32(p+j*8+4)
            print("     ",hex(s),"-",hex(e))
print()
# find init: who writes 0x102d58? search literal 0x15a28 or 0x102d58
for v in (0x102d58,0x15a28):
    hits=[hex(i) for i in range(len(ROM)-4) if ROM[i:i+4]==struct.pack("<I",v)]
    print(hex(v),"literal hits:",hits)
# also dump 0x19f as maybe a pointer in ROM? 0x19f is tiny... check literal 0x19f hits
hits=[hex(i) for i in range(len(ROM)-4) if ROM[i:i+4]==struct.pack("<I",0x19f)]
print("0x19f literal hits:",hits[:20])
