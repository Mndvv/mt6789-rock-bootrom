import struct
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
sites={0x100000:[0x3e80,0xe1c0,0x7c80,0x1145c,0x15ef8],
       0x100030:[0x7c7c,0xe1c8,0xfa0c],
       0x100040:[0x67c4,0xe6e0,0xeb20,0x10bc4,0x11b1c,0x11b90,0x11e0c,0xe1cc,0xfa14]}
want_to_val={}
for v,ls in sites.items():
    for l in ls: want_to_val[l]=v
hits=[]
n=len(ROM)
for a in range(0,n-4,2):
    h=struct.unpack_from('<H',ROM,a)[0]
    named=False
    # 16-bit ldr literal: 01001 tt IIIIIIII
    if (h & 0xF800)==0x4800:
        imm=(h & 0xFF)<<2
        t=((a+4)&~3)+imm
        if t in want_to_val: hits.append((a,'ldr16',t,want_to_val[t]))
    # 32-bit ldr.w literal: 11111000 11011111 xxxx xxxx xxxx xxxx = 0xF8DF first
    if h==0xF8DF and a+4<=n:
        h2=struct.unpack_from('<H',ROM,a+2)[0]
        if (h2 & 0xF000)==0xF000: pass
        imm=h2 & 0xFFF
        if (h2>>12)==0xC:  # signed? positive immediate 12-bit
            t=((a+4)&~3)+imm
            if t in want_to_val: hits.append((a,'ldr.w',t,want_to_val[t]))
for h in hits: print("%06x %s -> lit@%x = %#x"%(h[0],h[1],h[2],h[3]))
print("total",len(hits))
