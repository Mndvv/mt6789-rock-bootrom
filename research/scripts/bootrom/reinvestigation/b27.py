import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
# find ldr literal instructions whose target is one of the pool sites for 0x102dcc
sites=[0x3e78,0x5ed4,0x7720,0xeb0c,0x11064,0x11450]
for s in sites:
    refs=[]
    for a in range(0,len(ROM)-4,2):
        h=struct.unpack_from('<H',ROM,a)[0]
        t=None
        if (h&0xF800)==0x4800: t=((a+4)&~3)+((h&0xFF)<<2)
        elif h==0xF8DF:
            h2=struct.unpack_from('<H',ROM,a+2)[0]
            if (h2&0xF000)==0xF000: t=((a+4)&~3)+(h2&0xFFF)
        if t==s: refs.append(a)
    print("site %#x referenced by insn at:"%s,[hex(r) for r in refs])
    for r in refs:
        print(" --- context around %#x ---"%r)
        for i in cs.disasm(ROM[max(0,r-0x40):r+0x70],max(0,r-0x40)):
            print("  %06x: %-10s %s"%(i.address,i.mnemonic,i.op_str))
