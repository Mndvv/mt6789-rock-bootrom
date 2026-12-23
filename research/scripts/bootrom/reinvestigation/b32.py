import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
print("=== 0x102c74/0x102c78/0x102ce4/0x102ce8 refs (lits at 0xeb4c..0xeb58) ===")
for s in [0xeb4c,0xeb50,0xeb54,0xeb58]:
    print("site",hex(s))
# find insns referencing those lit slots
for s in [0xeb4c,0xeb50,0xeb54,0xeb58]:
    for a in range(0,len(ROM)-4,2):
        h=struct.unpack_from('<H',ROM,a)[0]; t=None
        if (h&0xF800)==0x4800: t=((a+4)&~3)+((h&0xFF)<<2)
        elif h==0xF8DF:
            h2=struct.unpack_from('<H',ROM,a+2)[0]
            if (h2&0xF000)==0xF000: t=((a+4)&~3)+(h2&0xFFF)
        if t==s:
            print("  ref at",hex(a)); dis(max(0,a-0x50),0x90); break
