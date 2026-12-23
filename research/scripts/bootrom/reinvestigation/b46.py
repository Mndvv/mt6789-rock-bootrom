import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
# find function containing 0x7b04 (call 7a8a): it's 0x7af0 itself. So who calls 0x7af0? earlier BL scan said none, and literal table 0x102cc4+0x1c=0x102ce0 -> 0x7af1.
# Who calls through table 0x102cc4? search ldr of 0x102cc4 / 0x6e50 etc: found 0x6e50 lit? Actually 0x102cc4 is in RAM init block (0x102c00+0xc4). The pointer at 0x102ce0 = 0x7af1 is part of table at 0x102cc4 (8 ptrs, types 1..8). Look for a dispatcher that indexes this table by type:
print("=== search for table base 0x102cc4 uses via init block base 0x102c00+0xc4 ===")
# find ldr literal 0x102c00 (base) then +0xc4
for i in cs.disasm(ROM,0):
    if i.mnemonic=='ldr' and '[pc' in i.op_str:
        pass
# Simpler: find all functions that read [X + 0xc4] with X=0x102c00 lit:
import re
for a in range(0,len(ROM)-4,2):
    h=struct.unpack_from('<H',ROM,a)[0]; t=None
    if (h&0xF800)==0x4800: t=((a+4)&~3)+((h&0xFF)<<2)
    elif h==0xF8DF:
        h2=struct.unpack_from('<H',ROM,a+2)[0]
        if (h2&0xF000)==0xF000: t=((a+4)&~3)+(h2&0xFFF)
    if t in (0x560,):
        print("lit 0x102c00 loader at",hex(a)); dis(a-0x20,0x80)
# Also find references to 0x102cc4 via immediate offset c4 from 0x102c00 base
print("\n=== 0x6e64 (called at 0x117d6) which reads table? ===")
dis(0x6e64,0x70)
