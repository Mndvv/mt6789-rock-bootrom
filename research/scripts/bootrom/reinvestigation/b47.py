import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a): print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
# Find who calls 0x7af0: maybe via function pointer stored in table 0x102cc4? Search for literal 0x102cc4 or 0x102ce0 loads (offset).
# 0x102cc4 = init block at 0x15d5c+0xc4 = 0x102cc4. Who computes 0x102c00 + 0xc4? search ldr lit 0x102c00 then add #0xc4
import re
for a in range(0,len(ROM)-4,2):
    h=struct.unpack_from('<H',ROM,a)[0]; t=None
    if (h&0xF800)==0x4800: t=((a+4)&~3)+((h&0xFF)<<2)
    elif h==0xF8DF:
        h2=struct.unpack_from('<H',ROM,a+2)[0]
        if (h2&0xF000)==0xF000: t=((a+4)&~3)+(h2&0xFFF)
    if t==0x496:
        pass
# just look for 'add #0xc4' or add.w rX,rX,#0xc4 in disasm near ldr 0x102c00
for i in cs.disasm(ROM,0):
    if i.mnemonic=='add' and ('#0xc4' in i.op_str or '#196' in i.op_str):
        print(hex(i.address),i.mnemonic,i.op_str)
" 2>&1 | Select-Object -First 40