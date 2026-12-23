import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
# Who calls 0x11a38? and what's the "11a38" check: it reads counter [0x102dc0+4]? 0x11a48 ldr r1,[pc,#0xe8] -> target?
def lit(a,imm):
    t=((a+4)&~3)+imm; return t, struct.unpack_from('<I',ROM,t)[0]
for a,imm in [(0x11a30,0x100),(0x11a48,0xe8),(0x11a56,0xc8)]:
    t,v=lit(a,imm); print(hex(a),'->',hex(t),hex(v))
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a): print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
print("=== 0x11a38 tail ==="); dis(0x11a58,0x48)
print("=== 0x11de2 ==="); dis(0x11de2,0x30)
print("=== 0x11d9a ==="); dis(0x11d9a,0x50)
print("=== 0x11dc4 ==="); dis(0x11dc4,0x40)
