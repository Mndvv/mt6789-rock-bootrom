import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
print("=== 0xfe70..0xfe90 (lits around 0x102df0) ==="); dis(0xfe70,0x30)
print("\n=== 0x102df0 users via literal: search lits ===")
for i in range(0,len(ROM)-4,2):
    v=struct.unpack_from('<I',ROM,i)[0]
    if v in (0x102df0,0x102df4,0x102df8): print(hex(i),hex(v))
print("\n=== 0x102de0/0x102df0 region usage: D6's 0xfa08 ldr? disasm 0xfa00..0xfa30 ==="); dis(0xfa00,0x40)
print("\n=== 0x102dcc ==="); dis(0xeb00,0x30)
