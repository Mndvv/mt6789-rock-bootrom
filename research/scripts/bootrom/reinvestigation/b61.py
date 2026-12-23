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
# every code site using literal 0x10007000 or nearby (0x10007xxx)
print("=== all literals in 0x10007000..0x10008000 ===")
for i in range(0,len(ROM)-4,2):
    v=struct.unpack_from('<I',ROM,i)[0]
    if 0x10007000<=v<0x10008000: print(hex(i),hex(v))
print("=== 0xbfa8 callback from 0xe572: context ===")
dis(0xe550,0x50)
print("=== 0xc000 region (bff2/bffc callers) ===")
dis(0x3b70,0x30); dis(0x52b0,0x50)
print("=== 0xdd0c blx 0x14410 target check: use ARM disasm at 0x14410 ===")
ca=Cs(CS_ARCH_ARM,CS_MODE_ARM)
for i in ca.disasm(ROM[0x14410:0x14430],0x14410): print('%06x %-10s %s'%(i.address,i.mnemonic,i.op_str))
