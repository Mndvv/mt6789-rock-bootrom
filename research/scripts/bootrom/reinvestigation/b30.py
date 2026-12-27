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
print("=== 0xed5c (producer of 0x102dcc magic) ==="); dis(0xed5c,0x90)
print("\n=== 0xe760 boot init (calls 0xed5c) ==="); dis(0xe760,0x70)
print("\n=== 0x7d2a / 0x7d1e / 0x7d5c ==="); dis(0x7d1e,0x60)
print("\n=== 0x778c / 0x14544 ==="); dis(0x778c,0x60)
print("\n=== 0x102cec struct users: 0x102ced? search ===")
for i in range(0,len(ROM)-4,2):
    v=struct.unpack_from('<I',ROM,i)[0]
    if v in (0x102cec,0x102ced,0x102cf0,0x102cf4): print(hex(i),hex(v))
