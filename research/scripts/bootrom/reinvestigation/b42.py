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
print("=== 0xe7e0..0xe820 (1213c caller / main) ==="); dis(0xe7e0,0x70)
print("\n=== 0x1213c..0x12170 ==="); dis(0x1213c,0x40)
print("\n=== 0xe47a context (120c0 caller) ==="); dis(0xe450,0x50)
print("\n=== 0xe1d4 callers==0xe14c; dis 0xe110..0xe152 ==="); dis(0xe110,0x50)
print("\n=== 0x102d5c init: 0x15a28 table ptr set where? search str to [0x102d58] ===")
# e1d4 stores table to [r6] and count to [r7]; called from e14c with r0=sp? no: e14c: r0=?? dis above
