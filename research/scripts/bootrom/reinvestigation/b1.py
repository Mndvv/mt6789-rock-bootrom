import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80,showlit=True):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=""
        if showlit and 'pc,' in i.op_str and (i.mnemonic.startswith('ldr') or i.mnemonic.startswith('add')):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra=f"  ; lit@{t:#x}={struct.unpack_from('<I',ROM,t)[0]:#x}"
        print(f"{i.address:06x}: {i.mnemonic:10s} {i.op_str:34s}{extra}")
print("=== 0xf250 (DF action) ==="); dis(0xf250,0xb0)
print("\n=== literal for 0xed80/0xed88 ==="); dis(0xed7e,0x20)
print("\n=== 0x8cd4 RSA verify core ==="); dis(0x8cd4,0x140)
