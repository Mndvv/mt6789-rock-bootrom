import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=""
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra=f"  ; lit@{t:#x}={struct.unpack_from('<I',ROM,t)[0]:#x}"
        print(f"{i.address:06x}: {i.mnemonic:10s} {i.op_str:34s}{extra}")
print("=== 0x5cb8 (E2 fallback) ==="); dis(0x5cb8,0x140)
print("\n=== 0x105ac MMM chunk getter ==="); dis(0x105ac,0x80)
print("\n=== 0x105e0 header validate ==="); dis(0x105e0,0x80)
print("\n=== 0x5556 line-coding callback (USB set_line_coding) ==="); dis(0x5556,0xa0)
