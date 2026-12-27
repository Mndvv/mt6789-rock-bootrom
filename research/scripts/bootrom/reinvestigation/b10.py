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

print("=== 0xe27a..0xe2d0 (init 0x102d58 table ptr?) ==="); dis(0xe270,0x70)
print("\n=== 0x10534 MMM/TLV scanner ==="); dis(0x10534,0x78)
print("\n=== 0x7186 E5 parser entry ==="); dis(0x7186,0xb0)
print("\n=== E1 0xfecc lits ==="); dis(0xfecc,0x40)
print("\n=== E7 0xfeee lits ==="); dis(0xfeee,0x40)
print("\n=== E6 0x10118 full ==="); dis(0x10118,0x60)
print("\n=== 0x6f96 / 0x6f30 ==="); dis(0x6f96,0x50); dis(0x6f30,0x30)
print("\n=== DB/DC 0x10158 / 0x10172 ==="); dis(0x10158,0x30); dis(0x10172,0x30)
