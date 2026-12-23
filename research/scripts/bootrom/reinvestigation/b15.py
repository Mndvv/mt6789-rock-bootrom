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
for label,a,n in [
 ("0x7c00 region (0x100030/0x100000)",0x7c00,0xc0),
 ("0xe6b0 region (0x100040)",0xe6a0,0x60),
 ("0xeb00 region (0x100040)",0xeae0,0x70),
 ("0x10b90 region (0x100040)",0x10b90,0x80),
 ("0x11040 region (0x100044)",0x11040,0x60),
 ("0x11440 region (0x100000)",0x11440,0x60),
 ("0x11af0 region (0x100040)",0x11af0,0xf0),
 ("0x11df0 region (0x100040)",0x11df0,0x50),
 ("0x3e60 region (0x100040)",0x3e60,0x50),
]:
    print("\n=== %s ==="%label); dis(a,n)
