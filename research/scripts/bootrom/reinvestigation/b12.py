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
def refs(val):
    return [i for i in range(0,len(ROM)-4,4) if struct.unpack_from('<I',ROM,i)[0]==val]
for v in [0x1001a080,0x1001a08c,0x1001a090,0x1001a098,0x1001a0f0,0x1001a110,0x10007000,0x1033d4,0x1033e4,0x1034f8,0x1035d4,0x105bd0,0x102d58,0x102d5c,0x102c84]:
    print(hex(v),"lit@",[hex(x) for x in refs(v)])
print("\n--- readers of 0x1001a098 (L3CF) context ---")
for r in refs(0x1001a098):
    print("=== lit at",hex(r),"referenced near:"); dis(max(0,r-0x60),0xb0)
print("\n--- readers of 0x1001a080 (LD magic) context ---")
for r in refs(0x1001a080):
    print("=== lit at",hex(r)); dis(max(0,r-0x70),0xc0)
