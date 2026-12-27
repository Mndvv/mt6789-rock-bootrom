import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=""
        if 'pc,' in i.op_str and (i.mnemonic.startswith('ldr')):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra=f"  ; lit@{t:#x}={struct.unpack_from('<I',ROM,t)[0]:#x}"
        print(f"{i.address:06x}: {i.mnemonic:10s} {i.op_str:34s}{extra}")
print("=== RNG state ptr 0x2a0 lit ==="); dis(0x2a0,0x34)
# resolve: ldr r1,[pc,#0x2c] at 0x2a0
def lit(addr,imm):
    t=((addr+4)&~3)+imm; return hex(t),hex(struct.unpack_from("<I",ROM,t)[0]&0xffffffff)
print("2a0 lit:",lit(0x2a0,0x2c))
print("\n=== callers/writers of RNG state: find literal hits for state base ===")
for v in [0x102dd8]:
    hits=[hex(i) for i in range(len(ROM)-4) if ROM[i:i+4]==struct.pack("<I",v)]
    print(hex(v),hits[:30])
print("\n=== 0x338 timer? ==="); dis(0x338,0x60)
print("\n=== 0x11f1a ==="); dis(0x11f1a,0x60)
print("\n=== 0x1201a/0x1206c ==="); dis(0x1201a,0x40); dis(0x1206c,0x40)
print("\n=== 0x125b0 (in 6888) ==="); dis(0x125b0,0x40)
print("\n=== DFS: who writes [0x102dbc+4]? sweep ldr/str near ===")
dis(0xee60,0x20)
