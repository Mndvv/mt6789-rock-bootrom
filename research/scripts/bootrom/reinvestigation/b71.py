import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
print("=== literals in 0x100004..0x10003f")
hits={}
for i in range(0,len(ROM)-4,2):
    v=struct.unpack_from('<I',ROM,i)[0]
    if 0x100004<=v<0x100040:
        hits[i]=v; print(hex(i),hex(v))
print("=== literals in 0x102cec..0x102d5c (state)")
for i in range(0,len(ROM)-4,2):
    v=struct.unpack_from('<I',ROM,i)[0]
    if v in (0x102ced,0x102cec,0x102dcc,0x102d24,0x102d28,0x102d50,0x102d54,0x102d58,0x102d5c,0x102e0e,0x102ddc,0x102e0c,0x102c70,0x102c74,0x102c78,0x102cf4):
        print(hex(i),hex(v))
