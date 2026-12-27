import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a): print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
print("=== 0x102cf4 (marker) users ==="); 
for s in [0x86f8,0x8b3c,0x9320]:
    print("--- around",hex(s)); dis(max(0,s-0x40),0x80)
print("\n=== 0x8f2a hash tail: where does it write 0x102cf4? check 0x8f26/8f1a ==="); dis(0x8f1a,0x20)
