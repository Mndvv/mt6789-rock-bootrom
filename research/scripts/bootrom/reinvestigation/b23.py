import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
# search immediates 0x5de0..0x5e60 (low half of 0x15e20) and movw/movt pair
hits=[]
for a in range(0,len(ROM)-4,2):
    h1=struct.unpack_from('<H',ROM,a)[0]
    if (h1&0xFBF0) in (0xF240,0xF2C0):  # movw/movt
        ins=list(cs.disasm(ROM[a:a+4],a))
        if ins and ins[0].mnemonic in ('movw','movt'):
            s=ins[0].op_str
            import re
            m=re.search(r'#(0x[0-9a-f]+)',s)
            if m:
                v=int(m.group(1),16)
                if 0x5df0<=v<=0x5e60: hits.append((hex(a),ins[0].mnemonic,s))
print("movw/movt low-half hits:",hits)
# pointer target functions
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        print("  %06x: %-10s %s"%(i.address,i.mnemonic,i.op_str))
for p in [0x11b8c,0xea6c,0x9e4,0xe6a,0xa2a,0xd48,0x4a80,0x7af0]:
    print("\n=== ptr target %#x ==="%p); dis(p,0x30)
