import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
litsites={0x100000:[0x3e80,0xe1c0,0x7c80,0x1145c,0x15ef8],
          0x100030:[0x7c7c,0xe1c8,0xfa0c],
          0x100040:[0x67c4,0xe6e0,0xeb20,0x10bc4,0x11b1c,0x11b90,0x11e0c,0xe1cc,0xfa14]}
want=set(x for v in litsites.values() for x in v)
# find ldr pc-relative instructions targeting those lit addresses
hits=[]
for i in cs.disasm(ROM,0):
    if i.mnemonic.startswith('ldr') and '[pc' in i.op_str:
        m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
        if not m: continue
        imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
        if t in want:
            hits.append((i.address,i.mnemonic,i.op_str,t,struct.unpack_from('<I',ROM,t)[0]))
for h in hits:
    print("%06x %s %s -> lit@%x = %#x"%(h[0],h[1],h[2],h[3],h[4]))
# find function starts for each referencing instruction (scan back for push {..lr})
def find_func(addr):
    for back in range(2,0x300,2):
        a=addr-back
        ins=list(cs.disasm(ROM[a:a+4],a))
        if ins and ins[0].mnemonic=='push' and 'lr' in ins[0].op_str:
            seq=list(cs.disasm(ROM[a:addr+8],a))
            if any(s.address==addr for s in seq): return a
    return None
print()
for h in hits:
    f=find_func(h[0])
    print("ref@%x in func %s"%(h[0], hex(f) if f else None))
    if f:
        # print func size guess: until pop pc
        for j in cs.disasm(ROM[f:f+0x140],f):
            print("   %06x %-10s %s"%(j.address,j.mnemonic,j.op_str))
            if j.mnemonic=='pop' and 'pc' in j.op_str: break
    print()
