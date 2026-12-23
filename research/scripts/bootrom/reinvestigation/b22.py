import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
hits=[]
for a in range(0,len(ROM)-4,2):
    # quick prefilter: only disasm if instruction plausibly references pc/imm
    ins=list(cs.disasm(ROM[a:a+4],a))
    if not ins: continue
    i=ins[0]
    s=i.op_str
    if i.mnemonic.startswith(('ldr','adr','add','mov','sub')) and ('pc' in s or '0x15e' in s):
        # compute target if pc-rel
        if 'pc' in s and '[' in s:
            import re
            m=re.search(r'#(-?0x[0-9a-f]+)',s)
            if m:
                imm=int(m.group(1),16)
                t=((a+4)&~3)+imm
                if 0x15df0<=t<=0x15e60: hits.append((a,i.mnemonic,s,hex(t)))
        elif re.search(r'#?0x15e[0-9a-f]{2}',s):
            hits.append((a,i.mnemonic,s,'imm'))
for h in hits: print("%06x %-8s %-30s %s"%h)
print("total",len(hits))
# Also search all 32-bit aligned data words that are near table? already none.
# Let's find what function contains the table or code near 0x15e20: check 0x15900-0x15f00 is data? d'oh table is in ROM data region.
