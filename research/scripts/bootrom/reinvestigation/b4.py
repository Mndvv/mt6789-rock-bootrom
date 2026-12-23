import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_OP_MEM, CS_OP_REG
from capstone.arm import ARM_INS_STR, ARM_INS_STRB, ARM_INS_STRH, ARM_INS_STRD
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB); cs.detail=True
def u32(a): return struct.unpack_from("<I",ROM,a)[0]&0xffffffff
targets={0x102ddc:"SLAflag",0x102e0e:"writeSeen",0x103094:"override",0x10308c:"ovrObj+0xc",0x102c70:"chunk5",0x102dd8:"errWord",0x104258:"?",0x100040:"?"}
# find every literal equal to a target (absolute) and every STR with mem disp that could hit it from a nearby base
# 1) absolute literals
for v,name in targets.items():
    hits=[hex(i) for i in range(len(ROM)-4) if ROM[i:i+4]==struct.pack("<I",v)]
    print(f"{name} {v:#x}: {hits}")
print()
# 2) linear sweep: collect ldr-literal bases and following str/strb/strh with reg+disp; report if base+disp == target zone
ins=list(cs.disasm(ROM,0))
litbase={}  # reg -> value (approx, forward only, cleared on branch/call)
def flush(reg): litbase.pop(reg,None)
interesting=[]
for idx,i in enumerate(ins):
    ops=i.operands
    if i.mnemonic.startswith('ldr') and len(ops)>=2 and ops[1].type==CS_OP_MEM and ops[1].mem.base==15:  # pc-relative
        # target = Align(pc+4)+disp
        t=((i.address+4)&~3)+ops[1].mem.disp
        if 0<=t<len(ROM)-4:
            litbase[i.reg_name(ops[0].reg)]=u32(t)
        continue
    if i.mnemonic in ('str','strb','strh','strd','str.w','strb.w','strh.w') and len(ops)>=2 and ops[1].type==CS_OP_MEM:
        m=ops[1].mem; disp=m.disp
        if disp!=0 and m.base!=0:
            bname=i.reg_name(m.base)
            # imm add forms: add.w rX,rX,#imm then str [rX,#d] -> track adds
            if bname in litbase:
                eff=litbase[bname]+disp
                for tv,nm in targets.items():
                    if abs(eff-tv)<0x40:
                        interesting.append((hex(i.address),i.mnemonic,i.op_str,nm,hex(eff)))
        # clear dest reg tracking for src reg write? (str doesn't change base)
        continue
    if i.mnemonic.startswith('add') and len(ops)>=3 and ops[2].type==2: # imm
        rn=i.reg_name(ops[1].reg); rd=i.reg_name(ops[0].reg)
        if rn in litbase and ops[1].reg==ops[0].reg:
            litbase[rd]=litbase[rn]+ops[2].imm
        elif rd in litbase:
            litbase.pop(rd,None)
        continue
    if i.mnemonic.startswith('mov') and len(ops)>=2:
        rd=i.reg_name(ops[0].reg)
        # mov rd, rn -> copy tracked
        if ops[1].type==CS_OP_REG and i.reg_name(ops[1].reg) in litbase:
            litbase[rd]=litbase[i.reg_name(ops[1].reg)]
        else:
            litbase.pop(rd,None)
        continue
    if i.mnemonic.startswith(('bl','b','cbz','cbnz')):
        litbase.clear()
print("base+disp stores landing near critical zones:")
for row in interesting: print(row)
# 3) memcpy-like stores: loop counters -- find str with lsl index (scaled reg) whose base literal is critical zone
print("\n--- indexed stores (str [base, idx]) with literal base in critical zones ---")
litbase.clear()
for idx,i in enumerate(ins):
    ops=i.operands
    if i.mnemonic.startswith('ldr') and len(ops)>=2 and ops[1].type==CS_OP_MEM and ops[1].mem.base==15:
        t=((i.address+4)&~3)+ops[1].mem.disp
        if 0<=t<len(ROM)-4: litbase[i.reg_name(ops[0].reg)]=u32(t)
        continue
    if i.mnemonic in ('str','strb','strh','str.w','strb.w','strh.w') and '[' in i.op_str and ',' in i.op_str and 'lsl' in i.op_str:
        m=ops[1].mem
        if m.base!=0:
            bname=i.reg_name(m.base)
            if bname in litbase and any(abs(litbase[bname]-tv)<0x200 for tv in targets):
                print(hex(i.address), i.mnemonic, i.op_str, "base=",hex(litbase[bname]))
    if i.mnemonic.startswith(('bl','cbz','cbnz')) or i.mnemonic=='b':
        litbase.clear()
