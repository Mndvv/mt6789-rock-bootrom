import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_OP_MEM, CS_OP_REG, CS_OP_IMM
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB); cs.detail=True
# Track literal-base register values and report any ldr/str whose effective address falls in 0x100000..0x100040
ins=list(cs.disasm(ROM,0))
litbase={}
hits=[]
for i in ins:
    ops=i.operands
    # reset tracking at function boundaries/branches
    if i.mnemonic=='push' or i.mnemonic.startswith('pop') or i.mnemonic.startswith('bx') or i.mnemonic.startswith('bl'):
        litbase.clear()
        continue
    if i.mnemonic=='ldr' and len(ops)>=2 and ops[1].type==CS_OP_MEM and ops[1].mem.base==15:
        t=((i.address+4)&~3)+ops[1].mem.disp
        if 0<=t<len(ROM)-4:
            v=struct.unpack_from('<I',ROM,t)[0]
            litbase[i.reg_name(ops[0].reg)]=v
        continue
    if i.mnemonic.startswith('add') and len(ops)>=3:
        if ops[2].type==CS_OP_IMM:
            rn=i.reg_name(ops[1].reg); rd=i.reg_name(ops[0].reg)
            if rn in litbase:
                litbase[rd]=(litbase[rn]+ops[2].imm)&0xffffffff
            elif rd in litbase: litbase.pop(rd,None)
        elif ops[2].type==CS_OP_REG:
            rn=i.reg_name(ops[1].reg); rm=i.reg_name(ops[2].reg); rd=i.reg_name(ops[0].reg)
            if rn in litbase and rm in litbase: litbase[rd]=(litbase[rn]+litbase[rm])&0xffffffff
            elif rd in litbase: litbase.pop(rd,None)
        continue
    if i.mnemonic.startswith('sub') and len(ops)>=3 and ops[2].type==CS_OP_IMM:
        rn=i.reg_name(ops[1].reg); rd=i.reg_name(ops[0].reg)
        if rn in litbase: litbase[rd]=(litbase[rn]-ops[2].imm)&0xffffffff
        elif rd in litbase: litbase.pop(rd,None)
        continue
    if i.mnemonic.startswith('mov') and len(ops)>=2:
        rd=i.reg_name(ops[0].reg)
        if ops[1].type==CS_OP_REG and i.reg_name(ops[1].reg) in litbase:
            litbase[rd]=litbase[i.reg_name(ops[1].reg)]
        elif ops[1].type==CS_OP_IMM:
            litbase[rd]=ops[1].imm&0xffffffff
        else: litbase.pop(rd,None)
        continue
    if i.mnemonic in ('ldr','ldrb','ldrh','str','strb','strh') and len(ops)>=2 and ops[1].type==CS_OP_MEM:
        m=ops[1].mem
        if m.base!=0:
            bname=i.reg_name(m.base)
            if bname in litbase:
                ea=litbase[bname]+m.disp
                if 0x100000<=ea<0x100040 or 0x100030<=ea<0x100040:
                    hits.append((hex(i.address),i.mnemonic,i.op_str,hex(ea)))
                # if base is 0x100040 and disp negative
                if litbase[bname]==0x100040 and m.disp<0 and 0x100000<=ea<0x100040:
                    hits.append((hex(i.address),i.mnemonic,i.op_str,hex(ea)))
        continue
    # any other instruction writing to a tracked reg invalidates it
    if ops and ops[0].type==CS_OP_REG:
        rd=i.reg_name(ops[0].reg)
        if rd in litbase and not i.mnemonic.startswith(('cmp','tst','cbz','cbnz')):
            litbase.pop(rd,None)
print("accesses into 0x100000..0x100040 via tracked bases:")
for h in hits: print(h)
print("total",len(hits))
