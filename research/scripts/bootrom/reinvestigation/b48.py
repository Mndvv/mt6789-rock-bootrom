import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_OP_MEM, CS_OP_REG, CS_OP_IMM
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB); cs.detail=True
ins=list(cs.disasm(ROM,0))
# Track literal base regs but DO NOT clear on bl (callee preserves regs by AAPCS unless it's r0-r3/r12). Clear r0-r3,r12 at bl/blx.
litbase={}
hits=[]
for i in ins:
    ops=i.operands
    if i.mnemonic in ('bl','blx'):
        for r in ('r0','r1','r2','r3','r12','ip','lr'):
            litbase.pop(r,None)
        continue
    if i.mnemonic=='push' or i.mnemonic.startswith('pop') or i.mnemonic.startswith('bx') or i.mnemonic in ('b','b.w') or i.mnemonic.startswith('cbz') or i.mnemonic.startswith('cbnz'):
        # keep only callee-saved tracked regs on branches? simpler: clear all on control flow except bl
        if i.mnemonic.startswith(('cbz','cbnz')):
            continue
        litbase.clear(); continue
    if i.mnemonic=='ldr' and len(ops)>=2 and ops[1].type==CS_OP_MEM and ops[1].mem.base==15:
        t=((i.address+4)&~3)+ops[1].mem.disp
        if 0<=t<len(ROM)-4:
            litbase[i.reg_name(ops[0].reg)]=struct.unpack_from('<I',ROM,t)[0]
        else: litbase.pop(i.reg_name(ops[0].reg),None)
        continue
    if i.mnemonic.startswith('add') and len(ops)>=3 and ops[2].type==CS_OP_IMM:
        rn=i.reg_name(ops[1].reg); rd=i.reg_name(ops[0].reg)
        if rn in litbase: litbase[rd]=(litbase[rn]+ops[2].imm)&0xffffffff
        elif rd in litbase: litbase.pop(rd,None)
        continue
    if i.mnemonic.startswith('sub') and len(ops)>=3 and ops[2].type==CS_OP_IMM:
        rn=i.reg_name(ops[1].reg); rd=i.reg_name(ops[0].reg)
        if rn in litbase: litbase[rd]=(litbase[rn]-ops[2].imm)&0xffffffff
        elif rd in litbase: litbase.pop(rd,None)
        continue
    if i.mnemonic.startswith('mov') and len(ops)>=2 and ops[0].type==CS_OP_REG:
        rd=i.reg_name(ops[0].reg)
        if ops[1].type==CS_OP_REG and i.reg_name(ops[1].reg) in litbase: litbase[rd]=litbase[i.reg_name(ops[1].reg)]
        elif ops[1].type==CS_OP_IMM: litbase[rd]=ops[1].imm&0xffffffff
        else: litbase.pop(rd,None)
        continue
    if i.mnemonic in ('ldr','ldrb','ldrh','str','strb','strh') and len(ops)>=2 and ops[1].type==CS_OP_MEM:
        m=ops[1].mem
        if m.base!=0:
            bn=i.reg_name(m.base)
            if bn in litbase:
                ea=(litbase[bn]+m.disp)&0xffffffff
                if 0x100000<=ea<0x100040:
                    hits.append((hex(i.address),i.mnemonic,i.op_str,hex(ea)))
        # if dest reg tracked, invalidate
        if ops[0].type==CS_OP_REG:
            rd=i.reg_name(ops[0].reg)
            if i.mnemonic.startswith('ldr'): litbase.pop(rd,None)
        continue
    if ops and ops[0].type==CS_OP_REG:
        rd=i.reg_name(ops[0].reg)
        if rd in litbase and not i.mnemonic.startswith(('cmp','tst')):
            litbase.pop(rd,None)
print("accesses 0x100000..0x100040:")
for h in hits: print(h)
