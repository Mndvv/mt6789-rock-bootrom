#!/usr/bin/env python3
import sys, struct
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from trace_e48a_real import Setup, LK, PATCH
from unicorn.arm_const import *
from unicorn import UC_HOOK_CODE

def run(name, img):
    st=Setup(); e=st.e
    c1_sz=st.load_cert1()
    rc1=e.run(0x23d9de,args=(st.base,0x200+c1_sz,0x2f955c),max_insn=3000000)
    print(f'{name}: d9de rc={rc1:#x}')
    c2_sz=st.load_cert2(img)
    phase={'after':False,'mode':None,'cnt':{}}
    def de9a_log(uc,address,size,ud):
        phase['mode']=uc.reg_read(UC_ARM_REG_R2)
        phase['cnt'][phase['mode']]=0
        print(f'  DE9A mode={phase["mode"]:#x} dest={uc.reg_read(UC_ARM_REG_R0):#x} outlen={uc.reg_read(UC_ARM_REG_R1):#x}')
    e.uc.hook_add(UC_HOOK_CODE,de9a_log,begin=0x23de9a,end=0x23de9a)
    def after(uc,address,size,ud):
        phase['after']=True
        print(f'  -- e116 returned r0={uc.reg_read(UC_ARM_REG_R0):#x} --')
    e.uc.hook_add(UC_HOOK_CODE,after,begin=0x23e5b6,end=0x23e5b6)
    def e93e_log(uc,address,size,ud):
        if not phase['after'] or phase['mode'] not in (0xa,5,6,9):
            return
        m=phase['mode']; cnt=phase['cnt'].get(m,0)
        if cnt>=45:
            return
        phase['cnt'][m]=cnt+1
        r0=uc.reg_read(UC_ARM_REG_R0)
        sp=uc.reg_read(UC_ARM_REG_SP)
        stk=e.m32(sp)
        ptr=e.m32(0x2f86b4); remain=e.m32(0x2f86b8)
        print(f'    e93e mode={m:#x} want_tag={r0:#x} stackmode={stk:#x} ptr={ptr:#x} off={ptr-st.base:#x} remain={remain:#x}')
    e.uc.hook_add(UC_HOOK_CODE,e93e_log,begin=0x23e93e,end=0x23e93e)
    def ea22_log(uc,address,size,ud):
        if not phase['after'] or phase['mode'] not in (0xa,5,6,9):
            return
        r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1); r2=uc.reg_read(UC_ARM_REG_R2)
        print(f'    ea22 mode={phase["mode"]:#x} src={r0:#x} (off {r0-st.base:#x}) dst={r1:#x} lenptr={r2:#x}')
    e.uc.hook_add(UC_HOOK_CODE,ea22_log,begin=0x23ea22,end=0x23ea22)
    rc=e.run(0x23e48a,args=(st.base,0x200+c2_sz,0x2f955c,0x2f99c0),max_insn=5000000)
    print(f'{name}: e48a rc={rc:#x} pol2+8={e.mbytes(0x2f99c0+8,32).hex()} pol2+3c={e.mbytes(0x2f99c0+0x3c,32).hex()}')

if __name__=='__main__':
    run('wrap', PATCH)
