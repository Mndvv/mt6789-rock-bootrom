#!/usr/bin/env python3
import sys, struct
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from emu import Emu, LK, PATCH, u32
from unicorn.arm_const import *

def put(emu, a, b): emu.write(a, b)

def init_d51a_state(e):
    e.write(0x2f955c, b'\x00'*0x464)
    e.w32(0x2f955c+0x200, 0x200)
    e.w32(0x2f955c+0x404, 0x200)
    e.w32(0x2f955c+0x40c, 4)
    e.w32(0x2f955c+0x448, 0x30)
    e.w32(0x2f955c+0x450, 4)
    e.write(0x2f99c0, b'\x00'*0xc4)
    e.w32(0x2f99c0+4, 4)
    e.w32(0x2f99c0+0x38, 0x30)
    e.w32(0x2f99c0+0x6c, 0x30)
    e.w32(0x2f99c0+0x74, 4)
    e.w32(0x2f99c0+0x7c, 4)
    e.w32(0x25d69c, 0xffffffff)
    e.w32(0x25d6a0, 0xffffffff)
    e.w32(0x25d690, 0x100)
    e.w32(0x25d694, 0x100)
    e.w32(0x25d698, 0x20)
    e.w32(0x2f8334, 0)

def run_e48a(name, sub, der):
    e = Emu()
    init_d51a_state(e)
    base = 0x40000000
    put(e, base, sub + der)
    # hook log functions to return 0
    def ret0(uc):
        uc.reg_write(UC_ARM_REG_R0, 0)
        return True
    for a in [0x236800, 0x23d258]:
        e.add_hook(a, ret0)
    # trace calls to key funcs
    for a,nm in [(0x23de9a,'de9a'),(0x23e03a,'e03a'),(0x23e0a2,'e0a2'),(0x23e116,'e116'),
                 (0x23e48a,'e48a'),(0x23fb22,'fb22'),(0x23fb40,'fb40'),(0x23fb60,'fb60')]:
        def mk(fn,nm):
            def h(uc):
                print(f'  call {nm} r0={uc.reg_read(UC_ARM_REG_R0):#x} r1={uc.reg_read(UC_ARM_REG_R1):#x} r2={uc.reg_read(UC_ARM_REG_R2):#x} r3={uc.reg_read(UC_ARM_REG_R3):#x}')
                return False
            return h
        e.add_hook(a, mk(a,nm))
    # stubs for crypto/hash/PSS to return success where needed via later
    print(f'\n=== e48a {name} ===')
    try:
        rc = e.run(0x23e48a, args=(base, base+0x200+len(der), 0x2f955c, 0x2f99c0), max_insn=300000)
        print('rc', hex(rc))
    except Exception as ex:
        print('ERR', ex)
        print('pc',hex(e.uc.reg_read(UC_ARM_REG_PC) if len(sys.argv)>2 else 0))
    print('key+200',hex(e.m32(0x2f8cbc+0x200)),'key+404',hex(e.m32(0x2f8cbc+0x404)))
    print('policy1+200',hex(e.m32(0x2f955c+0x200)),'policy1+404',hex(e.m32(0x2f955c+0x404)))
    print('sel',hex(e.m32(0x2f8334)),'state',hex(e.m32(0x25d69c)),hex(e.m32(0x25d6a0)))
    print('stream',hex(e.m32(0x2f8428)),hex(e.m32(0x2f842c)))

if __name__ == '__main__':
    c2_off=0xb3090; c2_sz=struct.unpack_from('<I',LK,c2_off+4)[0]
    sub = LK[c2_off:c2_off+0x200]
    der = LK[c2_off+0x200:c2_off+0x200+c2_sz]
    run_e48a('stock-cert2', sub, der)
    # patched cert2
    p2_sz=struct.unpack_from('<I',PATCH,c2_off+4)[0]
    psub=PATCH[c2_off:c2_off+0x200]; pder=PATCH[c2_off+0x200:c2_off+0x200+p2_sz]
    run_e48a('wrap-cert2', psub, pder)
