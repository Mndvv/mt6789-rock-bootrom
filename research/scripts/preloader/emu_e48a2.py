#!/usr/bin/env python3
import sys, struct
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from emu import Emu, LK, PATCH
from unicorn.arm_const import *

def init_state(e):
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

def run(name, sub, der):
    e = Emu()
    init_state(e)
    e.w32(0x236800, 0x47702000)  # movs r0,#0; bx lr
    # no-op stub already at 23d258; ensure
    e.write(0x23d258, b'\x70\x47')
    base = 0x40000000
    e.write(base, sub+der)
    def watch(a, fn):
        e.add_hook(a, fn)
    def show(uc, tag):
        print(tag, 'r0',hex(uc.reg_read(UC_ARM_REG_R0)),'r1',hex(uc.reg_read(UC_ARM_REG_R1)),
              'r2',hex(uc.reg_read(UC_ARM_REG_R2)),'r3',hex(uc.reg_read(UC_ARM_REG_R3)))
    for a,nm in [(0x23de9a,'de9a'),(0x23e03a,'e03a'),(0x23e0a2,'e0a2'),(0x23e116,'e116'),
                 (0x23e48a,'e48a'),(0x23fb22,'fb22'),(0x23fb40,'fb40'),(0x23fb60,'fb60')]:
        watch(a, lambda uc,nm=nm: (show(uc,'CALL '+nm), False)[1])
    def cmp_hook(uc):
        print('COMPARE pol1+200', hex(e.m32(0x2f955c+0x200)), 'key+200', hex(e.m32(0x2f8cbc+0x200)),
              'pol1+404', hex(e.m32(0x2f955c+0x404)), 'key+404', hex(e.m32(0x2f8cbc+0x404)))
        return False
    watch(0x23e542, cmp_hook)
    # stub hash/PSS to return 0 with result 1? We'll trace first pass on WRAP separately later.
    def stub_ret0(uc):
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR) & ~1)
        return True
    # only stub fb40/fb60 for now? Do not stub yet
    print(f'\n=== {name} ===')
    try:
        rc = e.run(0x23e48a, args=(base, base+0x200+len(der), 0x2f955c, 0x2f99c0), max_insn=500000)
        print('rc',hex(rc))
    except Exception as ex:
        print('ERR',ex,'pc',hex(e.uc.reg_read(UC_ARM_REG_PC)),'lr',hex(e.uc.reg_read(UC_ARM_REG_LR)))
    print('key+200',hex(e.m32(0x2f8cbc+0x200)),'key+404',hex(e.m32(0x2f8cbc+0x404)))
    print('pol1+200',hex(e.m32(0x2f955c+0x200)),'pol1+404',hex(e.m32(0x2f955c+0x404)))
    print('sel',hex(e.m32(0x2f8334)),'state',hex(e.m32(0x25d69c)),hex(e.m32(0x25d6a0)))
    print('stream',hex(e.m32(0x2f8428)),hex(e.m32(0x2f842c)))

def main():
    c2_off=0xb3090
    c2_sz=struct.unpack_from('<I',LK,c2_off+4)[0]
    sub=LK[c2_off:c2_off+0x200]; der=LK[c2_off+0x200:c2_off+0x200+c2_sz]
    run('stock-cert2', sub, der)
    p2_sz=struct.unpack_from('<I',PATCH,c2_off+4)[0]
    psub=PATCH[c2_off:c2_off+0x200]; pder=PATCH[c2_off+0x200:c2_off+0x200+p2_sz]
    run('wrap-cert2', psub, pder)

if __name__=='__main__': main()
