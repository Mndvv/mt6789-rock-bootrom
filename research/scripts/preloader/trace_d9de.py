#!/usr/bin/env python3
import sys, struct, hashlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from emu import Emu, LK, PATCH
from unicorn.arm_const import *
from unicorn import UC_HOOK_CODE, UC_PROT_ALL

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

def pss_verify(h, em):
    if len(em) != 256 or em[-1] != 0xbc or (em[0] & 0x80): return False
    dbmask_len = 256 - 32 - 1
    maskedDB = em[:dbmask_len]; H = em[dbmask_len:dbmask_len+32]
    mask = bytearray(); c = 0
    while len(mask) < dbmask_len:
        mask += hashlib.sha256(H + struct.pack('>I', c)).digest(); c += 1
    DB = bytearray(a ^ b for a, b in zip(maskedDB, mask[:dbmask_len])); DB[0] &= 0x7f
    j = 0
    while j < len(DB) and DB[j] == 0: j += 1
    if j >= len(DB) or DB[j] != 0x01: return False
    salt = bytes(DB[j+1:])
    return hashlib.sha256(b'\x00'*8 + h + salt).digest() == H

def main():
    e = Emu()
    e.uc.mem_map(0x10210000, 0x10000, UC_PROT_ALL)
    e.uc.mem_map(0x11c10000, 0x10000, UC_PROT_ALL)
    e.w32(0x11c10050, 2)
    init_state(e)
    e.w32(0x236800, 0x47702000)
    base=0x40000000
    c1_off=0xb27c0; c1_sz=struct.unpack_from('<I',LK,c1_off+4)[0]
    e.write(base, LK[c1_off:c1_off+0x200]+LK[c1_off+0x200:c1_off+0x200+c1_sz])
    def m(name):
        def h(uc,address,size,ud):
            print(f'{name} r0={uc.reg_read(UC_ARM_REG_R0):#x} r1={uc.reg_read(UC_ARM_REG_R1):#x} r2={uc.reg_read(UC_ARM_REG_R2):#x} r3={uc.reg_read(UC_ARM_REG_R3):#x} r8={uc.reg_read(UC_ARM_REG_R8):#x} lr={uc.reg_read(UC_ARM_REG_LR):#x} 8334={e.m32(0x2f8334):#x} 833c={e.m32(0x2f833c):#x} key200={e.m32(0x2f8cbc+0x200):#x} pol200={e.m32(0x2f955c+0x200):#x}')
        return h
    marks={0x23da7c:'after de9a sel',0x23da80:'da80',0x23db30:'db30',0x23db68:'call e03a',0x23db6c:'after e03a',0x23db70:'db70',0x23dd1c:'pre ebee',0x23dd24:'post ebee',0x23dd52:'pre ebee2',0x23dd88:'dd88',0x23dd8e:'pre e0a2',0x23dd9c:'call e116',0x23dda0:'after e116',0x23dda6:'dda6',0x23ddda:'call eb0c policy?',0x23dde0:'after eb0c',0x23de1c:'de1c',0x23de34:'de34',0x23de98:'de98',0x23db28:'RET db28'}
    for a,nm in marks.items():
        e.uc.hook_add(UC_HOOK_CODE,m(nm),begin=a,end=a)
    def ebee_hook(uc):
        print('  [ebee hook] r0=',hex(uc.reg_read(UC_ARM_REG_R0)))
        uc.reg_write(UC_ARM_REG_R0,0)
        uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
        return True
    e.add_hook(0x23ebee,ebee_hook)
    # crypto hooks
    def mk(fn):
        def h(uc,address,size,ud):
            fn(uc)
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
            return True
        return h
    def fb22(uc):
        r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1); r2=uc.reg_read(UC_ARM_REG_R2); r3=uc.reg_read(UC_ARM_REG_R3)
        d=hashlib.sha256(e.mbytes(r0,r1)).digest()
        print(f'  fb22 sel={r3} ptr={r0:#x} len={r1:#x} off={r0-base:#x} sha={d.hex()[:16]}')
        uc.mem_write(r2,d); uc.reg_write(UC_ARM_REG_R0,0)
    def fb40(uc):
        r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1); r2=uc.reg_read(UC_ARM_REG_R2)
        L=e.m32(0x2f8630)
        inp=e.mbytes(r0,L); mod=e.mbytes(r1,L)
        out=pow(int.from_bytes(inp,'little'),65537,int.from_bytes(mod,'little')).to_bytes(L,'little')
        print(f'  fb40 L={L:#x} inp_off={r0-base:#x} mod_off={r1-base:#x}')
        uc.mem_write(r2,out); uc.reg_write(UC_ARM_REG_R0,0)
    def fb60(uc):
        r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1); r2=uc.reg_read(UC_ARM_REG_R2)
        h=e.mbytes(r0,32); em=e.mbytes(r1,0x100); ok=pss_verify(h,em)
        print(f'  fb60 ok={ok}')
        uc.mem_write(r2,struct.pack('<I',1 if ok else 0)); uc.reg_write(UC_ARM_REG_R0,0)
    for a,fn in [(0x23fb22,fb22),(0x23fb40,fb40),(0x23fb60,fb60)]:
        e.uc.hook_add(UC_HOOK_CODE,mk(fn),begin=a,end=a)
    rc=e.run(0x23d9de,args=(base,0x200+c1_sz,0x2f955c),max_insn=3000000)
    print('d9de rc',hex(rc))
    print('key lens',hex(e.m32(0x2f8cbc+0x200)),hex(e.m32(0x2f8cbc+0x404)),'mod',e.mbytes(0x2f8cbc,16).hex(),'exp',e.mbytes(0x2f8cbc+0x204,8).hex())
    print('pol1 lens',hex(e.m32(0x2f955c+0x200)),hex(e.m32(0x2f955c+0x404)),'mod',e.mbytes(0x2f955c,16).hex(),'exp',e.mbytes(0x2f955c+0x204,8).hex())
    print('8334',hex(e.m32(0x2f8334)),'833c',hex(e.m32(0x2f833c)),'d694',hex(e.m32(0x25d694)),'d698',hex(e.m32(0x25d698)),'d69c',hex(e.m32(0x25d69c)),'d6a0',hex(e.m32(0x25d6a0)))

if __name__=='__main__': main()
