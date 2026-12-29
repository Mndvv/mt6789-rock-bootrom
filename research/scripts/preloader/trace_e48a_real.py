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

class Setup:
    def __init__(self):
        e = Emu()
        self.e = e
        self.base = 0x40000000
        e.uc.mem_map(0x10210000, 0x10000, UC_PROT_ALL)
        e.uc.mem_map(0x11c10000, 0x10000, UC_PROT_ALL)
        e.w32(0x11c10050, 2)
        init_state(e)
        e.w32(0x236800, 0x47702000)
        def ebee_hook(uc):
            # Emulate hardware custom-OID/license check returning success.
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return True
        e.add_hook(0x23ebee, ebee_hook)
        # crypto hooks
        e.uc.hook_add(UC_HOOK_CODE, self.mk(self.fb22), begin=0x23fb22, end=0x23fb22)
        e.uc.hook_add(UC_HOOK_CODE, self.mk(self.fb40), begin=0x23fb40, end=0x23fb40)
        e.uc.hook_add(UC_HOOK_CODE, self.mk(self.fb60), begin=0x23fb60, end=0x23fb60)

    def mk(self, fn):
        def h(uc, address, size, ud):
            fn(uc)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return True
        return h

    def fb22(self, uc):
        r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1)
        r2=uc.reg_read(UC_ARM_REG_R2); r3=uc.reg_read(UC_ARM_REG_R3)
        d=hashlib.sha256(self.e.mbytes(r0,r1)).digest()
        self.last_fb22=(r0,r1,r3,d)
        print(f'  fb22 sel={r3} ptr={r0:#x} len={r1:#x} off={r0-self.base:#x} sha={d.hex()[:16]}')
        uc.mem_write(r2,d); uc.reg_write(UC_ARM_REG_R0,0)

    def fb40(self, uc):
        r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1); r2=uc.reg_read(UC_ARM_REG_R2)
        L=self.e.m32(0x2f8630)
        inp=self.e.mbytes(r0,L); mod=self.e.mbytes(r1,L)
        out=pow(int.from_bytes(inp,'little'),65537,int.from_bytes(mod,'little')).to_bytes(L,'little')
        print(f'  fb40 L={L:#x} inp={r0:#x} mod={r1:#x}')
        uc.mem_write(r2,out); uc.reg_write(UC_ARM_REG_R0,0)

    def fb60(self, uc):
        r0=uc.reg_read(UC_ARM_REG_R0); r1=uc.reg_read(UC_ARM_REG_R1); r2=uc.reg_read(UC_ARM_REG_R2)
        h=self.e.mbytes(r0,32); em=self.e.mbytes(r1,0x100); ok=pss_verify(h,em)
        print(f'  fb60 h={h.hex()[:16]} ok={ok}')
        uc.mem_write(r2,struct.pack('<I',1 if ok else 0)); uc.reg_write(UC_ARM_REG_R0,0)

    def load_cert1(self):
        c1_off=0xb27c0; c1_sz=struct.unpack_from('<I',LK,c1_off+4)[0]
        self.e.write(self.base, LK[c1_off:c1_off+0x200]+LK[c1_off+0x200:c1_off+0x200+c1_sz])
        return c1_sz

    def load_cert2(self, img):
        c2_off=0xb3090; c2_sz=struct.unpack_from('<I',img,c2_off+4)[0]
        self.e.write(self.base, img[c2_off:c2_off+0x200]+img[c2_off+0x200:c2_off+0x200+c2_sz])
        return c2_sz

def run_case(name, img):
    st=Setup(); e=st.e
    c1_sz=st.load_cert1()
    print(f'\n=== {name}: cert1 d9de ===')
    rc1=e.run(0x23d9de,args=(st.base,0x200+c1_sz,0x2f955c),max_insn=3000000)
    print(f'[{name}] d9de rc={rc1:#x} pol1 {e.m32(0x2f955c+0x200):#x}/{e.m32(0x2f955c+0x404):#x} mod={e.mbytes(0x2f955c,8).hex()} sel={e.m32(0x2f8334):#x} state={e.m32(0x25d69c):#x}/{e.m32(0x25d6a0):#x}')
    c2_sz=st.load_cert2(img)
    # log de9a entries (after entry hook executes its reset? hook runs pre-instruction; log 8428/2c)
    def de9a_log(uc,address,size,ud):
        print(f'  de9a r0={uc.reg_read(UC_ARM_REG_R0):#x} r1={uc.reg_read(UC_ARM_REG_R1):#x} mode={uc.reg_read(UC_ARM_REG_R2):#x} 8428={e.m32(0x2f8428):#x} 842c={e.m32(0x2f842c):#x}')
    e.uc.hook_add(UC_HOOK_CODE,de9a_log,begin=0x23de9a,end=0x23de9a)
    def e116_log(uc,address,size,ud):
        print(f'  e116 enter r0={uc.reg_read(UC_ARM_REG_R0):#x} 8428={e.m32(0x2f8428):#x} 842c={e.m32(0x2f842c):#x}')
    e.uc.hook_add(UC_HOOK_CODE,e116_log,begin=0x23e116,end=0x23e116)
    def after_e116(uc,address,size,ud):
        print(f'  after e116 r0={uc.reg_read(UC_ARM_REG_R0):#x}')
    e.uc.hook_add(UC_HOOK_CODE,after_e116,begin=0x23e5b6,end=0x23e5b6)
    print(f'=== {name}: cert2 e48a ===')
    try:
        rc=e.run(0x23e48a,args=(st.base,0x200+c2_sz,0x2f955c,0x2f99c0),max_insn=5000000)
        print(f'[{name}] e48a rc={rc:#x}')
    except Exception as ex:
        print(f'[{name}] ERR {ex} pc={e.uc.reg_read(UC_ARM_REG_PC):#x}')
    print(f'[{name}] pol2+8  {e.mbytes(0x2f99c0+8,32).hex()}')
    print(f'[{name}] pol2+3c {e.mbytes(0x2f99c0+0x3c,32).hex()}')
    print(f'[{name}] pol2+70 {e.mbytes(0x2f99c0+0x70,16).hex()}')
    print(f'[{name}] sel={e.m32(0x2f8334):#x} state={e.m32(0x25d69c):#x}/{e.m32(0x25d6a0):#x} 8428={e.m32(0x2f8428):#x} 842c={e.m32(0x2f842c):#x}')

if __name__=='__main__':
    run_case('stock',LK)
    run_case('wrap',PATCH)
