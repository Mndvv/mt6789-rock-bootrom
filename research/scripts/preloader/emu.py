#!/usr/bin/env python3
import sys, struct, hashlib
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_PROT_ALL, UcError
from unicorn.arm_const import *

BASE = 0x200f10
PRE = Path('research/inputs/preloader_rock.production.bin').read_bytes()
LK = Path('research/inputs/lk.img').read_bytes()
PATCH = Path('research/inputs/lk-patched.img').read_bytes()
STACK_BASE = 0x30000000
STACK_SIZE = 0x20000
SENTINEL = 0x0000f000

# preloader code/data image (varies 0x200000-0x260000), BSS/globals 0x2f0000-0x300000
# Use coarse maps.
MAPS = [
    (0x00200000, 0x00800000, UC_PROT_ALL),
    (0x0000f000, 0x00001000, UC_PROT_ALL),
    (0x01000000, 0x00100000, UC_PROT_ALL),  # hardware regs/log stubs
    (0x10000000, 0x00100000, UC_PROT_ALL),  # hw regs
    (0x30000000, STACK_SIZE + 0x10000, UC_PROT_ALL),
    (0x40000000, 0x00400000, UC_PROT_ALL),  # payload buffers
]

def u32(x): return struct.pack('<I', x & 0xffffffff)

class Emu:
    def __init__(self, verbose=False):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.verbose = verbose
        for base, size, prot in MAPS:
            self.uc.mem_map(base, size, prot)
        self.uc.mem_write(BASE, PRE)
        self.uc.mem_write(SENTINEL, b'\x00\x20\x70\x47')  # movs r0,#0; bx lr
        self.hooks = {}
        self.call_log = []
        self.uc.hook_add(UC_HOOK_CODE, self._hook_code)
        self.uc.hook_add(UC_HOOK_MEM_INVALID, self._hook_invalid)

    def _hook_invalid(self, uc, access, address, size, value, user_data):
        print(f'[INVALID] access={access} addr={address:#x} size={size} value={value:#x} pc={uc.reg_read(UC_ARM_REG_PC):#x} lr={uc.reg_read(UC_ARM_REG_LR):#x}')
        return False

    def _hook_code(self, uc, address, size, user_data):
        # hook stubs by address (Thumb bit masked by unicorn normally)
        if address in self.hooks:
            fn = self.hooks[address]
            if fn(uc):
                return

    def add_hook(self, addr, fn):
        self.hooks[addr] = fn

    def run(self, start, args=(), stack_args=(), stop=None, max_insn=2_000_000):
        uc = self.uc
        sp = STACK_BASE + STACK_SIZE - 0x1000
        # build stack args at [sp], then return sentinel at sp+4*len(stack_args)
        # caller convention: on entry r0-r3 args, stack_args at [sp]
        frame = bytearray()
        for v in stack_args:
            frame += u32(v)
        frame += u32(SENTINEL | 1)
        sp -= len(frame)
        # align 8
        sp &= ~7
        # rewrite after align simply put values at sp in standard way
        off = sp
        for v in stack_args:
            uc.mem_write(off, u32(v)); off += 4
        uc.mem_write(off, u32(SENTINEL | 1))
        uc.reg_write(UC_ARM_REG_SP, sp)
        for i, v in enumerate(args):
            uc.reg_write(UC_ARM_REG_R0 + i, v)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        # thumb: if start bit 0, set bit0 normally; unicorn uses address as is? set thumb via CPSR T bit handled by mode
        pc = start | 1
        try:
            uc.emu_start(pc, SENTINEL, timeout=0, count=max_insn)
        except UcError as e:
            print('UcError', e, 'pc', hex(uc.reg_read(UC_ARM_REG_PC)), 'lr', hex(uc.reg_read(UC_ARM_REG_LR)))
            raise
        return uc.reg_read(UC_ARM_REG_R0)

    def m32(self, a): return struct.unpack('<I', self.uc.mem_read(a, 4))[0]
    def w32(self, a, v): self.uc.mem_write(a, u32(v))
    def mbytes(self, a, n): return bytes(self.uc.mem_read(a, n))

    def write(self, a, b): self.uc.mem_write(a, b)


def cert_cases():
    c2_off = 0xb3090
    c2_sz = struct.unpack_from('<I', LK, c2_off+4)[0]
    c2 = LK[c2_off+0x200:c2_off+0x200+c2_sz]
    # patched: cert2 subheader at same offset, new size
    p2_sz = struct.unpack_from('<I', PATCH, c2_off+4)[0]
    p2 = PATCH[c2_off+0x200:c2_off+0x200+p2_sz]
    # inner pass2 cert in patched starts after tag3 len (6 bytes? 03 82 03 ca 00)
    wrap = p2
    # find outer seq after wrapper
    idx = 0
    def tlv_end(b, p):
        t=b[p]; p+=1; l=b[p]; p+=1
        if l&0x80:
            n=l&0x7f; l=int.from_bytes(b[p:p+n],'big'); p+=n
        return p+l
    inner = p2[5:5+969] if p2[0]==3 else p2
    pass2 = p2[5+969:]
    return dict(c2=c2, wrap=wrap, inner=inner, pass2=pass2)

def main():
    cases = cert_cases()
    for name in ['c2','inner','pass2']:
        print(name, len(cases[name]), cases[name][:8].hex())
    e = Emu(verbose=True)
    # stubs
    def ret0(uc):
        uc.reg_write(UC_ARM_REG_R0, 0)
        return True
    # log func 0x236800? just return; don't hook unless visited
    # set test: e03a on cert2 DER
    e.w32(0x2f8334, 0)  # selector 0
    ptr = 0x40000000
    for name in ['c2','inner','pass2']:
        data = cases[name]
        e.write(ptr, data)
        e.write(0x2f8cbc, b'\x00'*0x408)
        e.w32(0x2f8428, ptr)
        e.w32(0x2f842c, len(data))
        # set key struct initial lengths like e48a
        e.w32(0x2f8cbc + 0x200, 0x100)
        e.w32(0x2f8cbc + 0x404, 0x100)
        e.w32(0x25d690, 0x100)
        print('\n=== e03a', name, '===')
        try:
            rc = e.run(0x23e03a, max_insn=200000)
            print('rc', hex(rc))
            print('key +200', hex(e.m32(0x2f8cbc+0x200)), 'key +404', hex(e.m32(0x2f8cbc+0x404)))
            print('mod first16', e.mbytes(0x2f8cbc,16).hex(), 'exp', e.mbytes(0x2f8cbc+0x204,8).hex())
            print('stream globals', hex(e.m32(0x2f86b4)), hex(e.m32(0x2f86b8)))
        except Exception as ex:
            print('FAIL', ex)
        # reset globals that may be mutated
        e.write(0x2f86b4, b'\x00'*8)

if __name__ == '__main__':
    main()
