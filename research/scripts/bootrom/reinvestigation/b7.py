import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11000000, 0x300000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I', 0x0a))
    return uc
def call(uc, addr, args=(), count=5_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try: uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err
def stub(uc, addr, fn):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)

# seed RNG state like boot init would: try calling 0x125b0 (fills 0x1034f8.. ring at 0x103574-0x7c)
def seed_rng(uc, seedval=None):
    r,err=call(uc,0x125b0,())
    print(" 125b0 ret=%#x err=%s stateWords@1034f8=%s"%(r&0xffffffff,err,bytes(uc.mem_read(0x1034f8,16)).hex()))

# challenge gen 0x6888 needs: r0=out_len_ptr? r5=arg0, r6=arg1; calls 0x67f6(seed into [sp+0xc] then stored), 0x125b0, 0x2a0 x4, 0x5cf8
# stub crypto/hash leaves to identity-ish, keep RNG real
def test_challenge(label):
    uc=new_uc(); seed_rng(uc)
    # stack args for 0x5cf8: 0x6888 passes args on stack ([sp],[sp+4]...). Keep real 0x5cf8? It calls 0x9310 (hash) - stub 0x9310 -> copy input to output
    def h9310(u):
        # r0=keyptr? r1=?? r2=outbuf sp+0x10... approximate: copy 16 bytes from r2-? Just return 0 and leave outbuf as-is (challenge = table words)
        u.reg_write(UC_ARM_REG_R0,0)
    stub(uc,0x9310,h9310)
    outlen=0x104200; outptr=0x104204
    uc.mem_write(outlen,b'\x00'*4); uc.mem_write(outptr,b'\x00'*4)
    r,err=call(uc,0x6888,(outptr,outlen))
    ln=struct.unpack('<I',uc.mem_read(outlen,4))[0]; ptr=struct.unpack('<I',uc.mem_read(outptr,4))[0]
    data=bytes(uc.mem_read(ptr,16)) if ptr else b''
    print(f" challenge {label}: ret={r&0xffffffff:#x} err={err} len={ln} ptr={ptr:#x} data={data.hex()}")
    return data
a=test_challenge("boot1")
b=test_challenge("boot2 (fresh uc, same boot init)")
print(" deterministic across fresh boots:", a==b, "empty" if not a else "")
# direct RNG draws after seed
uc=new_uc(); seed_rng(uc)
vals=[]
for _ in range(4):
    r,err=call(uc,0x2a0,()); vals.append(r&0x7fffffff)
print(" RNG draws:", [hex(v) for v in vals])
# what does 0x67f6 read? disassemble refs: lits
import re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
print("\n67f6 literals:")
for i in cs.disasm(ROM[0x67f6:0x67f6+0x90],0x67f6):
    if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
        m=re.search(r'#(0x[0-9a-f]+)',i.op_str); imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
        print(hex(i.address),i.mnemonic,i.op_str,'->',hex(t),hex(struct.unpack_from('<I',ROM,t)[0]&0xffffffff))
    if i.mnemonic in ('bl','blx'):
        print(hex(i.address),i.mnemonic,i.op_str)
