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
def stub(uc, addr, fn):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)

payload=b'\x00'*16
uc=new_uc()
uc.mem_write(0x1021f0,b'\xEE'*0x10); uc.mem_write(0x102640,b'\xEE'*0x20)
uc.mem_write(0x103080,b'\xBB'*0x30); uc.mem_write(0x102dd0,b'\xDD'*0x48); uc.mem_write(0x102e0e,b'\x00'*8)
trace=[]; writes=[]
def h_r0(u): u.reg_write(UC_ARM_REG_R0, 16)
def h_status(u): trace.append(('STATUS',hex(u.reg_read(UC_ARM_REG_R0)&0xffff)))
def h_recv(u):
    a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
    trace.append(('RECV',hex(a),n)); uc.mem_write(a, payload[:min(n,16)].ljust(min(n,16),b'\x00'))
def h_noop(u): pass
stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv); stub(uc,0xee90,h_noop)
def code_hook(u,address,size,user):
    trace.append(('PC',hex(address)))
    if len(trace)>400: u.emu_stop()
def wr_hook(u,access,address,size,value,user):
    if address<0x102200 or (0x102640<=address<0x102700) or (0x102c00<=address<0x103500):
        if not (0x102200<=address<0x102640):
            writes.append((hex(address),size,hex(value),hex(u.reg_read(UC_ARM_REG_PC))))
uc.hook_add(UC_HOOK_CODE, code_hook)
uc.hook_add(UC_HOOK_MEM_WRITE, wr_hook)
uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
try:
    uc.emu_start((0x100ae|1)&0xffffffff, SENT, count=200000)
    print("no fault, r0=%#x"%(uc.reg_read(UC_ARM_REG_R0)))
except Exception as e:
    print("FAULT pc=%x %s"%(uc.reg_read(UC_ARM_REG_PC), e))
print("trace tail:", [t for t in trace if t[0]!='PC'][-10:])
pcs=[t for t in trace if t[0]=='PC']
print("last 25 PCs:", pcs[-25:])
print("first 15 PCs:", pcs[:15])
print("OOB writes:", writes[:20], "total", len(writes))
print("sp=%#x lr=%#x"%(uc.reg_read(UC_ARM_REG_SP), uc.reg_read(UC_ARM_REG_LR)))
print("stack16:", bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_SP),32)).hex())
