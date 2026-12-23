import struct, sys
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
SENT=0x3ff00
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL); uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I',0x0a))
    return uc
def stub(uc, addr, fn):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)

# mock link: host sends a scripted list of words; device echoes via f338; f328 status; f3ce recv from host; f4be send to host
def run_da(mode, off, ln, wdata=b'', rdata_len=0):
    uc=new_uc()
    uc.mem_write(0x100004, bytes(range(0x40,0x40+0x2c)))   # window1 contents
    uc.mem_write(0x100030, bytes(range(0x90,0x90+0x10)))   # window0 contents
    events=[]
    host_words=[mode, off, ln]
    recv_left=len(wdata); recv_pos=[0]
    sendbuf=[bytes(rdata_len)]
    def h_r0(u):  # f330: read 4-byte word from host
        v=host_words.pop(0) if host_words else 0
        u.reg_write(UC_ARM_REG_R0, v)
    def h_echo(u):  # f338: echo word to host
        events.append(('echo', hex(u.reg_read(UC_ARM_REG_R0)&0xffffffff)))
    def h_status(u):  # f328: send status 16-bit
        events.append(('status', hex(u.reg_read(UC_ARM_REG_R0)&0xffff)))
    def h_recv(u):  # f3ce: receive len bytes from host into ptr
        ptr=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
        events.append(('recv', hex(ptr), n, wdata[:n].hex()))
        u.mem_write(ptr, wdata[:n].ljust(n,b'\x00'))
    def h_send(u):  # f4be: send len bytes from ptr to host
        ptr=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
        events.append(('send', hex(ptr), n, bytes(u.mem_read(ptr,n)).hex()))
    stub(uc,0xf330,h_r0); stub(uc,0xf338,h_echo); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv); stub(uc,0xf4be,h_send)
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    err=None
    try: uc.emu_start((0xf99a|1)&0xffffffff,SENT,count=3_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    return events, uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err, bytes(uc.mem_read(0x100020,16))

print("DA read window1 off=0x1c len=16 (0x100020):")
ev,ret,err,_=run_da(2,0x1c,16)
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err)
print("\nDA read window0 off=0 len=4 (0x100030):")
ev,ret,err,_=run_da(0,0,4)
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err)
print("\nDA write window1 off=0x1c len=16 magic:")
magic=struct.pack('<IIII',0x4624c527,0xcca83cbd,0x6c2f2ba2,0xc0a0ce90)
ev,ret,err,mem=run_da(3,0x1c,16,magic)
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err,"mem@100020:",mem.hex())
print("\nDA write window1 off=4 len=4 (0x100008) = 0x42000002:")
ev,ret,err,_=run_da(3,4,4,struct.pack('<I',0x42000002))
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err)
print("\nDA out-of-window: mode=0 off=0 len=17:")
ev,ret,err,_=run_da(0,0,17)
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err)
print("\nDA read window1 off=0x2d len=4 (past 0x2c):")
ev,ret,err,_=run_da(2,0x2d,4)
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err)
print("\nDA read window1 off=0x2c len=0:")
ev,ret,err,_=run_da(2,0x2c,0)
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err)
print("\nDA read window1 off=0x28 len=4:")
ev,ret,err,_=run_da(2,0x28,4)
for e in ev: print("  ",e)
print("  ret",hex(ret),"err",err)
