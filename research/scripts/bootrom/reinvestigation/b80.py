import sys, struct
sys.path.insert(0, r"C:\Users\Stark\Documents\brom_research")
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
import brom_da_test as t

ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
SENT=0x3ff00

class NeedMore(Exception):
    def __init__(self, pc): self.pc=pc

class Bridge:
    def __init__(self, uc):
        self.rx=bytearray(); self.tx=bytearray(); self.uc=uc; self.err=None
        self.resume=None; self.running=False; self.hooked=False
    def host_write(self,data): self.rx+=data
    def write(self,data): self.rx+=data
    def read_exact(self,n,timeout=1.0):
        while len(self.tx)<n:
            if self.err: raise t.LinkDown(self.err)
            self._pump()
        d=bytes(self.tx[:n]); del self.tx[:n]; return d
    def read_some(self,n,timeout=1.0):
        self._pump()
        return self.read_exact(min(n,max(1,len(self.tx))),timeout)
    def close(self): pass
    def _hooks(self):
        if self.hooked: return
        self.hooked=True
        uc=self.uc
        def stub(addr,fn):
            uc.mem_write(addr,b'\x70\x47')
            uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)
        def pop4(u):
            if len(self.rx)<4: raise NeedMore(0xf330|1)
            v=struct.unpack('>I',bytes(self.rx[:4]))[0]; del self.rx[:4]; u.reg_write(UC_ARM_REG_R0,v)
        def echo4(u): self.tx+=struct.pack('>I',u.reg_read(UC_ARM_REG_R0)&0xffffffff)
        def status(u): self.tx+=struct.pack('>H',u.reg_read(UC_ARM_REG_R0)&0xffff)
        def recv(u):
            ptr=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
            if len(self.rx)<n: raise NeedMore(0xf3ce|1)
            d=bytes(self.rx[:n]); del self.rx[:n]; u.mem_write(ptr,d)
        def send(u):
            ptr=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
            self.tx+=bytes(u.mem_read(ptr,n))
        stub(0xf330,pop4); stub(0xf338,echo4); stub(0xf328,status); stub(0xf3ce,recv); stub(0xf4be,send)
    def _pump(self):
        uc=self.uc
        self._hooks()
        if not self.running:
            if not self.rx: return
            self.running=True
            cmd=bytes(self.rx[:1]); del self.rx[:1]; self.tx+=cmd
            uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
            start=(0xf99a|1)&0xffffffff
        else:
            start=self.resume; self.resume=None
        try:
            uc.emu_start(start,SENT,count=2_000_000)
            self.running=False
        except NeedMore as nm:
            self.resume=nm.pc
        except Exception as e:
            self.err='FAULT %x %s'%(uc.reg_read(UC_ARM_REG_PC),e)

def setup():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I',0x0a))
    br=Bridge(uc)
    class FakeBrom:
        def __init__(self,link): self.link=link
        def echo(self,data):
            self.link.host_write(data)
            return self.link.read_exact(len(data))==data
    return uc,br,FakeBrom(br)

uc,br,fb=setup()
uc.mem_write(0x100004, bytes(range(0x40,0x40+0x2c)))
uc.mem_write(0x100030, bytes(range(0x90,0x90+0x10)))
da=t.BromDA(fb)
d1,d0=t.dump_windows(da)
t.summarize(d1)
assert d1==bytes(range(0x40,0x40+0x2c)), d1.hex()
assert d0==bytes(range(0x90,0x90+0x10)), d0.hex()
print("OK dump windows")

uc,br,fb=setup()
uc.mem_write(0x100004, b'\x00'*0x30)
da=t.BromDA(fb)
t.write_steps(da, 0xA5A55A5A, 0x42000002, True)
assert bytes(uc.mem_read(0x100004,4))==struct.pack('<I',0xA5A55A5A)
assert bytes(uc.mem_read(0x100008,4))==struct.pack('<I',0x42000002)
assert bytes(uc.mem_read(0x100020,16))==t.MAGIC
print("OK write steps")

uc,br,fb=setup()
da=t.BromDA(fb)
st,_=da.transfer(2,0x2d,4); print("off oob ->",hex(st)); assert st==0x1d1a
st,_=da.transfer(2,0x2c,0); print("len0 ->",hex(st)); assert st==0x1d1a
st,_=da.transfer(2,0x28,5); print("overflow ->",hex(st)); assert st==0x1d1c
st,_=da.transfer(0,0,17); print("win0 len17 ->",hex(st)); assert st==0x1d1b
print("OK errors")
