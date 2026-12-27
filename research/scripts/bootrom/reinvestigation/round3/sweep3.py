import struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
SENT=0x3ff00
WATCH={0x102ddc:'SLA_PASS',0x103094:'SLA_OVR',0x102e0e:'WR_SEEN',0x102cf4:'MMM_PASS',
       0x102c70:'CHUNK5',0x102e11:'E3ST',0x102e10:'E2ST',0x102e12:'E5ST',
       0x102d24:'LD1',0x102d28:'LD2',0x102d40:'LD3',0x102dcc:'BOOTMODE'}
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    uc.mem_write(0x102d58, struct.pack('<II',0x15a28,0xa))
    uc.mem_write(0x11c10060, struct.pack('<I',0x0a))
    return uc
def stub(uc,addr,fn):
    uc.mem_write(addr,b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)
def snapshot(uc):
    out={}
    for a in WATCH:
        try: out[a]=struct.unpack_from('<I',uc.mem_read(a,4))[0]&0xffffffff
        except Exception: out[a]=None
    return out
def run_session(cmd, payload=b'', maxlen=0x100):
    """Drive the real protocol loop from 0x10250 (after init): one command."""
    uc=new_uc()
    hits=[]
    def wcb(u,access,address,size,value,user):
        for a,name in WATCH.items():
            lo=a&~3
            if lo<=address<lo+4:
                hits.append((name,u.reg_read(UC_ARM_REG_PC)))
    uc.hook_add(UC_HOOK_MEM_WRITE, wcb)
    rx=bytearray(bytes([cmd]))          # command byte first
    stage=[0]
    def h_getchar(u):                   # 0xf310: recv one byte
        if rx:
            u.reg_write(UC_ARM_REG_R0,rx.pop(0))
        else:
            u.reg_write(UC_ARM_REG_R0,0xffffffff)  # no more
    def h_echo(u): pass
    def h_status(u): pass
    stub(uc,0xf310,h_getchar); stub(uc,0xf338,h_echo); stub(uc,0xf328,h_status)
    # stub the send-status + recv-data entries so the loop can complete
    stub(uc,0xf318,lambda u: None)
    stub(uc,0xf3ce,lambda u: u.reg_write(UC_ARM_REG_R0,0))
    before=snapshot(uc)
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    err=None
    try: uc.emu_start((0x10250|1)&0xffffffff,SENT,count=2_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    after=snapshot(uc)
    changed={WATCH[a]:'%x->%x'%(before[a],after[a]) for a in WATCH if before[a]!=after[a]}
    return changed,err,hits
if __name__=='__main__':
    print('Full command sweep 0x00-0xFF through real protocol loop (fresh pre-SLA session each)')
    n=0
    for c in range(0x100):
        try:
            changed,err,hits=run_session(c)
        except Exception as e:
            print('cmd %02x: harness error %s'%(c,e)); continue
        if changed:
            n+=1
            print('cmd %02x: STATE CHANGED %s err=%s'%(c,changed,err))
    print('commands that moved security state: %d'%n)
