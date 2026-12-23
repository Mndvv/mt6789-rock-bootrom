import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import *

ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00

def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11200000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    return uc

def call(uc, addr, args=()):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000)
    uc.reg_write(UC_ARM_REG_LR, SENT | 1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    try:
        uc.emu_start((addr | 1) & 0xffffffff, SENT, count=5_000_000)
    except Exception as e:
        pc=uc.reg_read(UC_ARM_REG_PC); print('  EMU FAULT pc=%x lr=%x sp=%x r0=%x %s'%(pc,uc.reg_read(UC_ARM_REG_LR),uc.reg_read(UC_ARM_REG_SP),uc.reg_read(UC_ARM_REG_R0),e))
    return uc.reg_read(UC_ARM_REG_R0)

def stub(uc, addr, handler):
    uc.mem_write(addr, b'\x70\x47')  # bx lr
    def cb(u, address, size, user):
        handler(u)
    uc.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr)

# ---------- TEST 1: SET_LINE_CODING callback (0x5556) with 7 vs 11 received bytes ----------
def test_linecode(count, fifo_bytes):
    uc = new_uc()
    # USB regs: data-ready bit0 at 0x11200012, received count at 0x11200018, FIFO at 0x11200020
    uc.mem_write(0x11200012, struct.pack('<H', 1))
    uc.mem_write(0x11200018, struct.pack('<I', count))
    uc.mem_write(0x11200020, fifo_bytes.ljust(16, b'\x00'))
    # canary over the whole ctrl struct + linecode area
    uc.mem_write(0x103024, b'\xAA'*0x60)
    # stub the USB handshake only (0x4d44) that just writes regs; keep real copy code
    call(uc, 0x5556, ())
    after = bytes(uc.mem_read(0x103024, 0x60))
    changed = [0x103024+i for i,b in enumerate(after) if b != 0xAA]
    return changed, after

fifo = bytes(range(0x11, 0x11+16))
for cnt in (7, 8, 11, 6):
    ch, after = test_linecode(cnt, fifo)
    print(f"T1 linecode count={cnt:2d}: changed bytes = {[hex(x) for x in ch]}  span={hex(min(ch))+'..'+hex(max(ch)) if ch else '-'}")
    if ch: print("   data at 0x103030:", after[0xc:0xc+12].hex())

# ---------- TEST 2: 0xDA register access (0xf99a) window bounds ----------
def test_da(mode, address, length, write_bytes=b'\x00'*4):
    uc = new_uc()
    vals = [mode, address, length]
    status = []
    events = []
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, vals.pop(0) if vals else 0)
    def h_echo(u): events.append(('echo', u.reg_read(UC_ARM_REG_R0)))
    def h_status(u):
        s = u.reg_read(UC_ARM_REG_R0) & 0xffff
        status.append(s); events.append(('status', s))
    def h_sendbuf(u): events.append(('readbuf', u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
    def h_recvbuf(u): events.append(('writebuf', u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
    for a,h in [(0xf330,h_r0),(0xf338,h_echo),(0xf328,h_status),(0xf3ce,h_sendbuf),(0xf4be,h_recvbuf)]:
        stub(uc,a,h)
    # canary in SRAM window and around it
    uc.mem_write(0x100000, b'\x11'*0x100)
    uc.mem_write(0x100004, b'\x22'*0x2c)
    uc.mem_write(0x100030, b'\x33'*0x10)
    uc.mem_write(0x102dd0, b'\x44'*0x20)
    call(uc, 0xf99a, ())
    return status, events

print("\nT2 0xDA cases:")
for name, mode, addr, ln in [
    ("read window0 off=0x00 len=4 (addr 0x100030)", 0, 0x00, 4),
    ("read window0 off=0x0c len=4 (addr 0x10003c)", 0, 0x0c, 4),
    ("read window0 off=0x0e len=4 (past end)",      0, 0x0e, 4),
    ("read window0 off=0x2d80 (target 0x102db0 auth flag)", 0, 0x2d80, 4),
    ("read window1 (mode=2) off=0x28 len=4",         2, 0x28, 4),
    ("read window1 (mode=2) off=0x2a len=4 (past end)", 2, 0x2a, 4),
    ("write window1 (mode=3) off=0x28 len=4",        3, 0x28, 4),
    ("write window0 (mode=1) off=0x00 len=16",       1, 0x00, 16),
    ("write window0 (mode=1) off=0x00 len=17",       1, 0x00, 17),
]:
    st, ev = test_da(mode, addr, ln)
    print(f"   {name:52s} -> status={[hex(s) for s in st]}")

# ---------- TEST 3: SEND_DA (0xD7) pre-auth rejection ----------
def test_sendda(sla_passed):
    uc = new_uc()
    inp = [0x200000, 0x100, 0x100]   # addr, size, siglen
    st = []; ev = []
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, inp.pop(0) if inp else 0)
    def h_echo(u): pass
    def h_status(u):
        s = u.reg_read(UC_ARM_REG_R0) & 0xffff; st.append(s); ev.append(('status',s))
    def mkret(val, label):
        def g(uu):
            uu.reg_write(UC_ARM_REG_R0, val); ev.append((label,))
        return g
    def h_recv(u): ev.append(('recv_da', hex(u.reg_read(UC_ARM_REG_R0)), u.reg_read(UC_ARM_REG_R1)))
    stub(uc, 0xf330, h_r0); stub(uc, 0xf338, h_echo); stub(uc, 0xf328, h_status)
    stub(uc, 0xf3ce, h_recv)
    for a,v in [(0x5b54,1),(0xfbe6,0),(0xf6d6,0),(0x11cc8,0x12345678),(0x55c,0),(0x5b7a,1),(0x69c8,0),(0xfc30,0),(0x1287c,0)]:
        stub(uc, a, mkret(v, hex(a)))
    uc.mem_write(0x102ddc, bytes([1 if sla_passed else 0]))
    call(uc, 0xfc64, ())
    return st, ev
print("\nT3 SEND_DA (0xD7) with SLA enabled (cfg bit1) :")
for sp in (False, True):
    st, ev = test_sendda(sp)
    print(f"   sla_flag(0x102ddc)={int(sp)} -> statuses={[hex(x) for x in st]}  recv_da_called={[e for e in ev if e[0]=='recv_da']}")

# ---------- TEST 4: WRITE32 (0xD4) gate with mem-auth-required ----------
def test_write32(addr, count):
    uc = new_uc()
    # boot-time init done by 0xe1d4: zone table pointer/count
    uc.mem_write(0x102d58, struct.pack('<II', 0x15a28, 0xa))
    inp = [addr, count]
    st = []; ev = []
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, inp.pop(0) if inp else 0)
    def h_status(u):
        s = u.reg_read(UC_ARM_REG_R0) & 0xffff; st.append(s); ev.append(('status',s))
    def h_nop(u): pass
    def h_ret1(u): u.reg_write(UC_ARM_REG_R0, 1)
    def h_val(u): u.reg_write(UC_ARM_REG_R0, 0x12345678)
    stub(uc, 0xf330, h_r0); stub(uc, 0xf328, h_status); stub(uc, 0xf320, h_val); stub(uc, 0xf338, h_nop)
    # simulate "security requires auth" for mem read/write (target cfg bits 0x40/0x80 = 1 in capture: 0xE7)
    stub(uc, 0xf622, h_ret1); stub(uc, 0xf65e, h_ret1)
    call(uc, 0xf7de, (1, 1))   # write32, echo on
    try:
        val = struct.unpack('<I', bytes(uc.mem_read(addr,4)))[0]
    except Exception:
        val = None
    return st, val
print("\nT4 WRITE32 (0xD4) with mem-write auth required:")
for name, addr, cnt in [
    ("BROM SRAM var 0x102ddc (SLA flag)", 0x102ddc, 1),
    ("BROM code/ROM 0x0000f99a", 0x0f99a, 1),
    ("BROM SRAM buffer 0x100a00", 0x100a00, 1),
    ("eFuse block 0x11c10000", 0x11c10000, 1),
    ("RGU/WDT 0x10007000", 0x10007000, 1),
    ("0x1001a080", 0x1001a080, 1),
    ("DRAM 0x200000", 0x200000, 1),
]:
    st, val = test_write32(addr,cnt)
    print(f"   {name:38s} -> status={[hex(x) for x in st]} mem_after={hex(val) if val is not None else 'n/a'}")
