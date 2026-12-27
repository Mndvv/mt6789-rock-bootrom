import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_ALL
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

def call(uc, addr, args=(), count=20_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000)
    uc.reg_write(UC_ARM_REG_LR, SENT | 1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try:
        uc.emu_start((addr | 1) & 0xffffffff, SENT, count=count)
    except Exception as e:
        err = 'FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err

def stub(uc, addr, handler):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: handler(u), begin=addr, end=addr)

# ---------- T5: 0xE5 handler (0x100ae): length gate (0x6f7e) vs buffer 0x102200..0x102640 ----------
def test_e5_count(count, payload=b''):
    uc = new_uc()
    st=[]; ev=[]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, count)
    def h_echo(u): pass
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0) & 0xffff)
    def h_recv(u):
        ev.append(('recv', hex(u.reg_read(UC_ARM_REG_R0)), u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2)))
        # emulate USB filling: copy at most 0x440 bytes
        a=u.reg_read(UC_ARM_REG_R0); n=min(u.reg_read(UC_ARM_REG_R1), 0x440)
        u.mem_write(a, payload[:n].ljust(n, b'\x00'))
    def h_wipe(u): ev.append(('wipe', hex(u.reg_read(UC_ARM_REG_R0)), hex(u.reg_read(UC_ARM_REG_R1)), u.reg_read(UC_ARM_REG_R2)))
    def h_hex(u): pass
    def h_ret(arg):
        return lambda u: u.reg_write(UC_ARM_REG_R0, arg)
    stub(uc, 0xf330, h_r0); stub(uc, 0xf338, h_echo); stub(uc, 0xf328, h_status)
    stub(uc, 0xf3ce, h_recv); stub(uc, 0x1287c, h_wipe); stub(uc, 0xee90, h_hex)
    stub(uc, 0x7186, h_ret(0x705a))   # parser stub: isolate handler logic
    uc.mem_write(0x102e0e, b'\x00'*8)
    r,err = call(uc, 0x100ae, ())
    return st, ev, err

print("T5 0xE5 handler receive bound (buf 0x102200, end 0x102640, capacity 0x440):")
for n in (0, 1, 0x43f, 0x440, 0x441, 0x1000, 0xffffffff):
    st, ev, err = test_e5_count(n, b'A'*min(n,0x500) if n<0x10000 else b'')
    print(f"  count={n:#x}: status={[hex(x) for x in st]} recv={ev[:1]} wipe={[e for e in ev if e[0]=='wipe']} err={err}")

# ---------- T6: 0x7186 parser (0x10534 scanner): does it trust buf[+0x28] total size beyond received bytes? ----------
def hdr(name=b'FILE_INFO', total=0x40):
    b = bytearray(0x40)
    b[0:4] = b'MMM\x00'
    struct.pack_into('<H', b, 4, 0x40)
    struct.pack_into('<H', b, 6, 0)
    b[8:8+len(name)] = name
    struct.pack_into('<I', b, 0x20, total)
    struct.pack_into('<I', b, 0x24, 0)
    struct.pack_into('<I', b, 0x28, total)
    struct.pack_into('<I', b, 0x2c, 0)
    struct.pack_into('<I', b, 0x30, 0)
    struct.pack_into('<H', b, 0x18, 10)
    b[0x1b] = 2
    return bytes(b)

def test_scanner(buf, recv_len):
    # call 0x10534(buf, 0, 0, &out, 0) -> scan for TLV segments of type 0
    uc = new_uc()
    uc.mem_write(0x102200, buf)
    OUT = 0x60010000
    # canary after buffer end 0x102640
    uc.mem_write(0x102640, b'\xcc'*0x40)
    reads = []
    def on_read(u, access, address, size, value, user):
        if address >= 0x102640: reads.append((address, size))
    uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=0x102640, end=0x10ffff)
    # arg4 (sb) is on stack at sp+0x20 in 0x10534 -> place at 0x6007fff8? emulate by writing before call:
    # 0x10534 prologue push {r4..lr} (8 regs=32b) then reads [sp,#0x20]. sp=0x60080000 -> after push sp=0x6007ffe0, [sp+0x20]=0x60080000
    # we cannot poke before push easily; use 0x60080000 word = 0 (counter)
    uc.mem_write(0x60080000, struct.pack('<I', 0))
    r, err = call(uc, 0x10534, (0x102200, 0, 0, OUT), count=50_000_000)
    return r, err, reads[:8], len(reads)

print("\nT6 0x10534 TLV scanner — declared total size vs bytes actually received (0x440 max):")
cases = [
    ("declared=0x440, buffer all 0x45 ('EEEE' at 0x102200?)", None),
]
# Case A: 0x440 bytes received, all 0x45 -> full buffer scanned, should stop at 'EEEE' immediately
bufA = b'\x45'*0x440
print("  A all-'E' 0x440:", test_scanner(bufA, 0x440)[:2])
# Case B: valid 0x40 hdr with total=0x440, then EEEE at 0x440-end of received => scan stops in buffer
b = bytearray(0x440); b[:0x40] = hdr(total=0x440); struct.pack_into('<I', b, 0x40, 0x45454545)
print("  B valid hdr total=0x440 + EEEE:", test_scanner(bytes(b), 0x440)[:2])
# Case C: valid hdr with total=0x100000 (max allowed by 0x105e0), received only 0x40 bytes => reads past 0x102640?
c = bytearray(64); c[:0x40] = hdr(total=0x100000)
r, err, reads, n = test_scanner(bytes(c), 0x40)
print("  C valid hdr total=0x100000, 0x40 bytes received:", hex(r) if r is not None else r, err, "oob_reads=", n, reads[:4])
# Case D: segment chain that walks over SRAM and lands on 'EEEE' beyond buffer
d = bytearray(0x440); d[:0x40] = hdr(total=0x40000)
struct.pack_into('<I', d, 0x00, 0x45454545)  # (unused)
print("  D total=0x40000:", test_scanner(bytes(d), 0x440)[:2])

# ---------- T7: force scanner (type=3 search) to step past 0x440-byte buffer ----------
def seg(typ, length, payload=b''):
    b = bytearray(max(8, length))
    b[0:4] = b'MMM\x00'
    struct.pack_into('<H', b, 4, length)
    struct.pack_into('<H', b, 6, typ)
    b[8:8+len(payload)] = payload
    return bytes(b)

def test_scan3(buf):
    uc = new_uc()
    uc.mem_write(0x102200, buf)
    uc.mem_write(0x102640, b'\x00'*0x400)
    reads = []
    def on_read(u, access, address, size, value, user):
        reads.append((hex(address), size))
    uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=0x102640, end=0x10ffff)
    OUT = 0x60010000
    # 0x10534(buf, 0, 3, &out, 0): r8=3 (type), sb=0 (index). Need arg5 on stack at [sp+0x20]=0x60080000 -> 0
    uc.mem_write(0x60080000, struct.pack('<I', 0))
    # call with r1=0, r2=3, r3=OUT
    r, err = call(uc, 0x10534, (0x102200, 0, 3, OUT), count=50_000_000)
    return r, err, len(reads), reads[:6]

buf = bytearray(0x440)
buf[:0x40] = hdr(total=0x440)
buf[0x40:0x48] = seg(9, 0x400, b'')[:0x48-0x40]
r, err, n, reads = test_scan3(bytes(buf))
print("\nT7 scanner(type=3) with 'skip' segment len=0x400 at 0x40 (received 0x440):",
      "ret=%s err=%s oob_reads=%d first=%s" % (hex(r) if r is not None else r, err, n, reads))

# same but len jumps to 0x420 -> read at buf+0x440 (0x102640) then fail
buf2 = bytearray(0x440)
buf2[:0x40] = hdr(total=0x440)
buf2[0x40:0x48] = seg(9, 0x400, b'')
r, err, n, reads = test_scan3(bytes(buf2))
print("T7b identical buffer:", hex(r) if r is not None else r, err, n, reads)

# was 0xE5 gated on SLA in the dispatch table? find handler table entry 0x100af / 0x100ae
import re
for i in range(0, len(ROM)-4, 4):
    v = struct.unpack_from('<I', ROM, i)[0]
    if v in (0x100ae, 0x100af, 0xfc64, 0xfc65, 0xfdee, 0xfdef):
        print("table entry at %#x -> %#x" % (i, v))

# T8: declared total (0x100000) larger than received bytes (0x440) -> does scanner read past buffer?
buf3 = bytearray(0x440)
buf3[:0x40] = hdr(total=0x100000)
buf3[0x40:0x48] = seg(9, 0x400, b'')
r, err, n, reads = test_scan3(bytes(buf3))
print("\nT8 scanner(type=3), hdr total=0x100000 (attacker field), received 0x440, seg jump to 0x440:")
print("   ret=%s err=%s oob_reads=%d first=%s" % (hex(r) if r is not None else r, err, n, reads))
