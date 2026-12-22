exec(open('/tmp/brom_emu_test.py').read().split('# ---------- TEST 3')[0])
import struct
def dbg(addr):
    uc = new_uc()
    inp=[addr,1]
    log=[]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, inp.pop(0) if inp else 0)
    def h_nop(u): pass
    def h_status(u): log.append(('status',hex(u.reg_read(UC_ARM_REG_R0)&0xffff)))
    def h_val(u): u.reg_write(UC_ARM_REG_R0, 0x12345678)
    def h_ret1(u): u.reg_write(UC_ARM_REG_R0, 1)
    for a,h in [(0xf330,h_r0),(0xf328,h_status),(0xf320,h_val),(0xf338,h_nop),(0xf622,h_ret1),(0xf65e,h_ret1)]:
        stub(uc,a,h)
    def log_e152_end(u,address,size,user):
        log.append(('after_bl@%x'%address, 'r0=%x'%u.reg_read(UC_ARM_REG_R0)))
    for a in (0xf77a,0xf7bc,0xf746,0xf71a,0xf798):
        uc.hook_add(UC_HOOK_CODE, log_e152_end, begin=a, end=a)
    def log_call(u,address,size,user):
        log.append(('call@%x'%address, 'r0=%x r1=%x r2=%x r3=%x'%(u.reg_read(UC_ARM_REG_R0),u.reg_read(UC_ARM_REG_R1),u.reg_read(UC_ARM_REG_R2),u.reg_read(UC_ARM_REG_R3))))
    uc.hook_add(UC_HOOK_CODE, log_call, begin=0xe152, end=0xe152)
    call(uc, 0xf7de, (1,1))
    return log
for a in (0x10007000, 0x1001a080, 0x11c10000, 0x200000, 0x102ddc):
    print(hex(a), dbg(a))
