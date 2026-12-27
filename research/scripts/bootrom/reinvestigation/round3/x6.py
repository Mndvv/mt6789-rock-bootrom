import struct, sys
sys.path.insert(0,'/tmp/pydeps')
import capstone
ROM=open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
SLOTS={0x5ed8:'P1',0x67c0:'P2',0xe678:'P3',0xeb44:'P4'}
for off in range(0,0x12000,2):
    hw=struct.unpack_from('<H',ROM,off)[0]
    hit=None
    if (hw>>11)==0b01001:
        imm=(hw&0xff)*4; la=((off+4)&~3)+imm
        if la in SLOTS: hit=la
    else:
        hw1,hw2=struct.unpack_from('<HH',ROM,off)
        if (hw1 & 0xF7FF)==0xF8DF:
            imm=hw2&0xfff; la=((off+4)&~3)+imm
            if la in SLOTS: hit=la
    if hit:
        print('=== %s: code at %x loads 0x103080 (pool %x)'%(SLOTS[hit],off,hit))
        for i in md.disasm(ROM[off:off+0x60],off):
            s=i.op_str
            if i.mnemonic=='ldr' and '[pc,' in s:
                try:
                    imm=int(s.split('#')[1].rstrip(']'),0)
                    la2=((i.address+4)&~3)+imm
                    s+='  ; =%08x'%struct.unpack_from('<I',ROM,la2)[0]
                except Exception: pass
            print('%x: %-8s %s'%(i.address,i.mnemonic,s))
            if i.mnemonic in ('bx','pop') and i.address>off+8: break
