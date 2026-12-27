import struct, sys
sys.path.insert(0,'/tmp/pydeps')
import capstone
ROM=open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
SLOTS={0xfa00:'L1',0xfe64:'L2',0x102e8:'L3'}
sites=[]
for off in range(0,0x12000,2):
    # 16-bit LDR literal T1: 01001 Rt(3) imm8
    hw=struct.unpack_from('<H',ROM,off)[0]
    if (hw>>11)==0b01001:
        imm=(hw&0xff)*4; la=((off+4)&~3)+imm
        if la in SLOTS: sites.append((off,'ldr.w16',la))
    # 32-bit LDR literal T2: F8DF | Rt<<12 | imm12
    hw1,hw2=struct.unpack_from('<HH',ROM,off)
    if hw1==0xf8df or (hw1&0xffbf)==0xf8df and (hw2>>12)!=0xf:
        if (hw1 & 0xF7FF)==0xF8DF:
            imm=hw2&0xfff; la=((off+4)&~3)+imm
            if la in SLOTS: sites.append((off,'ldr.w32',la))
for off,kind,la in sites:
    print('--- %s loads literal at %x (0x102c70) from %x:'%(kind,la,off))
    for i in md.disasm(ROM[off-8:off+0x40],off-8):
        s=i.op_str
        if i.mnemonic=='ldr' and '[pc,' in s:
            try:
                imm=int(s.split('#')[1].rstrip(']'),0)
                la2=((i.address+4)&~3)+imm
                s+='  ; lit[%x]=%08x'%(la2,struct.unpack_from('<I',ROM,la2)[0])
            except Exception: pass
        print('%x: %-8s %s'%(i.address,i.mnemonic,s))
        if i.address>off+0x30: break
