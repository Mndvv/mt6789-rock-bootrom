import struct, sys
d=open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
def callers(targets):
    res={t:[] for t in targets}
    for a in range(0,len(d)-4,2):
        h1,h2=struct.unpack_from('<HH',d,a)
        if (h1&0xF800)==0xF000 and (h2&0xD000)==0xD000:
            S=(h1>>10)&1; i10=h1&0x3FF; J1=(h2>>13)&1; J2=(h2>>11)&1; i11=h2&0x7FF
            I1=(~(J1^S))&1; I2=(~(J2^S))&1
            off=(S<<24)|(I1<<23)|(I2<<22)|(i10<<12)|(i11<<1)
            if off&0x1000000: off-=0x2000000
            tgt=(a+4+off)&0xFFFFFFFF
            if tgt in res: res[tgt].append(a)
    return res
if __name__=='__main__':
    ts=[int(x,16) for x in sys.argv[1:]]
    r=callers(ts)
    for t in ts: print('%x <- '%t, ' '.join('%x'%x for x in r[t]))
