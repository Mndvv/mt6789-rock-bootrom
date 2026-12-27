import struct
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
blk=ROM[0x15d5c:0x15d5c+0x224]
base=0x102c00
print("init block -> 0x102c00 (len 0x224)")
for off in range(0,len(blk),16):
    chunk=blk[off:off+16]
    print("%#06x: %s  %s"%(base+off, chunk.hex(), ' '.join('%08x'%x for x in struct.unpack_from('<IIII',chunk.ljust(16,b'\0')))))
print("\nPointers in block (values in code range 0x0-0x20000, odd):")
for off in range(0,len(blk)-4,4):
    v=struct.unpack_from('<I',blk,off)[0]
    if 0x100<=v<0x20000 and (v&1):
        print("  @%#x = %#x"%(base+off,v))
# search literal refs to addresses within 0x102c00..0x102e24 (table pointers)
print("\nliteral refs to 0x102cc4-ish callback table / 0x102c10:")
for i in range(0,len(ROM)-4,2):
    v=struct.unpack_from('<I',ROM,i)[0]
    if 0x102c00<=v<0x102e30:
        print("  site %#x -> %#x"%(i,v))
