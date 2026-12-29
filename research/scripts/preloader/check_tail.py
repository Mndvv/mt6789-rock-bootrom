#!/usr/bin/env python3
PRE = open('research/inputs/preloader_rock.production.bin', 'rb').read()
tail = PRE[0x5d05c:]

# Entry1 starts at tail+4 (after type=0x00000002)
print('Entry1 at tail+4:')
print(f'  type: {int.from_bytes(tail[0:4], "little"):#x}')
print(f'  magic: {int.from_bytes(tail[4:8], "little"):#x}')
print(f'  size: {int.from_bytes(tail[8:12], "little"):#x}')
print(f'  marker: {tail[12:16].hex()}')
print(f'  key1 at tail+4+0x10 = tail+0x14:')
print(f'    {tail[0x14:0x14+0x20].hex(" ")}')
print()

# Entry2 at tail+0x530
print('Entry2 at tail+0x530:')
print(f'  magic: {int.from_bytes(tail[0x530:0x534], "little"):#x}')
print(f'  size: {int.from_bytes(tail[0x538:0x53c], "little"):#x}')
print(f'  marker: {tail[0x53c:0x540].hex()}')
print()

# Main hash at tail+0x54c
print(f'Main hash at tail+0x54c: {tail[0x54c:0x54c+0x20].hex(" ")}')
