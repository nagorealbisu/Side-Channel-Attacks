'''
AVRCRYPTOLIB liburutegiko des.c funtzioa pythonera itzulita.
Helburua: Side-channel erasoaren intermediate balioak eskuratu.
'''

import struct

sbox = [
0xE4,0xD1,0x2F,0xB8,0x3A,0x6C,0x59,0x07,
0x0F,0x74,0xE2,0xD1,0xA6,0xCB,0x95,0x38,
0x41,0xE8,0xD6,0x2B,0xFC,0x97,0x3A,0x50,
0xFC,0x82,0x49,0x17,0x5B,0x3E,0xA0,0x6D,

0xF1,0x8E,0x6B,0x34,0x97,0x2D,0xC0,0x5A,
0x3D,0x47,0xF2,0x8E,0xC0,0x1A,0x69,0xB5,
0x0E,0x7B,0xA4,0xD1,0x58,0xC6,0x93,0x2F,
0xD8,0xA1,0x3F,0x42,0xB6,0x7C,0x05,0xE9,

0xA0,0x9E,0x63,0xF5,0x1D,0xC7,0xB4,0x28,
0xD7,0x09,0x34,0x6A,0x28,0x5E,0xCB,0xF1,
0xD6,0x49,0x8F,0x30,0xB1,0x2C,0x5A,0xE7,
0x1A,0xD0,0x69,0x87,0x4F,0xE3,0xB5,0x2C,

0x7D,0xE3,0x06,0x9A,0x12,0x85,0xBC,0x4F,
0xD8,0xB5,0x6F,0x03,0x47,0x2C,0x1A,0xE9,
0xA6,0x90,0xCB,0x7D,0xF1,0x3E,0x52,0x84,
0x3F,0x06,0xA1,0xD8,0x94,0x5B,0xC7,0x2E,

0x2C,0x41,0x7A,0xB6,0x85,0x3F,0xD0,0xE9,
0xEB,0x2C,0x47,0xD1,0x50,0xFA,0x39,0x86,
0x42,0x1B,0xAD,0x78,0xF9,0xC5,0x63,0x0E,
0xB8,0xC7,0x1E,0x2D,0x6F,0x09,0xA4,0x53,

0xC1,0xAF,0x92,0x68,0x0D,0x34,0xE7,0x5B,
0xAF,0x42,0x7C,0x95,0x61,0xDE,0x0B,0x38,
0x9E,0xF5,0x28,0xC3,0x70,0x4A,0x1D,0xB6,
0x43,0x2C,0x95,0xFA,0xBE,0x17,0x60,0x8D,

0x4B,0x2E,0xF0,0x8D,0x3C,0x97,0x5A,0x61,
0xD0,0xB7,0x49,0x1A,0xE3,0x5C,0x2F,0x86,
0x14,0xBD,0xC3,0x7E,0xAF,0x68,0x05,0x92,
0x6B,0xD8,0x14,0xA7,0x95,0x0F,0xE2,0x3C,

0xD2,0x84,0x6F,0xB1,0xA9,0x3E,0x50,0xC7,
0x1F,0xD8,0xA3,0x74,0xC5,0x6B,0x0E,0x92,
0x7B,0x41,0x9C,0xE2,0x06,0xAD,0xF3,0x58,
0x21,0xE7,0x4A,0x8D,0xFC,0x90,0x35,0x6B
]

e_permtab = [
	 4,  6,
	32,  1,  2,  3,  4,  5,
	 4,  5,  6,  7,  8,  9,
	 8,  9, 10, 11, 12, 13,
	12, 13, 14, 15, 16, 17,
	16, 17, 18, 19, 20, 21,
	20, 21, 22, 23, 24, 25,
	24, 25, 26, 27, 28, 29,
	28, 29, 30, 31, 32,  1
]

p_permtab = [
	 4,  4,
	16,  7, 20, 21,
	29, 12, 28, 17,
	 1, 15, 23, 26,
	 5, 18, 31, 10,
	 2,  8, 24, 14,
	32, 27,  3,  9,
	19, 13, 30,  6,
	22, 11,  4, 25
]

ip_permtab = [
	 8,  8,
	58, 50, 42, 34, 26, 18, 10, 2,
	60, 52, 44, 36, 28, 20, 12, 4,
	62, 54, 46, 38, 30, 22, 14, 6,
	64, 56, 48, 40, 32, 24, 16, 8,
	57, 49, 41, 33, 25, 17,  9, 1,
	59, 51, 43, 35, 27, 19, 11, 3,
	61, 53, 45, 37, 29, 21, 13, 5,
	63, 55, 47, 39, 31, 23, 15, 7
]

inv_ip_permtab = [
	 8, 8,
	40, 8, 48, 16, 56, 24, 64, 32,
	39, 7, 47, 15, 55, 23, 63, 31,
	38, 6, 46, 14, 54, 22, 62, 30,
	37, 5, 45, 13, 53, 21, 61, 29,
	36, 4, 44, 12, 52, 20, 60, 28,
	35, 3, 43, 11, 51, 19, 59, 27,
	34, 2, 42, 10, 50, 18, 58, 26,
	33, 1, 41,  9, 49, 17, 57, 25
]

pc1_permtab = [
	 8,  7,
	57, 49, 41, 33, 25, 17,  9,
	 1, 58, 50, 42, 34, 26, 18,
	10,  2, 59, 51, 43, 35, 27,
	19, 11,  3, 60, 52, 44, 36,
	63, 55, 47, 39, 31, 23, 15,
	 7, 62, 54, 46, 38, 30, 22,
	14,  6, 61, 53, 45, 37, 29,
	21, 13,  5, 28, 20, 12,  4
]

pc2_permtab = [
	 7,	 6,
	14, 17, 11, 24,  1,  5,
	 3, 28, 15,  6, 21, 10,
	23, 19, 12,  4, 26,  8,
	16,  7, 27, 20, 13,  2,
	41, 52, 31, 37, 47, 55,
	30, 40, 51, 45, 33, 48,
	44, 49, 39, 56, 34, 53,
	46, 42, 50, 36, 29, 32
]

splitin6bitword_permtab = [
	 8,  8, 
	64, 64,  1,  6,  2,  3,  4,  5, 
	64, 64,  7, 12,  8,  9, 10, 11, 
	64, 64, 13, 18, 14, 15, 16, 17, 
	64, 64, 19, 24, 20, 21, 22, 23, 
	64, 64, 25, 30, 26, 27, 28, 29, 
	64, 64, 31, 36, 32, 33, 34, 35, 
	64, 64, 37, 42, 38, 39, 40, 41, 
	64, 64, 43, 48, 44, 45, 46, 47 
]

shiftkey_permtab = [
	 7,  7,
	 2,  3,  4,  5,  6,  7,  8,  9,
	10, 11, 12, 13, 14, 15, 16, 17,
	18, 19, 20, 21, 22, 23, 24, 25, 
	26, 27, 28,  1, 
	30, 31, 32, 33, 34, 35, 36, 37, 
	38, 39, 40, 41, 42, 43, 44, 45, 
	46, 47, 48, 49, 50, 51, 52, 53, 
	54, 55, 56, 29
]

shiftkeyinv_permtab = [
	 7,  7,
	28,  1,  2,  3,  4,  5,  6,  7,
	 8,  9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23,
	24, 25, 26, 27,
	56, 29, 30, 31, 32, 33, 34, 35, 
	36, 37, 38, 39, 40, 41, 42, 43, 
	44, 45, 46, 47, 48, 49, 50, 51, 
	52, 53, 54, 55
]

ROTTABLE = 0x7EFC
ROTTABLE_INV = 0x3F7E

def uint8(x):
    return x & 0xFF

def uint32(x):
    return x & 0xFFFFFFFF

def uint64(x):
    return x & 0xFFFFFFFFFFFFFFFF

def permute(ptable, data):

    ob = ptable[1]
    pindex = 2
    out = bytearray(ob)

    for byte in range(ob):

        t = 0
        for bit in range(8):

            x = ptable[pindex] - 1
            pindex += 1

            t = uint8(t << 1)

            if data[x//8] & (0x80 >> (x % 8)):
                t |= 1

        out[byte] = uint8(t)

    return out

def changeendian32(a):

    a = uint32(a)
    a = (
        ((a & 0x000000FF) << 24) |
        ((a & 0x0000FF00) << 8)  |
        ((a & 0x00FF0000) >> 8)  |
        ((a & 0xFF000000) >> 24)
    )
    return uint32(a)

def shiftkey(key):

    k = bytearray(7)
    for i in range(7):
        k[i] = key[i]

    return permute(shiftkey_permtab, k)

def shiftkey_inv(key):

    k = bytearray(7)
    for i in range(7):
        k[i] = key[i]

    return permute(shiftkeyinv_permtab, k)

def splitin6bitwords(a):

    a = uint64(a)
    a &= 0x0000FFFFFFFFFFFF
    data = bytearray(a.to_bytes(8,'little'))

    ret = permute(splitin6bitword_permtab, data)
    return uint64(int.from_bytes(ret,'little'))

def substitute(a, sbp):

    a = uint8(a)
    x = sbp[a >> 1]

    if a & 1:
        x = x & 0x0F
    else:
        x = x >> 4

    return uint8(x)

def des_f(r, kr):
    t = 0

    r_bytes = bytearray(r.to_bytes(4,'little'))
    data_perm = permute(e_permtab, r_bytes)

    data = bytearray(8)
    for i in range(6):
        data[i] = data_perm[i]

    for i in range(6):
        data[i] ^= kr[i]

    data[6] ^= 0  

    data64 = uint64(int.from_bytes(data,'little'))
    data64 = splitin6bitwords(data64)
    data_bytes = bytearray(data64.to_bytes(8,'little'))

    '''
    print(f"\nSubkey osoa: {kr.hex()}")
    subkey_bits = int.from_bytes(kr, 'big')
    bits = f'{subkey_bits:048b}'

    for i in range(8):
        zaitia = bits[i*6:(i+1)*6]
        print(f"SBOX {i+1}: {zatia}")
    '''

    sbp_index = 0
    for i in range(8):
        sbox_input = data_bytes[i] & 0x3F   # 6 bit

        x = substitute(sbox_input, sbox[sbp_index:sbp_index+32])

        #print(f"  Output (4 bit): {format(x,'04b')} (Hex: {hex(x)})")

        t = uint32((t << 4) | x)
        sbp_index += 32

    t = changeendian32(t)
    ret = permute(p_permtab, t.to_bytes(4,'little'))

    return uint32(int.from_bytes(ret,'little'))

def des_enc(data_in, key):

    data = bytearray(permute(ip_permtab, data_in))

    k = bytearray(permute(pc1_permtab, key))

    for i in range(8):

        k = shiftkey(k)

        if ROTTABLE & (1 << ((i<<1)+0)):
            k = shiftkey(k)

        kr = permute(pc2_permtab, k)

        L = uint32(int.from_bytes(data[0:4],'little'))
        R = uint32(int.from_bytes(data[4:8],'little'))

        #if(i==0):
        #    print("Key balioa sbox-a baino lehen: ", kr.hex())

        L ^= des_f(R, kr)

        data[0:4] = L.to_bytes(4,'little')

        k = shiftkey(k)

        if ROTTABLE & (1 << ((i<<1)+1)):
            k = shiftkey(k)

        kr = permute(pc2_permtab, k)

        L = uint32(int.from_bytes(data[0:4],'little'))
        R = uint32(int.from_bytes(data[4:8],'little'))

        R ^= des_f(L, kr)

        data[4:8] = R.to_bytes(4,'little')

    L = uint32(int.from_bytes(data[0:4],'little'))
    R = uint32(int.from_bytes(data[4:8],'little'))

    R ^= L
    L ^= R
    R ^= L

    data[0:4] = L.to_bytes(4,'little')
    data[4:8] = R.to_bytes(4,'little')

    return permute(inv_ip_permtab, data)


def des_dec(data_in, key):

    data = bytearray(permute(ip_permtab, data_in))

    k = bytearray(permute(pc1_permtab, key))

    for i in range(7,-1,-1):

        kr = permute(pc2_permtab, k)

        L = uint32(int.from_bytes(data[0:4],'little'))
        R = uint32(int.from_bytes(data[4:8],'little'))

        L ^= des_f(R, kr)

        data[0:4] = L.to_bytes(4,'little')

        k = shiftkey_inv(k)

        if ROTTABLE & (1 << ((i<<1)+1)):
            k = shiftkey_inv(k)

        kr = permute(pc2_permtab, k)

        L = uint32(int.from_bytes(data[0:4],'little'))
        R = uint32(int.from_bytes(data[4:8],'little'))

        R ^= des_f(L, kr)

        data[4:8] = R.to_bytes(4,'little')

        k = shiftkey_inv(k)

        if ROTTABLE & (1 << ((i<<1)+0)):
            k = shiftkey_inv(k)

    L = uint32(int.from_bytes(data[0:4],'little'))
    R = uint32(int.from_bytes(data[4:8],'little'))

    R ^= L
    L ^= R
    R ^= L

    data[0:4] = L.to_bytes(4,'little')
    data[4:8] = R.to_bytes(4,'little')

    return permute(inv_ip_permtab, data)



######################## MAIN ########################

KEY_LENGTH = 8
plaintext = b"ABCDEFGH" # 8 byte
#key = b"01234567"
key = bytearray([0, 1, 2, 3, 4, 5, 6, 7])

ciphertext = des_enc(plaintext, key)

print("\nPLAINTEXT: ", plaintext)
print("\ndes_enc: ", des_enc(plaintext, key))
print("CIPHERTEXT: ", ciphertext)

print("\ndes_dec: ", des_dec(ciphertext, key))
print("CIPHERTEXT: ", ciphertext)


print("\n\n\n\n\n\n\n")

textin_array = [
    bytes.fromhex("a10b1a254ddb5423"),
    #bytes.fromhex("943ce0f04b13d9d8"),
    #bytes.fromhex("626a4092f3498406"),
    #bytes.fromhex("f38cf95d245cd443"),
    #bytes.fromhex("bf92bd5511f28866")
]

key = bytearray([0,1,2,3,4,5,6,7])

#key = bytearray([6, 6, 6, 6, 6, 6, 6, 6])

for pt in textin_array:

    ciphertext = des_enc(pt, key)

    print("\nPLAINTEXT:", pt.hex())
    print("CIPHERTEXT:", ciphertext.hex())

    #decrypted = des_dec(ciphertext, key)
    #print("DECRYPTED:", decrypted.hex())

key = bytes.fromhex("133457799BBCDFF1")
plaintext = bytes.fromhex("0123456789ABCDEF")
ciphertext = des_enc(plaintext, key)

print("CIPHERTEXT:", ciphertext.hex())
