#2026.06.11
#解密铁塔返回数据；

from Crypto.Cipher import AES
import binascii

# 根密钥
key = b'ZGtt1234ZNS12345'

# 你最新提供的完整数据包
hex_packet = "fafb0100324ff34270df35d961a9a7fd8ce6099207bcc8def053de5e33cba41a3c5177f9ce7424da787bae6b92827c991bfef13018e5"

# 转为字节
raw = binascii.unhexlify(hex_packet)

# 提取 L 和 V
L = (raw[3] << 8) | raw[4]           # 第3,4字节
encryptedV = raw[5:5 + L - 2]        # V 部分（加密数据）

# AES-128-ECB 解密
cipher = AES.new(key, AES.MODE_ECB)
plain_padded = cipher.decrypt(encryptedV)

# 去除 PKCS7 填充
pad_len = plain_padded[-1]
plain = plain_padded[:-pad_len]

# 输出结果
print("解密成功！")
print("明文长度: {} 字节".format(len(plain)))
print("明文 hex:", binascii.hexlify(plain).decode())
print("原始字节:", list(plain))

# 可选：按之前协议解析（锁识别号16字节 + 厂家编号4字节 + 硬件版本2字节 + 软件版本2字节 + 加密方式2字节）
if len(plain) >= 26:
    lock_id = plain[0:16].hex()
    vendor = plain[16:20].hex()
    hw = plain[20:22].hex()
    sw = plain[22:24].hex()
    enc = plain[24:26].hex()
    print("\n===== 解析结果 =====")
    print("锁识别号:", lock_id)
    print("厂家编号:", vendor)
    print("硬件版本:", hw)
    print("软件版本:", sw)
    print("加密方式:", enc)
    if len(plain) > 26:
        print("额外数据:", plain[26:].hex())