import random


def is_prime(n, k=5):
    #判断n是否为素数
    if n <= 1:
        return False
    elif n <= 3:
        return True
    elif n % 2 == 0:
        return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(k):
        a = random.randint(2, min(n - 2, 1 << 20))
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for __ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_random_prime(bit_length):
    #生成指定比特长度的随机素数
    if bit_length < 2:
        raise ValueError("素数位数至少为2")

    while True:
        lower = 1 << (bit_length - 1)
        upper = (1 << bit_length) - 1
        p = random.randint(lower, upper)
        if p % 2 == 0:
            p += 1
            if p > upper:
                continue
        if is_prime(p):
            return p


def extended_gcd(a, b):
    #扩展欧几里得算法，用于计算乘法逆元
    if a == 0:
        return (b, 0, 1)
    else:
        g, y, x = extended_gcd(b % a, a)
        return (g, x - (b // a) * y, y)


def invmod(e, et):
    #计算e在模et下的乘法逆元d
    g, x, y = extended_gcd(e, et)
    if g != 1:
        raise Exception('乘法逆元不存在')
    else:
        return x % et


def rsa_keygen(bit_length=16, e=3):
    #RSA密钥生成：生成指定比特长度的素数p、q，返回公钥、私钥及素数p、q
    while True:
        p = generate_random_prime(bit_length)
        q = generate_random_prime(bit_length)
        if p == q:
            continue
        n = p * q
        et = (p - 1) * (q - 1)
        try:
            d=invmod(e, et)
            break
        except Exception as ex:
            print(f"生成的素数p={p}, q={q}使e={e} 与 et=(p-1)*(q-1)={et} 不互质,乘法逆元不存在，重新生成p和q")
            continue

    public_key = (e, n)
    private_key = (d, n)
    return public_key, private_key, p, q


def rsa_encrypt(m, public_key):
    #RSA加密：输入明文数字m和公钥(e, n)，返回密文c
    e, n = public_key
    if m < 0 or m >= n:
        raise ValueError(f"明文必须满足 0 ≤ m < n（当前n={n}，m={m}）")
    return pow(m, e, n)


def rsa_decrypt(c, private_key):
    #RSA解密：输入密文c和私钥(d, n)，返回明文数字m
    d, n = private_key
    return pow(c, d, n)


def char_to_num(c):
    #单个英文字符转ASCII码
    if not isinstance(c, str) or len(c) != 1:
        raise ValueError("仅支持单个字符")
    return ord(c)


def num_to_char(num):
    #ASCII码（数字）转单个字符
    if not isinstance(num, int) or not (0 <= num <= 127):
        raise ValueError(f"数字{num}不是标准ASCII码")
    return chr(num)


def str_to_num(s):
    #字符串转数字（拼接每个字符的3位ASCII码）
    if not isinstance(s, str):
        raise ValueError("输入必须是字符串")
    ascii_str = ''.join(f"{ord(c):03d}" for c in s)
    return int(ascii_str)


def num_to_str(num):
    #数字转字符串（拆分3位ASCII码）
    if not isinstance(num, int) or num < 0:
        raise ValueError("仅支持非负整数")
    num_str = str(num).zfill((len(str(num)) + 2) // 3 * 3)
    chars = [chr(int(num_str[i:i + 3])) for i in range(0, len(num_str), 3)]
    return ''.join(chars)



def rsa_encrypt_char(c, public_key):
    #加密单个字符
    m = char_to_num(c)
    return rsa_encrypt(m, public_key)


def rsa_decrypt_char(c, private_key):
    #解密单个字符
    m = rsa_decrypt(c, private_key)
    return num_to_char(m)


def rsa_encrypt_string(s, public_key):
    #加密任意长度字符串（分块加密）
    e, n = public_key

    # 计算最大块大小
    max_num = n - 1
    max_str_len = len(str(max_num))
    chunk_size = max_str_len // 3

    if chunk_size == 0:
        raise ValueError("密钥长度过小，无法加密任何字符")

    print(f"\n检测到n={n}，最大可加密数字为{max_num}")
    print(f"每个明文块最多可包含 {chunk_size} 个字符 (因为 {chunk_size} * 3 = {chunk_size * 3} 位数字)")

    # 分割字符串
    chunks = [s[i:i + chunk_size] for i in range(0, len(s), chunk_size)]

    # 逐块加密
    encrypted_chunks = []
    for i, chunk in enumerate(chunks):
        print(f"  正在加密块 {i + 1}/{len(chunks)}: '{chunk}'")
        m = str_to_num(chunk)
        c = rsa_encrypt(m, public_key)
        encrypted_chunks.append(c)

    # 返回密文块列表
    return encrypted_chunks


def rsa_decrypt_string(encrypted_chunks, private_key):
    #解密字符串（分块解密）
    decrypted_chunks = []

    for i, c in enumerate(encrypted_chunks):
        print(f"  正在解密块 {i + 1}/{len(encrypted_chunks)}: {c}")
        m = rsa_decrypt(c, private_key)
        chunk = num_to_str(m)
        decrypted_chunks.append(chunk)

    # 拼接所有解密后的块
    return ''.join(decrypted_chunks)



if __name__ == "__main__":
    bit_length = 16
    print(f"生成{bit_length}位随机素数p和q...")
    pub_key, priv_key, p, q = rsa_keygen(bit_length)

    print(f"\n随机素数p: {p}")
    print(f"随机素数q: {q}")
    print(f"n = p*q: {pub_key[1]}")
    print(f"公钥(e, n): {pub_key}")
    print(f"私钥(d, n): {priv_key}")

    # 测试单个字符加密解密
    print("\n" + "=" * 50)
    print("单个字符加解密")
    test_chars = ['A', 'z', 'M', 'b', 'Y']
    for c in test_chars:
        try:
            c_encrypted = rsa_encrypt_char(c, pub_key)
            c_decrypted = rsa_decrypt_char(c_encrypted, priv_key)
            print(f"明文字符: '{c}' → 密文: {c_encrypted} → 解密后字符: '{c_decrypted}'")
        except ValueError as e:
            print(f"处理字符'{c}'时出错: {e}")

    #测试长字符串加密解密
    print("\n" + "=" * 50)
    print("长字符串加解密")
    test_strings = ["Hello", "Python", "RSA is cool!", "1234567890abcdefghijklmnopqrstuvwxyz"]
    for s in test_strings:
        try:
            print(f"\n加密明文字符串: '{s}'")
            s_encrypted = rsa_encrypt_string(s, pub_key)
            print(f"加密后密文块: {s_encrypted}")

            print(f"解密密文块: {s_encrypted}")
            s_decrypted = rsa_decrypt_string(s_encrypted, priv_key)
            print(f"解密后字符串: '{s_decrypted}'")

            assert s == s_decrypted, "字符串解密结果不一致！"
            print("success")
        except ValueError as e:
            print(f"处理字符串'{s}'时出错: {e}")