#!/usr/bin/env python3
"""
用还原出的 eMudhra 弱私钥中间证书签发叶子证书。

产物:
  chain.pem    叶子 + 中间 (AAA Certificate Services 交叉签名版), 供服务端下发
  leaf.key.pem 叶子私钥 (PKCS8)

有效期: 从一年前起算两年 (notBefore = now - 1y, notAfter = notBefore + 2y)
       —— 覆盖车机时钟不准 +-1 年的偏差。
"""
import datetime as dt
import json
import os
import re
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

if getattr(sys, "frozen", False):
    # 打包后 sign_leaf.exe 位于发行包根目录，certs/ 与 pki/ 是它的同级目录
    HERE = os.path.dirname(os.path.abspath(sys.executable))
    CERTS = os.path.join(HERE, "certs")
    OUT = os.path.join(HERE, "pki")
else:
    HERE = os.path.dirname(os.path.abspath(__file__))
    CERTS = os.path.abspath(os.path.join(HERE, "..", "certs"))
    OUT = os.path.abspath(os.path.join(HERE, "..", "pki"))
KEYS = os.path.join(CERTS, "keys")
INTER = os.path.join(CERTS, "inter")
os.makedirs(OUT, exist_ok=True)

# 选用的中间证书: 默认 OV TLS CA - G3C (AAA Certificate Services 交叉签名版)
# 理由: AAA Certificate Services 是 Android/Windows/Mozilla 长期内置的老根,
#       车机系统信任库命中概率最高。GUI 可通过 MG4_INTER_SLUG 环境变量切换
#       certs/impacted-intermediates.json 中列出的 16 张弱中间证书。
INTER_SLUG = os.environ.get("MG4_INTER_SLUG") or "EM_OV_TLS_CA___G3C__aaa"

# chain.pem 组成 (任意 1 张弱中间证书都按同样规则补齐, 形成双路径):
#   1) leaf                                 —— 本脚本签发, SAN 覆盖全部域名
#   2) 所选中间证书 (AAA Certificate Services 交叉签名版)
#        -> 通往 AAA Certificate Services (Comodo 老根, 老车机最常见)
#   3) 同一张中间证书的 emSign 交叉签名版 (subject 相同, issuer 不同)
#        -> 通往 emSign Root TLS CA - G3
#   4) emSign Root TLS CA - G3 (由 emSign ECC Root CA - G3 交叉签名)
#        -> 通往 emSign ECC Root CA - G3
#
# 为什么两条路径要同时下发:
#   两版 intermediate 的 subject 完全相同、issuer 不同。JSSE/Conscrypt 的路径
#   构建会回溯尝试备选分支, 两条路径都在时, 设备只要有其中一条根就能建链;
#   只发 AAA 那一条时, 没有 AAA 老根的设备会直接报 certificate unknown。
#
# 注意: 第 4 张与客户端信任锚同名, 但不是自签 (issuer 是 emSign ECC Root CA - G3),
#   不会造成路径歧义。
def _alt_chain_files():
    """返回需要追加到 chain.pem 的链证书: [(来源目录, 文件名), ...]。"""
    base = re.sub(r"__(aaa|emsign)$", "", INTER_SLUG)
    variant = INTER_SLUG[len(base):]
    alt = base + ("__emsign" if variant == "__aaa" else "__aaa")
    items = []
    if os.path.exists(os.path.join(INTER, alt + ".pem")):
        items.append(("inter", alt + ".pem"))
    items.append(("certs", "chainpart2.pem"))   # emSign Root TLS CA - G3
    return items


EXTRA_CERTS = _alt_chain_files()

_DEFAULT_DOMAINS = [
    "prod-r-platform.z-onesoft.com",
    # 通配符: 覆盖 z-onesoft.com 下所有子域 (详情域名 + 当前及今后可能出现的下载 CDN
    # 域名, 例如 prod-dp-public-es33-tos.z-onesoft.com)。避免商店每换一次下载域名就要重签。
    "*.z-onesoft.com",
    # 旧 OSS 下载域名 (个别版本/接口仍可能走 OSS), 显式保留以防万一
    "prod-dp-public-es33.oss-cn-shanghai.aliyuncs.com",
]
# GUI 可通过 MG4_LEAF_DOMAINS (逗号分隔) 覆盖 SAN 列表
_env_domains = [d.strip() for d in os.environ.get("MG4_LEAF_DOMAINS", "").split(",")
                if d.strip()]
DOMAINS = _env_domains or _DEFAULT_DOMAINS


def ensure_extra_certs():
    """
    从 chains.zip 自动提取需要的中间证书, 使本脚本自包含 (不依赖手工生成的
    chainpart*.pem 中间文件)。

    chains/ov-g3c-emudhra.we-have-a-problem.com.pem 的结构:
      part0 = 该测试站的叶子 (忽略)
      part1 = EM OV TLS CA - G3C (由 emSign Root TLS CA - G3 签发)
      part2 = emSign Root TLS CA - G3 (由 emSign ECC Root CA - G3 交叉签名)
    """
    import re
    import zipfile

    zip_path = os.path.join(CERTS, "chains.zip")
    if not os.path.exists(zip_path):
        print("[WARN] 找不到 chains.zip, 跳过追加链证书")
        return
    z = zipfile.ZipFile(zip_path)
    data = z.read("chains/ov-g3c-emudhra.we-have-a-problem.com.pem").decode()
    parts = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S)
    for i, c in enumerate(parts):
        p = os.path.join(CERTS, f"chainpart{i}.pem")
        with open(p, "w") as f:
            f.write(c.strip() + "\n")


def resolve_extra(src, name):
    """把 (来源目录, 文件名) 解析成可用路径；缺失时按 subject 在 certs/ 里兜底查找。"""
    path = os.path.join(INTER if src == "inter" else CERTS, name)
    if os.path.exists(path):
        return path
    if name == "chainpart2.pem":
        # 兜底: 在任何 pem 里找 subject CN = emSign Root TLS CA - G3 的证书
        import glob
        for cand in glob.glob(os.path.join(CERTS, "*.pem")):
            try:
                for c in x509.load_pem_x509_certificates(open(cand, "rb").read()):
                    if "emSign Root TLS CA - G3" in c.subject.rfc4514_string():
                        return cand
            except Exception:
                continue
    return None


def main():
    ensure_extra_certs()
    inter_pem = open(os.path.join(INTER, INTER_SLUG + ".pem"), "rb").read()
    inter = x509.load_pem_x509_certificate(inter_pem)
    # 16 张交叉签名中间证书共用 8 把私钥，且私钥文件统一以 __aaa 命名。
    # emSign 签发版与 AAA 交叉签名版公钥相同，所以统一映射到 __aaa 私钥。
    key_slug = re.sub(r"__emsign$", "__aaa", INTER_SLUG)
    inter_key = serialization.load_pem_private_key(
        open(os.path.join(KEYS, key_slug + ".key.pem"), "rb").read(), None
    )

    # 校验: 还原出的私钥必须匹配中间证书的公钥
    ipn = inter.public_key().public_numbers()
    kpn = inter_key.public_key().public_numbers()
    assert (ipn.x, ipn.y) == (kpn.x, kpn.y), "中间证书私钥/公钥不匹配"
    print(f"[OK] 中间证书 {inter.subject.rfc4514_string()}")
    print(f"     签发者 {inter.issuer.rfc4514_string()}")
    print(f"     私钥与公钥坐标一致 (d 已正确还原)")

    # 叶子密钥: 默认 RSA 2048 (兼容老车机 TLS 密码套件最广);
    # GUI 可用 MG4_LEAF_KEY=ec 切到 EC P-256（体积小, 但只支持 ECDHE_ECDSA 套件）
    leaf_kind = (os.environ.get("MG4_LEAF_KEY") or "rsa").strip().lower()
    if leaf_kind == "ec":
        leaf_key = ec.generate_private_key(ec.SECP256R1())
    else:
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    now = dt.datetime.now(dt.timezone.utc)
    not_before = now - dt.timedelta(days=365)          # 一年前起算
    not_after = not_before + dt.timedelta(days=730)    # 两年

    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, DOMAINS[0]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Local Car Unit Proxy"),
    ])

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(inter.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in DOMAINS]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
                       critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(inter.public_key()),
            critical=False,
        )
    )

    leaf = builder.sign(private_key=inter_key, algorithm=hashes.SHA384())

    chain_path = os.path.join(OUT, "chain.pem")
    written = [leaf]
    with open(chain_path, "wb") as f:
        f.write(leaf.public_bytes(serialization.Encoding.PEM))
        # 中间证书: 所选版本 (AAA Certificate Services 交叉签名版)
        f.write(inter.public_bytes(serialization.Encoding.PEM))
        written.append(inter)
        # 追加第二条路径: 同一中间证书的另一种交叉签名版 + emSign Root TLS CA - G3
        for src, extra in EXTRA_CERTS:
            p = resolve_extra(src, extra)
            if not p:
                print(f"[WARN] 缺少 {extra}，第二条信任路径不完整")
                continue
            for c in x509.load_pem_x509_certificates(open(p, "rb").read()):
                if any(c.public_bytes(serialization.Encoding.DER) ==
                       w.public_bytes(serialization.Encoding.DER) for w in written):
                    continue                     # 去重
                f.write(c.public_bytes(serialization.Encoding.PEM))
                written.append(c)
                print(f"[OK] 追加链证书 {extra}: {c.subject.rfc4514_string()[:56]}")

    key_path = os.path.join(OUT, "leaf.key.pem")
    with open(key_path, "wb") as f:
        f.write(leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))

    print(f"[OK] leaf cert serial={leaf.serial_number:x}")
    print(f"     SAN = {', '.join(DOMAINS)}")
    print(f"     notBefore = {not_before.isoformat()}")
    print(f"     notAfter  = {not_after.isoformat()}")
    print(f"     叶子密钥 = {leaf_key.__class__.__name__} "
          f"{getattr(leaf_key, 'key_size', '')}")
    print(f"     签名算法 = {leaf.signature_algorithm_oid._name}")
    print(f"     链长度 = {len(written)} 张")
    for i, c in enumerate(written):
        print(f"       {i}: {c.subject.rfc4514_string()[:60]}")
    print(f"     -> {chain_path}")
    print(f"     -> {key_path}")
    print("     自检: python tools/cert_check.py   (或 GUI「证书链自检」)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
