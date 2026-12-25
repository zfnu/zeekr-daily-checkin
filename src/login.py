#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""极氪 Token 获取工具：手机号 + 短信验证码登录（不用抓包）

原理：走极氪微信小程序身份（toc_mini_zeekrlife）的登录链路：
  1. GET  /zeekrlife-app-user/v1/user/pub/secretConfig   取 RSA-1024 公钥
  2. POST /zeekrlife-app-user/v1/user/pub/sms/authCode   手机号 RSA 加密后发短信，返回 paramId
  3. POST /zeekrlife-app-user/v1/user/pub/login/mobile   明文手机号 + 验证码 → jwtToken（约 1 年）

登录得到的 Token 是「小程序」平台签发的；checkin.py 会按 JWT 里的
accountLoginInfoDTO.platform 自动切换成小程序请求头（mp-val 要求身份与 Token 同源）。

用法（在仓库根目录执行）：
    python src/login.py                    # 交互式：填手机号 → 收短信 → 填验证码 → 打印 Token
    python src/login.py --phone 13800138000
    python src/login.py --out token.txt    # 顺便把 Token 写入文件（注意保密，别提交到 Git）

拿到 Token 后：GitHub 仓库 → Settings → Secrets and variables → Actions →
更新 ZEEKR_TOKEN，整行粘贴（含 Bearer 前缀；脚本会自动清洗换行/空白）。

实现思路参考 MIT 协议开源项目 yixunwl/zeekr-checkin-panel 的 zeekr/auth.py 与 zeekr/rsa.py。
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import random
import re
import secrets
import sys
import time
import urllib.error
import urllib.request

import checkin  # 同目录：复用签名常量、小程序 UA 与 Token 解析

BASE_URL = checkin.BASE_URL
SMS_PATH = "/zeekrlife-app-user/v1/user/pub/sms/authCode"
LOGIN_PATH = "/zeekrlife-app-user/v1/user/pub/login/mobile"
KEY_PATH = "/zeekrlife-app-user/v1/user/pub/secretConfig"
INFO_PATH = "/zeekrlife-app-user/v1/user/info/query"

SUCCESS = "000000"
BUSINESS_TYPE = "830004"
CHANNEL = 1  # 小程序通道；填 2（App 通道）会被判未授权

# secretConfig 拿不到时的兜底公钥（2026-12 抓取；公钥轮换后会自动重新拉取）
FALLBACK_PUBKEY = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCMYI4F5KAyEvRWo2DXsjKmSQ6a93bMsaXrxjpWlqoM"
    "49aADDaorEEv26R9JLExfJb9tCYsqRqgRFqBVUcuo2eEVmkHX3fyGWYrXNWv3nBudKhELlCQVWE2igIF0t"
    "4mSs4wdZevSDmRosQ1YFOLdsjjnuBi7MfGzYkWdwKMSLIYTwIDAQAB"
)

CODE_HINTS = {
    "300036": "手机号格式不支持，请填 11 位大陆手机号",
    "300038": "手机号加密失败：极氪公钥可能已轮换，请重试（会自动重新获取公钥）",
    "000007": "刚刚已经发过了，请 60 秒后再试",
    "700001": "验证码不对或已过期",
    "700002": "验证码不对或已过期",
    "000005": "参数不完整，请重填手机号与验证码",
}

_key_cache = {"value": "", "at": 0}


# ---------------------------------------------------------------------------
# RSA-1024 公钥加密（PKCS#1 v1.5，纯标准库，仅需「公钥 + 加密」）
# 参照 yixunwl/zeekr-checkin-panel 的 zeekr/rsa.py (MIT)
# ---------------------------------------------------------------------------

def _tlv(data, i=0):
    """读一个 TLV，返回 (tag, value, next_index)。"""
    tag = data[i]
    i += 1
    length = data[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + length], i + length


def parse_public_key(b64):
    """从 base64(DER) 解析出 RSA 公钥 (n, e)。"""
    der = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    _, seq, _ = _tlv(der, 0)                 # 外层 SEQUENCE
    _, _alg, i = _tlv(seq, 0)                # AlgorithmIdentifier
    _, bits, _ = _tlv(seq, i)                # BIT STRING
    bits = bits[1:]                          # 去掉首字节 unused-bits 计数
    _, rsa_seq, _ = _tlv(bits, 0)            # RSAPublicKey SEQUENCE
    _, n_raw, j = _tlv(rsa_seq, 0)           # INTEGER n
    _, e_raw, _ = _tlv(rsa_seq, j)           # INTEGER e
    return int.from_bytes(n_raw, "big"), int.from_bytes(e_raw, "big")


def encrypt(plaintext, n, e):
    """RSA/ECB/PKCS1Padding 加密。"""
    k = (n.bit_length() + 7) // 8
    if len(plaintext) > k - 11:
        raise ValueError("明文过长")
    ps = bytes(secrets.randbelow(255) + 1 for _ in range(k - len(plaintext) - 3))
    block = b"\x00\x02" + ps + b"\x00" + plaintext
    return pow(int.from_bytes(block, "big"), e, n).to_bytes(k, "big")


def encrypt_b64(text, pub_b64):
    """加密后返回 base64 字符串（与小程序发码接口 body 里的 mobile 字段一致）。"""
    n, e = parse_public_key(pub_b64)
    return base64.b64encode(encrypt(text.encode("utf-8"), n, e)).decode()


# ---------------------------------------------------------------------------
# 小程序身份请求头与 HTTP
# ---------------------------------------------------------------------------

def new_device_id():
    """小程序端的 device_id 是 20 位数字。"""
    return str(random.randrange(10 ** 19, 10 ** 20))


def mini_headers(device_id, token=""):
    """小程序身份请求头（与参照实现 auth.py 一致）。"""
    ts = str(int(time.time() * 1000))
    nonce = "".join(random.choice(checkin.MINI_NONCE_CHARS) for _ in range(15))
    sign = hashlib.sha1(
        "".join(sorted([checkin.H5_SIGN_SECRET, nonce, ts])).encode("utf-8")
    ).hexdigest()
    return {
        "AppId": checkin.MINI_APP_ID,
        "app_code": "toc_mini_zeekrlife",
        "app_type": "mini",
        "platform": "MINI",
        "WorkspaceId": "prod",
        "Version": "2",
        "x_ca_key": checkin.H5_SIGN_KEY,
        "x_ca_nonce": nonce,
        "x_ca_timestamp": ts,
        "x_ca_sign": sign,
        "riskTimeStamp": ts,
        "riskVersion": "1",
        "device_id": device_id,
        "Content-Type": "application/json;charset=UTF-8",
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Origin": "https://servicewechat.com",
        "Referer": "https://servicewechat.com/wxffa33630a050f2e1/648/page-frame.html",
        "User-Agent": checkin.MINI_UA,
        "Authorization": token,
    }


def _request(method, path, device_id, payload=None, token="", timeout=15):
    """发请求并返回解析后的 dict；失败也返回 dict（不抛异常）。"""
    url = BASE_URL + path
    body = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=mini_headers(device_id, token), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            text = e.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        if not text:
            return {"code": "HTTP_%s" % e.code, "msg": str(e.reason)}
    except Exception as e:  # noqa: BLE001
        return {"code": "ERROR", "msg": str(e)}
    try:
        data = json.loads(text) if text else {}
    except Exception:  # noqa: BLE001
        return {"code": "BAD_JSON", "msg": text[:200]}
    return data if isinstance(data, dict) else {"code": "BAD_JSON", "msg": str(data)[:200]}


def _hint(data):
    code = str((data or {}).get("code") or "")
    return CODE_HINTS.get(code) or (data or {}).get("msg") or ("请求失败（%s）" % code)


def public_key(force=False):
    """取加密公钥（缓存 6 小时；拿不到就用兜底值）。"""
    now = time.time()
    if not force and _key_cache["value"] and now - _key_cache["at"] < 6 * 3600:
        return _key_cache["value"]
    try:
        data = _request("GET", KEY_PATH, new_device_id())
        dto = data.get("data") if isinstance(data, dict) else {}
        key = str((dto if isinstance(dto, dict) else {}).get("publicKey") or "").strip()
        if key.startswith("MIGf"):
            _key_cache.update({"value": key, "at": now})
            return key
    except Exception:  # noqa: BLE001
        pass
    return _key_cache["value"] or FALLBACK_PUBKEY


def normalize_phone(raw):
    """返回 (手机号, 区域码)。支持 13800138000 / +8613800138000 / 138 0013 8000。"""
    s = str(raw or "")
    for ch in (" ", "-", "(", ")", "\t"):
        s = s.replace(ch, "")
    region = "+86"
    if s.startswith("+"):
        digits = s[1:]
        region = "+" + digits[:2]
        if digits.startswith("86"):
            digits = digits[2:]
        s = digits
    elif s.startswith("86") and len(s) == 13:
        s = s[2:]
    return s, region


# ---------------------------------------------------------------------------
# 登录三步
# ---------------------------------------------------------------------------

def send_sms(phone, region="+86", device_id=None):
    """发送短信验证码（手机号 RSA 加密后 POST）。返回 dict：{ok, msg, code, device_id, param_id}。"""
    device_id = device_id or new_device_id()
    try:
        enc = encrypt_b64(phone, public_key())
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "msg": "手机号加密失败：%s" % e}
    data = _request("POST", SMS_PATH, device_id, payload={"mobile": enc})
    if str(data.get("code")) == "300038":
        # 公钥可能轮换：强制刷新后重试一次
        try:
            enc = encrypt_b64(phone, public_key(force=True))
            data = _request("POST", SMS_PATH, device_id, payload={"mobile": enc})
        except Exception:  # noqa: BLE001
            pass
    ok = str(data.get("code")) == SUCCESS
    dto = data.get("data") if isinstance(data.get("data"), dict) else {}
    param_id = str(dto.get("paramId") or dto.get("param_id") or dto.get("id") or "")
    return {
        "ok": ok,
        "msg": "验证码已发送，请查收短信" if ok else _hint(data),
        "code": str(data.get("code") or ""),
        "device_id": device_id,
        "param_id": param_id,
    }


def login(phone, sms_code, device_id=None, region="+86", param_id="", business_type=BUSINESS_TYPE):
    """用验证码换 JWT。

    注意与发码接口的差异：
      * 登录这里的 mobile 是**明文**（发码那份才是 RSA 密文）；
      * 必须带 businessType / paramId / channel=1，否则服务端回「未授权此应用登录」。
    """
    device_id = device_id or new_device_id()
    payload = {
        "mobile": phone,
        "smsCode": str(sms_code),
        "businessType": business_type,
        "paramId": str(param_id or ""),
        "regionCode": region,
        "channel": CHANNEL,
        "deviceId": device_id,
        "deviceName": "zeekrMini-microsoft",
        "ip": "0.0.0.0",
    }
    data = _request("POST", LOGIN_PATH, device_id, payload=payload)
    if str(data.get("code")) != SUCCESS:
        return {"ok": False, "msg": _hint(data), "code": str(data.get("code") or "")}
    dto = data.get("data") if isinstance(data.get("data"), dict) else {}
    jwt = str(dto.get("jwtToken") or dto.get("token") or "")
    if not jwt:
        return {"ok": False, "msg": "登录成功但没返回 jwtToken"}
    if not jwt.lower().startswith("bearer "):
        jwt = "Bearer " + jwt
    return {"ok": True, "token": jwt, "device_id": device_id, "msg": "登录成功"}


def self_check(token, device_id=""):
    """用登录得到的 Token 查一次用户信息，确认它真的能用于后续接口。"""
    if not token:
        return {"ok": False, "msg": "没有 token"}
    data = _request("GET", INFO_PATH, device_id or new_device_id(), token=token)
    ok = str(data.get("code")) == SUCCESS
    nickname = ""
    if ok:
        d = data.get("data") or {}
        nickname = d.get("nickName") or d.get("nickname") or ""
    return {"ok": ok, "msg": "Token 有效" if ok else _hint(data), "nickname": nickname}


def token_expiry(token):
    """从 JWT 的 exp 取过期时间（本地时区字符串）。"""
    try:
        raw = re.sub(r"^Bearer\s+", "", token.strip(), flags=re.I)
        part = raw.split(".")[1]
        part += "=" * (-len(part) % 4)
        payload = json.loads(base64.urlsafe_b64decode(part).decode("utf-8"))
        exp = int(payload.get("exp") or 0)
        if exp:
            return datetime.datetime.fromtimestamp(exp).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:  # noqa: BLE001
        pass
    return ""


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="极氪 Token 获取：手机号 + 短信验证码登录（不用抓包）"
    )
    parser.add_argument("--phone", help="手机号（11 位大陆号码；不填则交互输入）")
    parser.add_argument("--out", help="把得到的 Token 写入指定文件（可选，注意保密）")
    args = parser.parse_args(argv)

    print("=" * 56)
    print("极氪 Token 获取（手机号 + 短信验证码，微信小程序身份）")
    print("=" * 56)

    raw_phone = args.phone or input("手机号（11 位）: ").strip()
    phone, region = normalize_phone(raw_phone)
    if not re.fullmatch(r"1\d{10}", phone):
        print("❌ 手机号格式不对，请填 11 位大陆手机号（例如 13800138000）")
        return 1
    print(f"手机号: {phone}（区域码 {region}）")

    print("\n[1/3] 发送短信验证码...")
    sms = send_sms(phone, region=region)
    if not sms["ok"]:
        print("❌ 发送验证码失败: " + sms["msg"])
        return 1
    print("✅ " + sms["msg"])

    code = input("短信验证码: ").strip()
    if not code:
        print("❌ 没有输入验证码")
        return 1

    print("\n[2/3] 验证码登录...")
    res = login(phone, code, device_id=sms["device_id"], region=region, param_id=sms["param_id"])
    if not res["ok"]:
        print("❌ 登录失败: " + res["msg"])
        return 1
    token = res["token"]
    print("✅ 登录成功")

    info = checkin.parse_jwt_user_info(token)
    expiry = token_expiry(token)
    print(f"  账号: {info.get('nickname') or '未知'} (ID: {info.get('accountId', '')})")
    print(f"  签发平台: {info.get('platform') or '未知'}（checkin.py 会自动使用对应身份请求头）")
    print(f"  过期时间: {expiry or '未知'}（约 1 年有效）")

    print("\n[3/3] 自检 Token...")
    chk = self_check(token, res["device_id"])
    if chk["ok"]:
        print("✅ " + chk["msg"] + (f"（昵称: {chk['nickname']}）" if chk.get("nickname") else ""))
    else:
        print("⚠️ 自检未通过: " + chk["msg"] + "（Token 仍可能可用，可稍后手动 Run workflow 验证）")

    print("\n" + "=" * 56)
    print("Token（整行复制，包含 Bearer 前缀）：")
    print(token)
    print("=" * 56)
    print("下一步：GitHub 仓库 → Settings → Secrets and variables → Actions →")
    print("       更新 ZEEKR_TOKEN，整行粘贴（脚本会自动清洗换行/空白）→ 手动 Run 一次验证。")
    print("⚠️ 安全提示：Token 相当于账号密码，有效期约 1 年。不要发到群聊、截图或提交到 Git。")

    if args.out:
        out_path = os.path.abspath(args.out)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(token + "\n")
        print(f"已写入文件: {out_path}（请妥善保管，不要提交到 Git）")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已取消")
        sys.exit(130)
