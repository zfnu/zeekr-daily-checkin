#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
极氪 App 每日日常任务与权益助手 (Zeekr Daily Checkin)
- 每日自动签到 (成长值 / 极分)
- 自动步数上报 (完成「步行3000步」任务)
- 自动阅读每日指定文章 (获取免费碎片)
- 自动完成每周点赞帖子任务 (广场挑帖 / 复查 / 文章兜底)
- 自动检索并领取未领取权益 (能量球、极值球、碎片、七日连签奖励)
- Token 到期提醒；鉴权失效(000009/401/403)时红叉退出 + Bark 告警
- 拟人化随机波动与早中晚三时段智能决策
- 支持 iOS Bark 实时推送 (卡片富文本 + 专属车标图标)
- 零外部依赖 (纯标准库 urllib, json, time, hashlib, random, base64)
- 兼容 GitHub Actions (免服务器云端)、OpenWrt 软路由、Linux/NAS 与本地运行
"""
import urllib.request
import urllib.error
import json
import time
import hashlib
import random
import base64
import re
import os
import sys

BASE_URL = "https://api-gw-toc.zeekrlife.com"
APP_SECRET = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCz09z6e9WOcNq+nUMX8Vq1Xe2EmJxuR3XbtureDCS90dfkok"
DEFAULT_AVATAR = "https://zeekrlife-oss.zeekrlife.com/IMAGE/1/client/default_avatar.jpeg"

# 微信小程序身份（src/login.py 手机号+验证码登录签发的 Token 为 MINI 平台；
# 实测 mp-val 服务(签到/可领取)要求请求身份与 Token 签发平台同源，否则报 000009「登录已失效」）
H5_SIGN_SECRET = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCz09z6e9WOcNq+nUMX8Vq1Xe2EmJxuR3XbturefioF)E(Fl"
H5_SIGN_KEY = "H5-SIGN-SECRET-KEY"
MINI_APP_ID = "ONEX97FB91F061405"
MINI_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 "
    "MicroMessenger/7.0.20.1781(0x6700143B) NetType/WIFI "
    "MiniProgramEnv/Windows WindowsWechat/WMPF XWEB/26514"
)
MINI_NONCE_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz1234567890"

# 任务/权益相关常量（对齐参照实现 yixunwl/zeekr-checkin-panel）
SEVEN_DAY_SCENE = "SIGN_CONTINUOUS_7_LOTTERY"
SEVEN_DAY_RECORD = "zgreen_7day_activity"
TASK_WALK_NAME = "步行3000步"
TASK_PRAISE_NAME = "每周点赞帖子"

def parse_jwt_user_info(token):
    """从 JWT 动态提取用户 accountId、昵称、头像、签发平台与设备 ID (无需用户手动配置)"""
    try:
        raw = token.replace("Bearer ", "").strip()
        parts = raw.split(".")
        if len(parts) >= 2:
            payload_b64 = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
            payload_json = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
            sub_str = payload_json.get("sub", "{}")
            sub_json = json.loads(sub_str) if isinstance(sub_str, str) else sub_str
            account_dto = sub_json.get("accountInfoDTO", {})
            login_dto = sub_json.get("accountLoginInfoDTO", {}) or {}
            return {
                "accountId": str(account_dto.get("accountId", "")),
                "nickname": account_dto.get("nickname", "极氪车友"),
                "avatar": account_dto.get("avatar", DEFAULT_AVATAR),
                "platform": str(login_dto.get("platform") or ""),
                "deviceId": str(login_dto.get("lastLoginDeviceId") or ""),
            }
    except Exception:
        pass
    return {"accountId": "", "nickname": "极氪车友", "avatar": DEFAULT_AVATAR,
            "platform": "", "deviceId": ""}

def token_expiry_info(token):
    """解析 JWT 的 exp：返回 {exp_ms, expiry, days_left, expired}；解码失败时 days_left=None。"""
    empty = {"exp_ms": 0, "expiry": "", "days_left": None, "expired": False}
    try:
        raw = re.sub(r"^Bearer\s+", "", str(token or "").strip(), flags=re.I)
        parts = raw.split(".")
        if len(parts) < 2:
            return empty
        part = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(part).decode("utf-8"))
        exp = int(payload.get("exp") or 0)
        if not exp:
            return empty
        exp_ms = exp * 1000
        now_ms = int(time.time() * 1000)
        days_left = int((exp_ms - now_ms) // 86400000)
        # 固定按北京时间（UTC+8）显示，避免 GitHub Actions（UTC）里差 8 小时
        expiry = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(exp + 8 * 3600))
        return {
            "exp_ms": exp_ms,
            "expiry": expiry,
            "days_left": days_left,
            "expired": exp_ms <= now_ms,
        }
    except Exception:
        return empty

def load_config():
    """多级配置加载：环境变量 (GitHub Actions/Docker) > config.json > zeekr.conf"""
    conf = {}

    # 1. 尝试从本地配置文件读取
    candidates = [
        "config.json",
        os.path.join(os.path.dirname(__file__), "..", "config.json"),
        "/etc/zeekr/zeekr.conf",
        "zeekr.conf",
        os.path.join(os.path.dirname(__file__), "..", "zeekr.conf"),
    ]

    for p in candidates:
        if os.path.exists(p):
            if p.endswith(".json"):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        conf.update(json.load(f))
                        break
                except Exception:
                    pass
            elif p.endswith(".conf"):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if line and not line.startswith("#") and "=" in line:
                                k, v = line.split("=", 1)
                                conf[k.strip()] = v.strip().strip('"').strip("'")
                        break
                except Exception:
                    pass

    # 2. 环境变量具有最高优先级 (覆盖本地配置，适应 GitHub Actions / Docker)
    for env_key in ["ZEEKR_TOKEN", "BARK_KEY", "BARK_SERVER", "BARK_GROUP", "DEVICE_ID", "LOG_FILE", "STEPS"]:
        if os.environ.get(env_key):
            conf[env_key] = os.environ[env_key]

    # 3. 清洗 Token/BarkKey：去除复制粘贴易带入的换行符与空白，并规范 Bearer 前缀
    #    (从聊天框/网页复制到 GitHub Secret 时，"Bearer" 与 JWT 之间常被折行符拆断，导致请求头非法、任务静默失败)
    for key in ("ZEEKR_TOKEN", "BARK_KEY"):
        if conf.get(key):
            conf[key] = "".join(str(conf[key]).split())
    if conf.get("ZEEKR_TOKEN"):
        t = conf["ZEEKR_TOKEN"]
        conf["ZEEKR_TOKEN"] = "Bearer " + (t[6:] if t.lower().startswith("bearer") else t)

    return conf

def get_state_file_path(conf):
    """状态文件路径 (首选 /etc/zeekr，次选当前运行目录)"""
    if os.path.exists("/etc/zeekr"):
        return "/etc/zeekr/checkin_state.json"
    return os.path.join(os.path.dirname(__file__), "checkin_state.json")

def load_state(conf):
    path = get_state_file_path(conf)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}

def save_state(conf, state):
    path = get_state_file_path(conf)
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[WARN] 保存状态文件失败: {e}")

def is_mini_token(token):
    """Token 是否由微信小程序身份签发 (JWT 里 platform == MINI)。"""
    return parse_jwt_user_info(token).get("platform", "").upper() == "MINI"

def resolve_device_id(conf, token):
    """设备 ID：优先配置；小程序 Token 用登录时签发的 lastLoginDeviceId；其余沿用原派生方式。"""
    device_id = conf.get("DEVICE_ID", "").strip()
    if device_id:
        return device_id
    info = parse_jwt_user_info(token)
    if info.get("platform", "").upper() == "MINI" and info.get("deviceId"):
        return info["deviceId"]
    # 基于 Token 自动派生固定合法的 64 位十六进制设备指纹
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def get_mini_headers(token, device_id, method="POST", path=""):
    """微信小程序身份请求头（对齐参照实现 yixunwl/zeekr-checkin-panel 的实测头）。

    mp-val 服务(签到/可领取)校验「Token 签发平台 == 请求声明的客户端」：
    小程序签发的 Token 必须用 toc_mini_zeekrlife / app_type=mini / platform=MINI，
    用 H5 或 App 头会返回 000009「登录已失效」，容易被误判成 Token 过期。
    """
    ts = str(int(time.time() * 1000))
    nonce = "".join(random.choice(MINI_NONCE_CHARS) for _ in range(15))
    sign = hashlib.sha1("".join(sorted([H5_SIGN_SECRET, nonce, ts])).encode("utf-8")).hexdigest()
    clean_path = path.split("?")[0]
    h = {
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Authorization": token,
        "x_ca_key": H5_SIGN_KEY,
        "x_ca_nonce": nonce,
        "x_ca_timestamp": ts,
        "x_ca_sign": sign,
        "WorkspaceId": "prod",
        "Version": "2",
        "app_type": "mini",
        "app_code": "toc_mini_zeekrlife",
        "platform": "MINI",
        "platform_h5": "",
        "risk_platform": "h5",
        "riskTimeStamp": ts,
        "device_id": device_id,
        "AppId": MINI_APP_ID,
        "X-CORS-ONEX97FB91F061405-prod": "1",
        "Eagleeye-Sessionid": "",
        "Eagleeye-Traceid": "",
        "Origin": "https://servicewechat.com",
        "Referer": "https://servicewechat.com/wxffa33630a050f2e1/648/page-frame.html",
        "User-Agent": MINI_UA,
    }
    # 参照实现只在特定接口带这两个风控/灰度头
    if clean_path in (
        "/zeekrlife-mp-val/v1/walkData/initDayWalkData",
        "/zeekrlife-mp-val/v1/carEnergy/getUncollectedBallsPageNew",
    ):
        h["x_gray_code"] = "gray45"
    if clean_path == "/zeekrlife-mp-mkt/toc/v1/apply/batchApply":
        h["riskVersion"] = "1"
    if method != "GET":
        h["Content-Type"] = "application/json;charset=UTF-8"
    return h

def get_headers(conf, token, method="POST", path=""):
    info = parse_jwt_user_info(token)
    mini = info.get("platform", "").upper() == "MINI"
    device_id = conf.get("DEVICE_ID", "").strip()
    if not device_id:
        if mini and info.get("deviceId"):
            device_id = info["deviceId"]
        else:
            # 基于 Token 自动派生固定合法的 64 位十六进制设备指纹
            device_id = hashlib.sha256(token.encode("utf-8")).hexdigest()
    if mini:
        return get_mini_headers(token, device_id, method, path)

    app_version = conf.get("APP_VERSION", "5.0.8")
    phone_version = conf.get("PHONE_VERSION", "27.3")
    phone_model = conf.get("PHONE_MODEL", "iPhone15ProMax")
    user_agent = f"ZeekrLife/{app_version} (iPhone; iOS {phone_version}; Scale/3.00){device_id}"

    ts = str(int(time.time() * 1000))
    nonce = "".join(str(random.randint(0, 9)) for _ in range(8))
    sign = hashlib.sha1("".join(sorted([APP_SECRET, nonce, ts])).encode("utf-8")).hexdigest()

    h = {
        "User-Agent": user_agent,
        "x_ca_sign": sign,
        "app_code": "toc_ios_zeekrapp",
        "app_version": app_version,
        "device_id": device_id,
        "phone_version": phone_version,
        "x_ca_nonce": nonce,
        "x_ca_key": "APP-SIGN-SECRET-KEY",
        "Version": "2",
        "x_ca_timestamp": ts,
        "request-original": "zeekr-app",
        "WorkspaceId": "prod",
        "riskVersion": "1",
        "Authorization": token,
        "Accept-Language": "zh-Hans-CN;q=1",
        "app_type": "IOS",
        "phone_model": phone_model,
        "x_ca_secret": APP_SECRET,
        "Accept": "*/*"
    }
    if method != "GET":
        h["Content-Type"] = "application/json"
    return h

class AuthError(Exception):
    """Token 失效/过期/身份不匹配等鉴权失败（触发红叉 + Bark 告警）。"""

def is_auth_dead(resp):
    """判断响应是否表示鉴权已失效（401/403、000009、认证失败文案）。"""
    if not isinstance(resp, dict):
        return False
    code = str(resp.get("code") or "")
    if code == "000000":
        return False
    if code in ("AUTH_ERROR", "000009"):
        return True
    msg = str(resp.get("msg") or resp.get("message") or "")
    return bool(re.search(
        r"认证失败|未授权|授权失败|登录(?:已)?(?:失效|过期)|未登录|请重新登录|请先登录|"
        r"token\s*(?:失效|过期|无效|invalid|expired)",
        msg, re.I,
    ))

def api_call(conf, token, path, method="POST", payload=None):
    url = BASE_URL + path
    headers = get_headers(conf, token, method, path)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8")
            result = json.loads(body)
            if is_auth_dead(result):
                raise AuthError(str(result.get("msg") or result.get("code") or "认证失败"))
            return result
    except AuthError:
        raise
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise AuthError(f"Token 失效或认证失败 (HTTP {e.code})")
        return {"code": f"HTTP_{e.code}", "msg": str(e.reason)}
    except Exception as e:
        return {"code": "ERROR", "msg": str(e)}

# ---------------- 步数 / 任务 / 每周点赞 辅助 ----------------

def resolve_steps(raw):
    """步数解析：off/0 → 0；15000-25000 → 区间随机；18000 → 固定；否则默认随机 15000~25000。"""
    text = str(raw or "").strip()
    if re.match(r"^(off|0|no|false)$", text, re.I):
        return 0
    m = re.match(r"^(\d+)\s*-\s*(\d+)$", text)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        if lo > 0 and hi >= lo:
            return random.randint(lo, hi)
    elif re.match(r"^\d+$", text):
        n = int(text)
        if n > 0:
            return n
    return random.randint(15000, 25000)

def encode_step_secret(steps, layers=6):
    """步数字段套 6 层 base64，解出来正好是 `{steps}_salt`（与 App 行为一致）。"""
    out = f"{steps}_salt"
    for _ in range(layers):
        out = base64.b64encode(out.encode("utf-8")).decode("ascii")
    return out

def sync_walk(conf, token, account_id, steps):
    """上报步数（完成「步行3000步」任务；带 accountId 失败时改用不带 accountId 重试）。"""
    base = {
        "stepCounts": steps,
        "stepCountsSecret": encode_step_secret(steps),
        "sourceType": 20,
    }
    body = dict(base)
    if account_id:
        body["accountId"] = account_id
    res = api_call(conf, token, "/zeekrlife-mp-val/v1/walkData/initDayWalkData", "POST", body)
    if res.get("code") != "000000" and account_id:
        print(f"  ⚠️ 步数上报带 accountId 失败（{res.get('code')} {res.get('msg')}），改用不带 accountId 重试")
        res = api_call(conf, token, "/zeekrlife-mp-val/v1/walkData/initDayWalkData", "POST", base)
    if res.get("code") == "000000":
        return True
    print(f"  ❌ 步数上报失败: {res.get('msg') or res.get('code')}")
    return False

def task_done(t):
    """任务是否已完成（currentComplete >= maxCompleteLimit）。"""
    if not t:
        return True
    dto = t.get("taskTakeDTO") or {}
    try:
        return int(dto.get("currentComplete") or 0) >= int(dto.get("maxCompleteLimit") or 1)
    except (TypeError, ValueError):
        return False

def find_praise_task(tasks):
    """找「每周点赞帖子」任务：先精确匹配，接口改名时按「点赞」关键词兜底。"""
    for t in tasks or []:
        if t.get("name") == TASK_PRAISE_NAME:
            return t
    for t in tasks or []:
        if "点赞" in str(t.get("name") or ""):
            return t
    return None

def fetch_tasks(conf, token):
    """拉取日常任务列表；失败返回 []。"""
    res = api_call(conf, token, "/zeekrlife-mp-mkt/open/v1/taskProgress/taskMsg", "POST", {
        "activityRecord": "medal_compose_task_manage",
        "optional": {"fetchTaskTakeAndReachTimesInfo": True},
    })
    if res.get("code") != "000000":
        print(f"  ⚠️ 获取任务列表失败: {res.get('msg') or res.get('code')}")
        return []
    return (res.get("data") or {}).get("taskReachMsgList") or []

def like_post(conf, token, account_id, target):
    """给一条帖子点赞。"""
    res = api_call(conf, token, "/zeekrlife-bbs-theme/v1/clicks/fabulous", "POST", {
        "moduleId": str(target.get("id")),
        "accountId": account_id,
        "fabulousState": 1,
        "moduleType": 1,
        "toAccountId": str(target.get("accountId")),
        "invitationType": 2,
    })
    if res.get("code") == "000000":
        title = target.get("title")
        label = f"《{str(title)[:18]}》" if title else f"帖子 {str(target.get('id'))[-6:]}"
        print(f"  👍 社区点赞成功: {label}")
        return True
    print(f"  ❌ 社区点赞失败: {res.get('msg') or res.get('code')}")
    return False

def like_square_post(conf, token, account_id, exclude=None):
    """在社区广场挑一条可点赞的帖子（跳过自己发的、已点过赞的、exclude 内的）；成功返回该帖。"""
    skip = {str(x) for x in (exclude or []) if x}
    tried = []
    for page in (1, 2, 3):
        listing = api_call(conf, token,
                           f"/zeekrlife-bbs-theme/v1/invitation/pub/list?pageNo={page}&pageSize=20&sort=0", "GET")
        data = listing.get("data")
        items = (data.get("list") if isinstance(data, dict) else None) or []
        if not items:
            break
        for it in items:
            if not isinstance(it, dict):
                continue
            if it.get("isFabulous") not in (0, None):
                continue
            if not it.get("id") or not it.get("accountId"):
                continue
            pid = str(it.get("id"))
            if pid in skip or pid in tried:
                continue
            if account_id and str(it.get("accountId")) == str(account_id):
                continue  # 自己发的帖子不点
            tried.append(pid)
            if like_post(conf, token, account_id, it):
                return it
    if not tried:
        print("  ⚠️ 广场前三页没有可点赞的帖子（都已点过或都是自己的）")
    else:
        print(f"  ⚠️ 广场点赞连续失败（试了 {len(tried)} 条）")
    return None

def is_praise_done(conf, token):
    """重新拉任务列表确认「每周点赞帖子」是否已达标。"""
    task = find_praise_task(fetch_tasks(conf, token))
    return task_done(task) if task else False

def complete_weekly_like(conf, token, account_id, bark_lines, article=None):
    """完成「每周点赞帖子」任务：广场挑帖（跳过自己/已赞，失败换帖）→ 复查；无帖时给今日文章兜底点赞。"""
    tasks = fetch_tasks(conf, token)
    praise = find_praise_task(tasks)
    if praise is None:
        print("  ℹ️ 未找到每周点赞任务")
        if article and article.get("isFabulous") == 0 and article.get("id") and article.get("accountId"):
            if like_post(conf, token, account_id, article):
                print("  👍 已给今日文章点赞")
        return False
    if task_done(praise):
        print("  👍 每周点赞帖子: 本周已完成，跳过")
        bark_lines.append("👍 每周点赞: 本周已完成")
        return True

    done = False
    exclude = set()
    for attempt in range(2):
        target = like_square_post(conf, token, account_id, exclude=exclude)
        if not target:
            break
        exclude.add(str(target.get("id")))
        time.sleep(random.uniform(1.2, 1.8) if attempt == 0 else random.uniform(1.8, 2.4))
        if is_praise_done(conf, token):
            done = True
            break
        if attempt == 0:
            print("  ⚠️ 已点赞但任务进度未更新，换一条帖子再试")
    if not done and article and article.get("isFabulous") == 0 and article.get("id") and article.get("accountId"):
        if like_post(conf, token, account_id, article):
            time.sleep(random.uniform(1.5, 2.0))
            done = is_praise_done(conf, token)
    if done:
        print("  ✅ 每周点赞帖子: 已完成")
        bark_lines.append("👍 每周点赞: 已完成")
    else:
        print("  ⏳ 每周点赞帖子: 已尝试，任务进度暂未更新")
        bark_lines.append("👍 每周点赞: 已尝试，进度暂未更新")
    return done

def complete_read_task(conf, token, account_id, bark_lines, tasks=None):
    """完成阅读文章任务；返回文章详情 dict（供每周点赞兜底），未执行返回 None。"""
    if tasks is None:
        tasks = fetch_tasks(conf, token)
    read_task = next((t for t in tasks if t.get("name") == "阅读文章"), None)
    if not read_task:
        print("  ℹ️ 未找到待阅读文章任务或已完成")
        return None
    dto = read_task.get("taskTakeDTO") or {}
    if dto.get("currentComplete", 0) >= dto.get("maxCompleteLimit", 1):
        print("  📖 阅读文章: 今日已完成，跳过")
        bark_lines.append("📖 阅读文章: 今日已完成")
        return None
    path_url = (read_task.get("doc") or {}).get("path", "")
    article_id = "2033731556337631232"
    if "acticleId=" in path_url:
        article_id = path_url.split("acticleId=")[1].split("&")[0]
    print(f"  📖 正在阅读文章 (ID: {article_id})...")
    device_id = resolve_device_id(conf, token)
    api_call(conf, token, "/zeekrlife-search-api/search/open/api/new/behaviorTrack", "POST", {
        "mobileType": "iOS", "deviceId": device_id, "accountId": account_id,
        "appVersion": conf.get("APP_VERSION", "5.0.8"), "type": 1, "businessId": article_id
    })
    time.sleep(1.0)
    detail_res = api_call(conf, token, f"/zeekrlife-bbs-theme/v1/invitation/pub/detail?id={article_id}", "GET")
    time.sleep(1.0)
    api_call(conf, token, f"/zeekrlife-bbs-theme/v1/comment/pub/list?moduleId={article_id}&moduleType=1&pageNo=1&pageSize=15", "GET")
    api_call(conf, token, "/zeekrlife-bbs-theme/v1/invitation/pub/recommend", "POST", {"id": article_id})
    print("  ✅ 阅读文章任务已完成")
    bark_lines.append("📖 阅读文章: 已完成 (获新碎片)")
    if detail_res.get("code") == "000000" and isinstance(detail_res.get("data"), dict):
        return detail_res.get("data")
    return None

def send_bark(conf, title, body, avatar_url=""):
    device_key = conf.get("BARK_KEY", "").strip()
    if not device_key:
        return
    url = conf.get("BARK_SERVER", "https://api.day.app").rstrip("/") + "/push"
    payload = {
        "device_key": device_key,
        "title": title,
        "body": body,
        "group": conf.get("BARK_GROUP", "极氪"),
        "icon": avatar_url or conf.get("BARK_ICON", DEFAULT_AVATAR),
        "ttl": 600
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            res = json.loads(resp.read().decode("utf-8"))
            if res.get("code") == 200:
                print("  📲 已通过 Bark 发送推送通知")
            else:
                print(f"  ⚠️ Bark 推送返回: {res}")
    except Exception as e:
        print(f"  ❌ Bark 推送失败: {e}")

def claim_uncollected_rewards(conf, token, account_id, bark_lines):
    """检索并领取待领权益：能量球 → 极值球 → 碎片 → 七日连签奖励。

    对齐极氪 App 实际行为（参照社区维护的 zeekr-checkin 2026-12 版实现，实测可用）：
    - 能量球/极值球用 {"energyIds": [球id]} 逐个领取（旧版传 accountId 是无效参数，领取必然失败）
    - 顺序不能反：能量球入账会推进「减碳」任务进而生成新碎片
    - 奖励是异步入账的（任务完成后 1~3 分钟才出现在待领列表），第一轮后等 90 秒补领一轮
    - batchApply 外层 000000 不代表单项成功，必须逐项核对 success 字段
    - 任何失败都写进日志与 Bark 推送，不再静默吞掉
    返回 (碳积分总额, 极值积分, 已领清单, 失败清单)
    """
    total_val = 0
    integral_val = 0
    claimed_items = []
    failed_items = []

    def fail_reason(resp):
        if not isinstance(resp, dict):
            return str(resp)[:160]
        return str(resp.get("msg") or resp.get("message") or resp.get("code") or resp)[:160]

    for round_no in (1, 2):
        if round_no == 2:
            print("  ⏳ 奖励异步入账（1~3 分钟），等待 90 秒后补领一轮...")
            time.sleep(90)
        res = api_call(conf, token, "/zeekrlife-mp-val/v1/carEnergy/getUncollectedBallsPageNew", "POST",
                       {"accountId": account_id})
        if res.get("code") != "000000":
            msg = f"❌ 检索待领权益失败: {fail_reason(res)}"
            print(f"  {msg}")
            bark_lines.append(msg)
            return total_val, integral_val, claimed_items, failed_items

        data = res.get("data") or {}
        total_val = data.get("totalVal", 0)
        integral_val = data.get("integralTotalVal", 0)
        items = data.get("uncollectedVal") or []
        if round_no == 1:
            print(f"  当前碳积分总额: {total_val}, 极值积分: {integral_val}, 待领数量: {len(items)}")

        walk_list, integral_list, debris_list, lottery_list = [], [], [], []
        for it in items:
            if it.get("sceneCode") == SEVEN_DAY_SCENE:
                lottery_list.append(it)
            elif it.get("valDefineCode") == "CARBON_VALUE":
                walk_list.append(it)
            elif it.get("valDefineCode") == "ZEEKR_VALUE":
                integral_list.append(it)
            elif it.get("valDefineCode") == "DEBRIS" or it.get("eventCode") == "medal_compose_easy_draw":
                debris_list.append(it)

        # 1) 能量球：逐个领取，参数 energyIds
        for it in walk_list:
            val = it.get("val") or 0
            r = api_call(conf, token, "/zeekrlife-mp-val/v1/carEnergy/collectedAllEnergy", "POST",
                         {"energyIds": [it.get("id")]})
            if r.get("code") == "000000":
                claimed_items.append(f"能量球 +{val}g")
                print(f"  ♻️ 能量球已领: +{val}g")
            else:
                failed_items.append(f"能量球 +{val}g: {fail_reason(r)}")
                print(f"  ❌ 能量球领取失败 (+{val}g): {fail_reason(r)}")
            time.sleep(random.uniform(0.8, 1.5))

        # 2) 极值球：逐个领取，参数 energyIds
        for it in integral_list:
            val = it.get("val") or 0
            r = api_call(conf, token, "/zeekrlife-mp-val/v1/carEnergy/collectIntegralZeekrBalls", "POST",
                         {"energyIds": [it.get("id")]})
            if r.get("code") == "000000":
                claimed_items.append(f"极值 +{val}")
                print(f"  🏆 极值已领: +{val}")
            else:
                failed_items.append(f"极值 +{val}: {fail_reason(r)}")
                print(f"  ❌ 极值领取失败 (+{val}): {fail_reason(r)}")
            time.sleep(random.uniform(0.8, 1.5))

        # 3) 碎片：批量提交，但逐项核对 success（外层成功不代表单项成功）
        if debris_list:
            apply_cmds = [{
                "record": d.get("eventCode") or "medal_compose_easy_draw",
                "payContent": {"bubbleAssetsId": str(d.get("id"))},
                "applyExt": {"origin": d.get("sourceId") or "阅读文章"},
            } for d in debris_list]
            r = api_call(conf, token, "/zeekrlife-mp-mkt/toc/v1/apply/batchApply", "POST",
                         {"applyCmdList": apply_cmds})
            if r.get("code") == "000000":
                for i, res_item in enumerate(r.get("data") or []):
                    if not isinstance(res_item, dict):
                        failed_items.append(f"碎片#{i + 1}: 响应格式异常")
                        print(f"  ❌ 碎片#{i + 1} 领取响应异常")
                        continue
                    if is_auth_dead(res_item):
                        raise AuthError(str(res_item.get("msg") or "认证失败"))
                    mat_name = ((res_item.get("invoice") or {}).get("materialSnapshot") or {}).get("name") or "碎片"
                    if res_item.get("success") is True:
                        claimed_items.append(f"碎片({mat_name})")
                        print(f"  🎉 成功领取: {mat_name}")
                    else:
                        failed_items.append(f"碎片({mat_name}): {fail_reason(res_item)}")
                        print(f"  ❌ 碎片领取失败 ({mat_name}): {fail_reason(res_item)}")
            else:
                failed_items.append(f"碎片批量: {fail_reason(r)}")
                print(f"  ❌ 碎片批量领取失败: {fail_reason(r)}")

        # 4) 七日连签抽奖球：逐个领取（与 App 一致走 applyV2/apply，在能量球→极值→碎片之后）
        for it in lottery_list:
            label = str(it.get("sourceId") or it.get("sceneRemark") or "七日连签抽奖球")
            r = api_call(conf, token, "/zeekrlife-mp-mkt/toc/v1/applyV2/apply", "POST", {
                "record": SEVEN_DAY_RECORD,
                "fixedZgreenAssetId": it.get("id"),
                "optional": {"mappingMsg": True},
            })
            payload = r.get("data") or {}
            if r.get("code") == "000000" and isinstance(payload, dict) and payload.get("success"):
                snap = ((payload.get("invoice") or {}).get("materialSnapshot")) or {}
                prize = snap.get("name") or "七日连签奖励"
                claimed_items.append(f"七日奖励({prize})")
                print(f"  🎁 七日连签奖励已领: {prize}")
            else:
                why = fail_reason(payload) if isinstance(payload, dict) and payload else fail_reason(r)
                failed_items.append(f"七日奖励({label}): {why}")
                print(f"  ❌ 七日连签奖励领取失败（{label}）: {why}")
            time.sleep(random.uniform(1.0, 2.0))

    return total_val, integral_val, claimed_items, failed_items

def run_checkin_tasks(conf, slot_desc="即时触发"):
    """执行每日任务；鉴权失败时发 Bark 告警并以退出码 1 结束（Actions 显示红叉）。"""
    bark_lines = []
    token = conf.get("ZEEKR_TOKEN", "").strip()
    try:
        _run_checkin_tasks(conf, slot_desc, bark_lines)
    except AuthError as e:
        reason = str(e) or "Token 已失效"
        avatar = parse_jwt_user_info(token).get("avatar", DEFAULT_AVATAR) if token else DEFAULT_AVATAR
        print(f"  ❌ 认证失败: {reason}")
        bark_lines.append(f"❌ 认证失败: {reason}")
        bark_lines.append("⚠️ 请重新抓包更新 ZEEKR_TOKEN，或运行 python src/login.py 重新登录获取 Token")
        title = "🚨 极氪签到失败: Token 已过期" if "过期" in reason else "🚨 极氪签到失败: Token 已失效"
        send_bark(conf, title, "\n".join(bark_lines), avatar)
        sys.exit(1)

def _run_checkin_tasks(conf, slot_desc, bark_lines):
    start_time = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n==========================================")
    print(f"极氪 App 每日日常任务启动: {start_time} [{slot_desc}]")
    print(f"==========================================")

    token = conf.get("ZEEKR_TOKEN", "").strip()
    if not token or "..." in token:
        print("[ERROR] 未配置有效 ZEEKR_TOKEN，请检查配置或环境变量！")
        sys.exit(1)

    user_info = parse_jwt_user_info(token)
    account_id = user_info.get("accountId", "")
    nickname = user_info.get("nickname", "极氪车友")
    avatar = user_info.get("avatar", DEFAULT_AVATAR)

    print(f"👤 当前车主: {nickname} (ID: {account_id[:6]}****{account_id[-4:] if len(account_id) > 10 else ''})")
    bark_lines.append(f"👤 账号: {nickname}")

    # Token 到期提醒 / 过期直接拦截
    exp_info = token_expiry_info(token)
    if exp_info.get("expired"):
        raise AuthError(f"Token 已过期（{exp_info.get('expiry')}）")
    if exp_info.get("days_left") is not None:
        if 0 <= exp_info["days_left"] < 7:
            warn = f"⚠️ Token 将于 {exp_info['expiry']} 过期（北京时间，剩余 {exp_info['days_left']} 天），请尽快更新！"
            print(f"  {warn}")
            bark_lines.append(warn)
        else:
            print(f"  🔐 Token 有效期至 {exp_info['expiry']}（剩余 {exp_info['days_left']} 天）")

    # 1. 每日签到
    print("[1/5] 执行每日签到...")
    center_res = api_call(conf, token, "/zeekrlife-mp-val/toc/v1/zgreen/center", "POST", {})
    if center_res.get("code") == "000000":
        info = center_res.get("data", {}).get("signInZgreenInfo", [])
        status_txt = "未知"
        streak_txt = ""
        for item in info:
            name = item.get("taskName", "")
            if name == "每日签到":
                status_txt = "今日已签到" if item.get("taskStatus") else "签到成功"
            elif "连续签到" in name:
                streak_txt = f"({name})"
        msg = f"✅ 每日签到: {status_txt} {streak_txt}"
        print(f"  {msg}")
        bark_lines.append(msg)
    else:
        msg = f"❌ 每日签到失败: {center_res.get('msg')}"
        print(f"  {msg}")
        bark_lines.append(msg)

    time.sleep(random.uniform(2.0, 3.5))

    # 拉取任务列表：供步数/阅读判断
    tasks = fetch_tasks(conf, token)

    # 2. 步数上报（完成「步行3000步」任务；当天已达标则跳过，避免一天三次重复上报）
    print("[2/5] 步数上报...")
    steps = resolve_steps(conf.get("STEPS", ""))
    walk_task = next((t for t in tasks if t.get("name") == TASK_WALK_NAME), None)
    steps_reported = False
    if not steps:
        print("  ℹ️ 步数上报已关闭（STEPS=off）")
    elif walk_task and task_done(walk_task):
        print("  🚶 「步行3000步」今日已达标，跳过步数上报")
        bark_lines.append("🚶 步数: 今日已达标，跳过上报")
    else:
        time.sleep(random.uniform(1.2, 2.2))
        walk_ok = sync_walk(conf, token, account_id, steps)
        steps_reported = True
        if walk_ok:
            print(f"  🚶 步数上报成功: {steps} 步")
            bark_lines.append(f"🚶 步数上报: {steps} 步")
        else:
            print("  ⚠️ 步数上报失败（不影响后续任务）")
            bark_lines.append("🚶 步数上报失败")
        time.sleep(random.uniform(1.2, 2.2))

    # 3. 阅读文章
    print("[3/5] 检查日常任务 (阅读文章)...")
    article = complete_read_task(conf, token, account_id, bark_lines, tasks)
    time.sleep(random.uniform(1.5, 2.5))

    # 4. 每周点赞帖子
    print("[4/5] 检查每周点赞帖子任务...")
    complete_weekly_like(conf, token, account_id, bark_lines, article)
    time.sleep(random.uniform(2.0, 3.0))

    # 5. 检索并领取未领取权益 (能量球, 极值球, 碎片, 七日连签奖励)
    print("[5/5] 检索并领取未领取权益...")
    total_val, integral_val, claimed_items, failed_items = claim_uncollected_rewards(conf, token, account_id, bark_lines)
    if claimed_items:
        claimed_str = ", ".join(claimed_items)
        print(f"  ✅ 领取完成: {claimed_str}")
        bark_lines.append(f"🎁 领取权益: {claimed_str}")
    else:
        print("  ℹ️ 本轮没有可领取的权益")
        bark_lines.append("🎁 领取权益: 暂无")
    if failed_items:
        print(f"  ⚠️ {len(failed_items)} 项领取失败: {'; '.join(failed_items[:5])}")
        bark_lines.append(f"⚠️ 领取失败 {len(failed_items)} 项: {'; '.join(failed_items[:5])}")

    # 步数补报：若「步行3000步」仍未达标，再报一次（下一时段/次日补领延迟入账的奖励）
    if steps_reported:
        tasks_after = fetch_tasks(conf, token)
        walk_after = next((t for t in tasks_after if t.get("name") == TASK_WALK_NAME), None)
        if walk_after and not task_done(walk_after):
            print("  🔁 「步行3000步」仍未达标，补报步数...")
            sync_walk(conf, token, account_id, steps)

    bark_lines.append(f"📊 账户资产: 碳积分 {total_val} | 极值 {integral_val}")
    bark_lines.append(f"⏰ 执行时间: {time.strftime('%H:%M:%S')} ({slot_desc})")

    # 任务总结与推送
    print("任务总结与推送...")
    send_bark(conf, "🚗 极氪日常任务已完成", "\n".join(bark_lines), avatar)

    # 更新本地状态
    today = time.strftime("%Y-%m-%d")
    state = load_state(conf)
    state["last_completed_date"] = today
    state["last_completed_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    state["last_slot"] = slot_desc
    save_state(conf, state)

    print(f"极氪日常任务执行结束: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")

def handle_cron_dispatch(conf):
    """早中晚三时段智能随机调度算法 (30分钟窗口随机波动)"""
    today = time.strftime("%Y-%m-%d")
    state = load_state(conf)

    # 1. 检查今日是否已完成签到
    if state.get("last_completed_date") == today:
        print(f"[Cron] 今日 ({today}) 已在 {state.get('last_completed_time')} [{state.get('last_slot')}] 完成签到，本次调度跳过。")
        sys.exit(0)

    # 2. 判断当前处于哪个时段
    now = time.localtime()
    hour = now.tm_hour

    slot_name = ""
    prob = 1.0

    if hour < 10:
        slot_name = "早间时段 (07:30~08:00)"
        prob = 0.3333
    elif hour < 16:
        slot_name = "午间时段 (12:00~12:30)"
        prob = 0.5000
    else:
        slot_name = "晚间时段 (19:30~20:00，保底执行)"
        prob = 1.0000

    roll = random.random()
    if roll > prob:
        print(f"[Cron] 处于【{slot_name}】(骰子={roll:.2f} > 阈值={prob:.2f})，决策：本次时段跳过，顺延至下一时段。")
        sys.exit(0)

    # 3. 选中当前时段，在 30 分钟 (15 ~ 1785 秒) 范围内随机延迟
    delay_seconds = random.randint(15, 1785)
    target_ts = time.time() + delay_seconds
    target_time_str = time.strftime("%H:%M:%S", time.localtime(target_ts))

    print(f"[Cron] 🎲 命中时段: 【{slot_name}】!")
    print(f"[Cron] ⏳ 随机波动延时: {delay_seconds // 60} 分 {delay_seconds % 60} 秒，将在 {target_time_str} 执行签到...")

    time.sleep(delay_seconds)
    run_checkin_tasks(conf, slot_desc=f"{slot_name} 波动至 {target_time_str}")

def main():
    conf = load_config()

    # 自动维护内存日志大小 (超过 200KB 保留最新 200 行，避免 RAM 溢出)
    log_file = conf.get("LOG_FILE", "/var/log/zeekr_checkin.log")
    if os.path.exists(log_file) and os.path.getsize(log_file) > 200 * 1024:
        try:
            with open(log_file, "r", encoding="utf-8", errors="ignore") as lf:
                lines = lf.readlines()[-200:]
            with open(log_file, "w", encoding="utf-8") as lf:
                lf.writelines(lines)
        except Exception:
            pass

    args = sys.argv[1:]
    if "--gha" in args:
        # GitHub Actions 运行模式：轻度随机防并发延迟 (10~180 秒)
        jitter = random.randint(10, 180)
        print(f"[GitHub Actions] 防并发随机延迟 {jitter} 秒...")
        time.sleep(jitter)
        run_checkin_tasks(conf, slot_desc="GitHub Actions 云端执行")
    elif "--cron" in args:
        handle_cron_dispatch(conf)
    elif "--check-missed" in args:
        today = time.strftime("%Y-%m-%d")
        state = load_state(conf)
        if state.get("last_completed_date") != today and time.localtime().tm_hour >= 20:
            print(f"[Check-Missed] 检测到今日尚未签到且已过晚间窗口，立即补签！")
            run_checkin_tasks(conf, slot_desc="开机防遗漏补签")
    else:
        # 手动执行模式（无延迟，即时触发）
        run_checkin_tasks(conf, slot_desc="手动即时触发")

if __name__ == "__main__":
    main()
