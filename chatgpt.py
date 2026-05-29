import json
import os
import re
import time
import uuid
import random
import string
import secrets
import hashlib
import base64
import argparse
import logging
from pathlib import Path
from datetime import datetime, timedelta
from dataclasses import dataclass
from typing import Any, Dict, Optional
import urllib.parse
import urllib.request
import urllib.error

from curl_cffi import requests
from curl_cffi.requests import Session

logger = logging.getLogger(__name__)

# 配置输出目录和请求UA
OUT_DIR = Path(__file__).parent.resolve()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

# ========== 1. Mail.tm 临时邮箱处理模块 ==========

def rstr(n=10): 
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))

def mreq(mt, pt, js=None, tk=None, proxies=None):
    if not mt or not isinstance(mt, str):
        logger.error("mreq called with invalid HTTP method: %r", mt)
        return None
    if not pt or not isinstance(pt, str):
        logger.error("mreq called with invalid path: %r", pt)
        return None
    hdrs = {
        "content-type": "application/json",
        "accept": "application/json",
        "user-agent": UA,
        "pragma": "no-cache"
    }
    if tk: 
        hdrs["authorization"] = f"Bearer {tk}"
    url = f"https://api.mail.tm{pt}"
    try:
        with Session(proxies=proxies) as s:
            resp = s.request(mt, url, json=js, headers=hdrs, timeout=20)
            logger.debug("mail.tm %s %s -> %d", mt, pt, resp.status_code)
            return resp
    except Exception as exc:
        logger.warning("mail.tm request failed: %s %s — %s", mt, url, exc)
        return None

def getotp(tk, proxies=None):
    if not tk:
        logger.error("getotp called without a mail token")
        return None
    for attempt in range(60):
        r = mreq("GET", "/messages", tk=tk, proxies=proxies)
        if r and r.status_code == 200:
            try: 
                dat = r.json()
            except (ValueError, TypeError) as exc:
                logger.debug("Failed to parse messages JSON (attempt %d): %s", attempt + 1, exc)
                time.sleep(8); continue
                
            msgs = dat.get("hydra:member", []) if isinstance(dat, dict) else dat
            if not isinstance(msgs, list): msgs = []
                
            for m in msgs:
                if not isinstance(m, dict): continue
                sb = m.get("subject", "")
                intro = m.get("intro", "")
                if "OpenAI" in sb or "ChatGPT" in sb or "code" in intro:
                    rb = mreq("GET", f"/messages/{m.get('id')}", tk=tk, proxies=proxies)
                    if rb and rb.status_code == 200:
                        try:
                            txt = rb.json().get("text", "")
                        except (ValueError, TypeError) as exc:
                            logger.debug("Failed to parse message body JSON: %s", exc)
                            continue
                        otp_match = re.search(r"(\d{6})", txt) or re.search(r"(\d{6})", sb)
                        if otp_match:
                            logger.info("OTP code extracted on attempt %d", attempt + 1)
                            return otp_match.group(1)
        elif r:
            logger.debug("Messages endpoint returned status %d (attempt %d)", r.status_code, attempt + 1)
        else:
            logger.debug("Messages request returned no response (attempt %d)", attempt + 1)
        time.sleep(8)
    logger.warning("OTP extraction timed out after 60 polling attempts")
    return None

def setup_mail_tm(proxies=None):
    """动态获取 mail.tm 邮箱并返回所需数据"""
    mail_pw = "at41rvxgptye"
    
    # 动态获取当前可用的邮箱域名
    domain_res = mreq("GET", "/domains", proxies=proxies)
    if not domain_res or domain_res.status_code != 200:
        logger.error("Failed to fetch mail.tm domains (status=%s)",
                     domain_res.status_code if domain_res else "no response")
        return None, None, None
    
    try:
        js_data = domain_res.json()
        if isinstance(js_data, list):
            domains_data = js_data
        elif isinstance(js_data, dict):
            domains_data = js_data.get("hydra:member", js_data.get("hydra:collection", []))
        else:
            domains_data = []

        if not domains_data:
            logger.error("mail.tm domain list is empty")
            return None, None, None
            
        active_domain = domains_data[0].get("domain")
        if not active_domain:
            logger.error("First domain entry has no 'domain' field: %r", domains_data[0])
            return None, None, None
    except (ValueError, TypeError, KeyError, IndexError) as exc:
        logger.error("Failed to parse mail.tm domains response: %s", exc, exc_info=True)
        return None, None, None

    email = f"{rstr(10)}@{active_domain}"
    openai_password = _gen_password()
    
    # 注册 mail.tm 邮箱
    r = mreq("POST", "/accounts", {"address": email, "password": mail_pw}, proxies=proxies)
    if not r or r.status_code not in [200, 201]:
        body = r.text if r else "no response"
        logger.error("mail.tm account registration rejected (status=%s): %s",
                     r.status_code if r else "N/A", body)
        return None, None, None
        
    # 获取 mail.tm 的 Token
    r = mreq("POST", "/token", {"address": email, "password": mail_pw}, proxies=proxies)
    if not r or r.status_code != 200:
        logger.error("Failed to obtain mail.tm token (status=%s)",
                     r.status_code if r else "no response")
        return None, None, None

    try:
        mail_token = r.json().get("token")
    except (ValueError, TypeError) as exc:
        logger.error("Failed to parse mail.tm token response: %s", exc)
        return None, None, None
    if not mail_token:
        logger.error("mail.tm token response missing 'token' field")
        return None, None, None

    # 定义提取验证码的闭包函数
    def fetch_code():
        logger.info("Waiting for OTP email (up to ~8 minutes)...")
        return getotp(mail_token, proxies=proxies)
        
    return email, openai_password, fetch_code


# ========== 2. OpenAI OAuth2 授权与环境生成模块 ==========

AUTH_URL = "https://auth.openai.com/oauth/authorize"
TOKEN_URL = "https://auth.openai.com/oauth/token"
CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
DEFAULT_REDIRECT_URI = "http://localhost:1455/auth/callback"
DEFAULT_SCOPE = "openid email profile offline_access"

def _gen_password() -> str:
    alphabet = string.ascii_letters + string.digits
    special = "!@#$%^&*.-"
    base = [
        random.choice(string.ascii_lowercase),
        random.choice(string.ascii_uppercase),
        random.choice(string.digits),
        random.choice(special),
    ]
    base += [random.choice(alphabet + special) for _ in range(12)]
    random.shuffle(base)
    return "".join(base)

def _random_name() -> str:
    return ''.join(random.choice(string.ascii_lowercase) for _ in range(random.randint(5, 9))).capitalize()

def _random_birthdate() -> str:
    start = datetime(1970,1,1)
    end = datetime(1999,12,31)
    d = start + timedelta(days=random.randrange((end - start).days + 1))
    return d.strftime('%Y-%m-%d')

def _b64url_no_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

def _sha256_b64url_no_pad(s: str) -> str:
    return _b64url_no_pad(hashlib.sha256(s.encode("ascii")).digest())

def _random_state(nbytes: int = 16) -> str:
    return secrets.token_urlsafe(nbytes)

def _pkce_verifier() -> str:
    return secrets.token_urlsafe(64)

def _parse_callback_url(callback_url: str) -> Dict[str, Any]:
    candidate = callback_url.strip()
    if not candidate:
        return {"code": "","state": "","error": "","error_description": ""}
    if "://" not in candidate:
        if candidate.startswith("?"): candidate = f"http://localhost{candidate}"
        elif any(ch in candidate for ch in "/?#") or ":" in candidate: candidate = f"http://{candidate}"
        elif "=" in candidate: candidate = f"http://localhost/?{candidate}"
    parsed = urllib.parse.urlparse(candidate)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    fragment = urllib.parse.parse_qs(parsed.fragment, keep_blank_values=True)
    for key, values in fragment.items():
        if key not in query or not query[key] or not (query[key][0] or "").strip():
            query[key] = values
    def get1(k: str) -> str:
        v = query.get(k, [""])
        return (v[0] or "").strip()
    code = get1("code"); state = get1("state")
    error = get1("error"); error_description = get1("error_description")
    if code and not state and "#" in code:
        code, state = code.split("#",1)
    if not error and error_description:
        error, error_description = error_description, ""
    return {"code": code,"state": state,"error": error,"error_description": error_description}

def _jwt_claims_no_verify(id_token: str) -> Dict[str, Any]:
    if not id_token or id_token.count(".") < 2: return {}
    payload_b64 = id_token.split(".")[1]
    pad = "=" * ((4 - (len(payload_b64) % 4)) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode((payload_b64 + pad).encode("ascii")).decode("utf-8"))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.debug("Failed to decode JWT claims: %s", exc)
        return {}

def _decode_jwt_segment(seg: str) -> Dict[str, Any]:
    raw = (seg or "").strip()
    if not raw: return {}
    pad = "=" * ((4 - (len(raw) % 4)) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode((raw + pad).encode("ascii")).decode("utf-8"))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.debug("Failed to decode JWT segment: %s", exc)
        return {}

def _to_int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0

def _post_form(url: str, data: Dict[str, str], timeout: int = 30) -> Dict[str, Any]:
    if not url:
        raise ValueError("_post_form called with empty URL")
    body = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    logger.debug("POST form -> %s", url)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            if resp.status != 200:
                logger.error("Token exchange returned status %d: %s", resp.status, raw[:500])
                raise RuntimeError(f"token exchange failed: {resp.status}")
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")[:500] if exc.fp else ""
        logger.error("Token exchange HTTP error %d: %s", exc.code, err_body)
        raise RuntimeError(f"token exchange failed: {exc.code}") from exc

@dataclass(frozen=True)
class OAuthStart:
    auth_url: str
    state: str
    code_verifier: str
    redirect_uri: str

def generate_oauth_url(*, redirect_uri: str = DEFAULT_REDIRECT_URI, scope: str = DEFAULT_SCOPE) -> OAuthStart:
    state = _random_state()
    code_verifier = _pkce_verifier()
    code_challenge = _sha256_b64url_no_pad(code_verifier)
    params = {
        "client_id": CLIENT_ID, "response_type": "code", "redirect_uri": redirect_uri,
        "scope": scope, "state": state, "code_challenge": code_challenge,
        "code_challenge_method": "S256", "prompt": "login",
        "id_token_add_organizations": "true", "codex_cli_simplified_flow": "true",
    }
    auth_url = f"{AUTH_URL}?{urllib.parse.urlencode(params)}"
    return OAuthStart(auth_url=auth_url, state=state, code_verifier=code_verifier, redirect_uri=redirect_uri)

def fetch_sentinel_token(*, flow: str, did: str, proxies: Any = None) -> Optional[str]:
    """获取 OpenAI 最新的反爬 Token (Sentinel)"""
    if not flow or not did:
        logger.error("fetch_sentinel_token called with missing flow=%r or did=%r", flow, did)
        return None
    url = "https://sentinel.openai.com/backend-api/sentinel/req"
    try:
        body = json.dumps({"p": "", "id": did, "flow": flow})
        resp = requests.post(
            url,
            headers={
                "origin": "https://sentinel.openai.com",
                "referer": "https://sentinel.openai.com/backend-api/sentinel/frame.html?sv=20260219f9f6",
                "content-type": "text/plain;charset=UTF-8",
                "user-agent": UA
            },
            data=body, proxies=proxies, impersonate="chrome120", timeout=15,
        )
        if resp.status_code != 200:
            logger.warning("Sentinel token request failed (flow=%s, status=%d): %s",
                          flow, resp.status_code, resp.text[:200])
            return None
        token = resp.json().get("token")
        if token:
            logger.debug("Sentinel token obtained for flow=%s", flow)
        else:
            logger.warning("Sentinel response missing 'token' field for flow=%s", flow)
        return token
    except Exception as exc:
        logger.warning("Sentinel token request exception (flow=%s): %s", flow, exc)
        return None

def submit_callback_url(*, callback_url: str, expected_state: str, code_verifier: str, redirect_uri: str = DEFAULT_REDIRECT_URI) -> str:
    """提取重定向中的 Code 并换取最终的 Access / Refresh Token"""
    cb = _parse_callback_url(callback_url)
    if cb["error"]: raise RuntimeError(f"oauth error: {cb['error']}")
    if not cb["code"] or not cb["state"]: raise ValueError("callback missing code/state")
    if cb["state"] != expected_state: raise ValueError("state mismatch")

    token_resp = _post_form(TOKEN_URL, {
        "grant_type": "authorization_code", "client_id": CLIENT_ID,
        "code": cb["code"], "redirect_uri": redirect_uri, "code_verifier": code_verifier,
    })
    
    access_token = (token_resp.get("access_token") or "").strip()
    refresh_token = (token_resp.get("refresh_token") or "").strip()
    id_token = (token_resp.get("id_token") or "").strip()
    expires_in = _to_int(token_resp.get("expires_in"))

    claims = _jwt_claims_no_verify(id_token)
    email = str(claims.get("email") or "").strip()
    auth_claims = claims.get("https://api.openai.com/auth") or {}
    account_id = str(auth_claims.get("chatgpt_account_id") or "").strip()

    now = int(time.time())
    expired_rfc3339 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + max(expires_in, 0)))
    now_rfc3339 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))

    config = {
        "id_token": id_token, "access_token": access_token, "refresh_token": refresh_token,
        "account_id": account_id, "last_refresh": now_rfc3339, "email": email,
        "type": "codex", "expired": expired_rfc3339,
    }
    return json.dumps(config, ensure_ascii=False, separators=(",", ":"))


# ========== 3. 核心注册与提取流程 ==========

def run(proxy: Optional[str]) -> Optional[tuple[str, str, str]]:
    if proxy and not isinstance(proxy, str):
        logger.error("Invalid proxy value: %r", proxy)
        return None
    proxies = {"http": proxy, "https": proxy} if proxy else None
    s = requests.Session(proxies=proxies, impersonate="chrome120")
    s.headers.update({"user-agent": UA})

    logger.info("Initializing — fetching temporary mailbox...")
    mail_data = setup_mail_tm(proxies)
    if not mail_data or not mail_data[0]:
        logger.error("Failed to set up mail.tm mailbox")
        return None
        
    email, password, code_fetcher = mail_data
    logger.info("Mailbox acquired: %s", email)
    logger.debug("Generated password: %s", password)

    oauth = generate_oauth_url()
    
    try:
        # Step 1: Enter OAuth
        logger.debug("Step 1: Requesting OAuth URL")
        resp = s.get(oauth.auth_url, timeout=15)
        logger.debug("OAuth entry response: status=%d", resp.status_code)
        did = s.cookies.get("oai-did")
        if not did:
            logger.error("Failed to obtain OpenAI Device ID (oai-did) from cookies")
            return None
        logger.debug("Device ID obtained: %s", did)

        # Step 2: Fetch Sentinel Token (authorize_continue)
        logger.debug("Step 2: Fetching sentinel token (authorize_continue)")
        sen_token = fetch_sentinel_token(flow="authorize_continue", did=did, proxies=proxies)
        sentinel = json.dumps({"p": "", "t": "", "c": sen_token, "id": did, "flow": "authorize_continue"}) if sen_token else None

        # Step 3: Fetch Sentinel SO Token (oauth_create_account)
        logger.debug("Step 3: Fetching sentinel SO token (oauth_create_account)")
        so_token = fetch_sentinel_token(flow="oauth_create_account", did=did, proxies=proxies)

        # Step 4: Submit email for authorization
        logger.debug("Step 4: Submitting email for authorization")
        signup_headers = {"referer": "https://auth.openai.com/create-account", "accept": "application/json", "content-type": "application/json"}
        if sentinel: signup_headers["openai-sentinel-token"] = sentinel
        signup_resp = s.post("https://auth.openai.com/api/accounts/authorize/continue", headers=signup_headers, data=json.dumps({"username": {"value": email, "kind": "email"}, "screen_hint": "signup"}))
        if signup_resp.status_code != 200:
            logger.error("Email submission failed (status=%d): %s",
                        signup_resp.status_code, signup_resp.text[:300])
            return None

        # Step 5: Set password
        logger.debug("Step 5: Setting password")
        register_headers = {"referer": "https://auth.openai.com/create-account/password", "accept": "application/json", "content-type": "application/json"}
        if sentinel: register_headers["openai-sentinel-token"] = sentinel
        reg_resp = s.post("https://auth.openai.com/api/accounts/user/register", headers=register_headers, data=json.dumps({"password": password, "username": email}))
        if reg_resp.status_code != 200:
            logger.error("Password registration failed (status=%d): %s",
                        reg_resp.status_code, reg_resp.text[:300])
            return None

        # Step 6: Trigger and extract OTP
        logger.debug("Step 6: Sending OTP email")
        otp_send_resp = s.get("https://auth.openai.com/api/accounts/email-otp/send", headers=register_headers, timeout=15)
        logger.debug("OTP send response: status=%d", otp_send_resp.status_code)
        code = code_fetcher()
        if not code:
            logger.error("OTP extraction timed out or failed")
            return None
        logger.info("OTP code extracted: %s", code)

        # Step 7: Validate OTP
        logger.debug("Step 7: Validating OTP")
        validate_headers = {"referer": "https://auth.openai.com/email-verification", "accept": "application/json", "content-type": "application/json"}
        if sentinel: validate_headers["openai-sentinel-token"] = sentinel
        code_resp = s.post("https://auth.openai.com/api/accounts/email-otp/validate", headers=validate_headers, data=json.dumps({"code": code}))
        if code_resp.status_code != 200:
            logger.error("OTP validation failed (status=%d): %s",
                        code_resp.status_code, code_resp.text[:300])
            return None

        # Step 8: Complete account profile
        logger.debug("Step 8: Creating account profile")
        create_headers = {"referer": "https://auth.openai.com/about-you", "accept": "application/json", "content-type": "application/json"}
        if so_token: create_headers["openai-sentinel-so-token"] = so_token
        create_resp = s.post("https://auth.openai.com/api/accounts/create_account", headers=create_headers, data=json.dumps({"name": _random_name(), "birthdate": _random_birthdate()}))
        if create_resp.status_code != 200:
            logger.error("Account profile creation failed (status=%d): %s",
                        create_resp.status_code, create_resp.text[:300])
            return None

        # Step 9: Select workspace
        logger.debug("Step 9: Selecting workspace")
        auth_cookie = s.cookies.get("oai-client-auth-session")
        if not auth_cookie:
            logger.error("Missing 'oai-client-auth-session' cookie after account creation")
            return None
        auth_json = _decode_jwt_segment(auth_cookie.split(".")[0])
        workspaces = auth_json.get("workspaces") or []
        if not workspaces:
            logger.error("No workspaces found in auth cookie")
            return None
        workspace_id = str(workspaces[0].get("id") or "").strip()
        if not workspace_id:
            logger.error("Workspace ID is empty")
            return None
        
        select_resp = s.post("https://auth.openai.com/api/accounts/workspace/select", headers={"referer": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent", "content-type": "application/json"}, data=json.dumps({"workspace_id": workspace_id}))
        if select_resp.status_code != 200:
            logger.error("Workspace selection failed (status=%d): %s",
                        select_resp.status_code, select_resp.text[:300])
            return None
        
        try:
            continue_url = str((select_resp.json() or {}).get("continue_url") or "").strip()
        except (ValueError, TypeError) as exc:
            logger.error("Failed to parse workspace selection response: %s", exc)
            return None
        if not continue_url:
            logger.error("Workspace selection response missing 'continue_url'")
            return None

        # Step 10: Follow redirects to extract final token
        logger.debug("Step 10: Following redirect chain to extract token")
        current_url = continue_url
        for hop in range(6):
            final_resp = s.get(current_url, allow_redirects=False, timeout=15)
            location = final_resp.headers.get("Location") or ""
            logger.debug("Redirect hop %d: status=%d, location=%s",
                        hop + 1, final_resp.status_code, location[:120])
            if final_resp.status_code not in [301, 302, 303, 307, 308] or not location:
                break
            next_url = urllib.parse.urljoin(current_url, location)
            if "code=" in next_url and "state=" in next_url:
                logger.debug("Callback URL found — exchanging code for tokens")
                token_json = submit_callback_url(callback_url=next_url, code_verifier=oauth.code_verifier, redirect_uri=oauth.redirect_uri, expected_state=oauth.state)
                return token_json, email, password
            current_url = next_url

        logger.error("Failed to capture token in redirect chain")
        return None

    except Exception as exc:
        logger.error("Runtime exception during registration: %s", exc, exc_info=True)
        return None


# ========== 4. 主程序轮询与保存 ==========

def _configure_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def main():
    parser = argparse.ArgumentParser(description="OpenAI 完美融合自动化注册脚本 (By Gemini)")
    parser.add_argument("--proxy", default=None, help="代理地址，如 http://127.0.0.1:7890")
    parser.add_argument("--once", action="store_true", help="只运行一次")
    parser.add_argument("--verbose", action="store_true", help="启用 DEBUG 级别日志")
    args = parser.parse_args()

    _configure_logging(verbose=args.verbose)

    count = 0
    logger.info("========================================")
    logger.info("OpenAI Auto-Register (with Token extraction & mail.tm)")
    logger.info("========================================")
    
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    while True:
        count += 1
        logger.info(">>> Starting registration attempt #%d <<<", count)
        run_result = run(args.proxy)
        
        if run_result:
            token_json, email, password = run_result
            fname_email = email.replace("@", "_")

            tokens_dir = OUT_DIR / "tokens"
            tokens_dir.mkdir(parents=True, exist_ok=True)
            file_path = tokens_dir / f"token_{fname_email}_{int(time.time())}.json"
            try:
                file_path.write_text(token_json, encoding="utf-8")
                logger.info("Token saved to: %s", file_path)
            except OSError as exc:
                logger.error("Failed to write token file %s: %s", file_path, exc)

            acc_file = tokens_dir / "accounts.txt"
            try:
                with open(acc_file, "a", encoding="utf-8") as f:
                    f.write(f"{email}----{password}\n")
                logger.info("Account appended to: %s", acc_file)
            except OSError as exc:
                logger.error("Failed to write accounts file %s: %s", acc_file, exc)
            
        else:
            logger.warning("Registration attempt #%d failed.", count)

        if args.once:
            break
            
        wait_time = random.randint(5, 15)
        logger.info("Cooling down for %d seconds...", wait_time)
        time.sleep(wait_time)

if __name__ == "__main__":
    main()
