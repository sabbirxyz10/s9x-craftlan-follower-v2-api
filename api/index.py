import asyncio
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, request, jsonify, Response

# ---------- project root path setup (Vercel) ----------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from DArK_MaJoR import (
    LoginSession,
    create_proto,
    decode_protobuf,
)

app = Flask(__name__)

# ============================================================
#  CONFIG
# ============================================================
KEY = b"4>!?DMF*4U+:T$.4"
IV  = b"tru1*eN!tIC.b}j~"

FOLLOW_REQ_TARGET_FIELD = 1
FOLLOW_RES_SUCCESS_FIELD = 1

UNFOLLOW_ENDPOINT = "/Unfollow"

REGION_CONFIG = {
    "ind": {"base_url": "https://client.ind.freefiremobile.com"},
    "bd":  {"base_url": "https://clientbp.ppmainecoonghj.com"},
    "br":  {"base_url": "https://client.us.freefiremobile.com"},
    "us":  {"base_url": "https://client.us.freefiremobile.com"},
    "sac": {"base_url": "https://client.us.freefiremobile.com"},
    "na":  {"base_url": "https://client.us.freefiremobile.com"},
}
DEFAULT_CONFIG = {"base_url": "https://clientbp.ppmainecoonghj.com"}

ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.json")

# ---------- Vercel-safe tuning (60s limit) ----------
ACCOUNT_CHUNK_SIZE   = 10   # একসাথে ১০টা login+follow
LOGIN_TIMEOUT        = 15   # প্রতি account login-এ max ১৫s
FOLLOW_TIMEOUT       = 10   # প্রতি follow request-এ max ১০s
MAX_TOTAL_ACCOUNTS   = 30   # এক request-এ সর্বোচ্চ ৩০ account try
MAX_FOLLOW_WORKERS   = 10   # parallel follow thread
MAX_RETRIES          = 2    # login retry
BACKOFF_BASE         = 0.5


# ============================================================
#  ASYNC HELPER (Vercel-safe)
# ============================================================
def run_async(coro):
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(coro)
    finally:
        try:
            pending = asyncio.all_tasks(loop)
            for t in pending:
                t.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        except Exception:
            pass
        loop.close()
        try:
            asyncio.set_event_loop(None)
        except Exception:
            pass


# ============================================================
#  HELPERS
# ============================================================
def get_config(region):
    return REGION_CONFIG.get((region or "bd").lower(), DEFAULT_CONFIG)


def encrypt_payload(data: bytes) -> bytes:
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(data, AES.block_size))


def build_target_req(target_id: int) -> bytes:
    return create_proto({str(FOLLOW_REQ_TARGET_FIELD): int(target_id)})


def parse_res(data: bytes):
    """STRICT parse. Returns (ok: bool, debug: str). Default False."""
    if not data:
        return False, "empty"
    try:
        d = decode_protobuf(data, raw_fields=set())
    except Exception as e:
        return False, f"decode_err={e}"
    if not d:
        return False, f"unparseable(len={len(data)})"

    val = d.get(FOLLOW_RES_SUCCESS_FIELD)
    if val is None:
        keys = list(d.keys())
        for k in keys:
            v = d[k]
            if isinstance(v, list):
                v = v[0]
            if v == 0:
                return True, f"field{k}=0"
        return False, f"no_field1(fields={keys})"

    if isinstance(val, list):
        val = val[0]
    if val == 1:
        return True, "field1=1"
    if val == 0:
        return False, "field1=0"
    return bool(val), f"field1={val}"


def load_accounts():
    if not os.path.exists(ACCOUNTS_FILE):
        print(f"[WARN] {ACCOUNTS_FILE} not found")
        return []
    try:
        with open(ACCOUNTS_FILE, "r") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[ERROR] {ACCOUNTS_FILE} parse fail: {e}")
        return []
    if not isinstance(data, list):
        return []
    accounts = []
    for item in data:
        if not isinstance(item, dict):
            continue
        if "uid" not in item or "password" not in item:
            continue
        accounts.append({
            "uid": str(item["uid"]).strip(),
            "password": str(item["password"]).strip(),
            "region": str(item.get("region", "bd")).strip().lower() or "bd",
        })
    print(f"[INFO] {len(accounts)} accounts loaded")
    return accounts


# ============================================================
#  LOGIN (single account, with retry + timeout)
# ============================================================
async def _do_login(uid, password, tag):
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            sess = LoginSession(uid=uid, password=password, tag=tag)
            ok = await sess.login()
            if ok:
                return sess
            if attempt < MAX_RETRIES:
                await asyncio.sleep(BACKOFF_BASE * (2 ** (attempt - 1)))
        except Exception as e:
            print(f"[ERR] {tag} attempt {attempt}: {e}")
            if attempt < MAX_RETRIES:
                await asyncio.sleep(BACKOFF_BASE * (2 ** (attempt - 1)))
    return None


async def login_with_timeout(acc):
    tag = f"{acc['uid']}@{acc['region']}"
    try:
        return await asyncio.wait_for(
            _do_login(acc["uid"], acc["password"], tag),
            timeout=LOGIN_TIMEOUT,
        )
    except asyncio.TimeoutError:
        print(f"[TIMEOUT] {tag} login exceeded {LOGIN_TIMEOUT}s")
        return None
    except Exception as e:
        print(f"[ERR] {tag}: {e}")
        return None


# ============================================================
#  FOLLOW (single account)
# ============================================================
def _follow_one(item, target_id, endpoint, stop_event):
    if stop_event.is_set():
        return None
    try:
        req_bytes = build_target_req(target_id)
        encrypted = encrypt_payload(req_bytes)
        url = f"{item['base_url'].rstrip('/')}{endpoint}"
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {item['jwt']}",
            "X-Ga": "v1 1",
            "Releaseversion": "OB56",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
        }
        resp = requests.post(url, headers=headers, data=encrypted, timeout=FOLLOW_TIMEOUT)
    except requests.Timeout:
        return item["uid"], False, f"Timeout"
    except Exception as e:
        return item["uid"], False, f"Network: {e}"
    if resp.status_code != 200:
        return item["uid"], False, f"HTTP {resp.status_code}"
    ok, dbg = parse_res(resp.content)
    return item["uid"], ok, f"OK({dbg})" if ok else f"Rej({dbg})"


async def follow_chunk(target_id, valid_items, endpoint, remaining_needed, max_workers):
    """Follow for a chunk of logged-in accounts. Returns (success, failed, details)."""
    if not valid_items or remaining_needed <= 0:
        return 0, 0, []

    success = 0
    failed = 0
    details = []
    lock = threading.Lock()
    stop_event = threading.Event()

    def worker(item):
        return _follow_one(item, target_id, endpoint, stop_event)

    with ThreadPoolExecutor(max_workers=min(max_workers, len(valid_items))) as ex:
        futs = {ex.submit(worker, v): v for v in valid_items}
        for fut in as_completed(futs):
            try:
                res = fut.result()
            except Exception as e:
                with lock:
                    failed += 1
                    details.append({"status": "failed", "message": str(e)})
                continue
            if res is None:
                continue
            uid, ok, msg = res
            with lock:
                if ok:
                    success += 1
                    details.append({"uid": uid, "status": "success", "message": msg})
                    if success >= remaining_needed:
                        stop_event.set()
                else:
                    failed += 1
                    details.append({"uid": uid, "status": "failed", "message": msg})

    return success, failed, details


# ============================================================
#  MAIN RUNNER — CHUNKED
# ============================================================
async def run_follows_for_accounts(target_id, accounts, desired, max_workers, action="follow"):
    endpoint = "/Follow" if action == "follow" else UNFOLLOW_ENDPOINT

    total_success = 0
    total_failed = 0
    all_details = []

    # Safety cap: never try more than MAX_TOTAL_ACCOUNTS per request
    accounts = accounts[:MAX_TOTAL_ACCOUNTS]
    max_workers = min(max_workers, MAX_FOLLOW_WORKERS)

    print(f"[START] target={target_id} desired={desired} accounts_to_try={len(accounts)}")

    for chunk_start in range(0, len(accounts), ACCOUNT_CHUNK_SIZE):
        if total_success >= desired:
            print(f"[STOP] desired {desired} reached")
            break

        chunk = accounts[chunk_start:chunk_start + ACCOUNT_CHUNK_SIZE]
        print(f"[CHUNK] {chunk_start+1}-{chunk_start+len(chunk)} of {len(accounts)}")

        # ---- Step 1: login chunk (with per-login timeout) ----
        t0 = time.time()
        sessions = await asyncio.gather(
            *[login_with_timeout(acc) for acc in chunk],
            return_exceptions=True,
        )
        print(f"[CHUNK] login done in {time.time()-t0:.1f}s")

        valid = []
        for acc, sess in zip(chunk, sessions):
            if isinstance(sess, Exception) or sess is None:
                total_failed += 1
                all_details.append({
                    "uid": acc["uid"],
                    "status": "login_failed",
                    "message": "login timeout or failed",
                })
            else:
                valid.append({
                    "uid": acc["uid"],
                    "jwt": sess.jwt_token,
                    "base_url": sess.server_url or get_config(acc["region"])["base_url"],
                    "session": sess,
                })

        # ---- Step 2: follow for valid sessions ----
        if valid:
            remaining = desired - total_success
            t1 = time.time()
            cs, cf, cd = await follow_chunk(target_id, valid, endpoint, remaining, max_workers)
            total_success += cs
            total_failed += cf
            all_details.extend(cd)
            print(f"[CHUNK] follow done in {time.time()-t1:.1f}s → success={cs} failed={cf}")

        # ---- Step 3: cleanup sessions ----
        for v in valid:
            try:
                v["session"].stop()
            except Exception:
                pass

    return total_success, total_failed, all_details


# ============================================================
#  HTML PAGE
# ============================================================
HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>S9X SABBIR</title>
<style>
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  html, body { margin:0; padding:0; min-height:100%; background:#05060a;
    font-family:'Segoe UI',system-ui,sans-serif; color:#e8f6ff; }
  body { display:flex; align-items:center; justify-content:center; padding:18px;
    background: radial-gradient(circle at 20% 15%, rgba(0,255,255,0.10), transparent 45%),
                radial-gradient(circle at 85% 85%, rgba(255,0,200,0.10), transparent 45%), #05060a; }
  .card { width:100%; max-width:420px; background:rgba(10,14,24,0.85);
    border:1px solid rgba(0,255,255,0.35); border-radius:18px; padding:22px 20px 26px;
    box-shadow:0 0 12px rgba(0,255,255,0.35), inset 0 0 18px rgba(0,255,255,0.06); position:relative; }
  .card::before { content:""; position:absolute; top:0; left:12%; right:12%; height:2px;
    background:linear-gradient(90deg,transparent,#00f0ff,#ff00d4,transparent);
    border-radius:2px; box-shadow:0 0 8px #00f0ff; }
  .title { text-align:center; font-size:22px; font-weight:800; letter-spacing:2px; margin:4px 0 20px;
    color:#00f0ff; text-shadow:0 0 6px rgba(0,240,255,0.9), 0 0 14px rgba(0,240,255,0.5); }
  .title span { color:#ff3df0; text-shadow:0 0 8px rgba(255,61,240,0.8); }
  label { display:block; font-size:12px; letter-spacing:1.2px; text-transform:uppercase;
    color:#7fdfff; margin:14px 0 6px; text-shadow:0 0 4px rgba(0,240,255,0.4); }
  select, input[type="text"], input[type="number"] { width:100%; padding:12px 14px; font-size:15px;
    color:#e8f6ff; background:rgba(0,20,30,0.75); border:1px solid rgba(0,240,255,0.45);
    border-radius:12px; outline:none; transition:border-color .18s, box-shadow .18s; }
  select:focus, input:focus { border-color:#00f0ff; box-shadow:0 0 10px rgba(0,240,255,0.55); }
  select option { background:#0a0e18; color:#e8f6ff; }
  .row { display:flex; gap:10px; }
  .row > div { flex:1; }
  .btn { width:100%; margin-top:24px; padding:14px; font-size:16px; font-weight:700;
    letter-spacing:1.5px; text-transform:uppercase; color:#05060a;
    background:linear-gradient(90deg,#00f0ff,#ff3df0); border:none; border-radius:12px;
    cursor:pointer; box-shadow:0 0 12px rgba(0,240,255,0.6), 0 0 18px rgba(255,61,240,0.35); }
  .btn:active { transform:scale(0.97); }
  .btn:disabled { opacity:0.55; cursor:not-allowed; }
  .status { margin-top:16px; min-height:20px; font-size:13px; text-align:center; color:#7fdfff; }
  .status.ok { color:#4dffb0; }
  .status.err { color:#ff5d7a; }
  .spinner { display:inline-block; width:14px; height:14px; border:2px solid rgba(0,240,255,0.3);
    border-top-color:#00f0ff; border-radius:50%; vertical-align:middle; margin-right:6px;
    animation:spin 0.7s linear infinite; }
  @keyframes spin { to { transform:rotate(360deg); } }
</style>
</head>
<body>
  <div class="card">
    <div class="title">S9X <span>SABBIR</span></div>

    <label for="action">Action</label>
    <select id="action">
      <option value="follow">Follow</option>
      <option value="unfollow">Unfollow</option>
    </select>

    <label for="region">Select Region</label>
    <select id="region">
      <option value="bd" selected>BD — Bangladesh</option>
      <option value="ind">IND — India</option>
      <option value="br">BR — Brazil</option>
      <option value="us">US — United States</option>
      <option value="sac">SAC — South America</option>
      <option value="na">NA — North America</option>
    </select>

    <label for="uid">Target UID</label>
    <div class="row">
      <div><input id="uid" type="text" inputmode="numeric" placeholder="e.g. 123456789" autocomplete="off"></div>
      <div style="flex:0 0 110px;"><input id="targets" type="number" min="1" value="10" placeholder="Count"></div>
    </div>

    <button id="sendBtn" class="btn">Send</button>
    <div id="status" class="status"></div>
  </div>

<script>
(function () {
  const btn = document.getElementById("sendBtn");
  const statusEl = document.getElementById("status");
  const actionEl = document.getElementById("action");
  const regionEl = document.getElementById("region");
  const uidEl = document.getElementById("uid");
  const targetsEl = document.getElementById("targets");

  function setStatus(msg, cls) {
    statusEl.className = "status" + (cls ? " " + cls : "");
    statusEl.innerHTML = msg;
  }

  btn.addEventListener("click", async function () {
    const uid = uidEl.value.trim();
    const action = actionEl.value;
    const region = regionEl.value;
    const targets = parseInt(targetsEl.value, 10);

    if (!uid) { setStatus("UID daalna zaroori hai.", "err"); uidEl.focus(); return; }
    if (!targets || targets < 1) { setStatus("Targets 1+ hona chahiye.", "err"); return; }

    btn.disabled = true;
    setStatus('<span class="spinner"></span>Processing... (may take 20-50s)', "");

    try {
      const url = `/api/${action}?uid=${encodeURIComponent(uid)}&region=${encodeURIComponent(region)}&targets=${targets}`;
      const resp = await fetch(url);
      const data = await resp.json().catch(() => ({}));

      if (!resp.ok) { setStatus("Error: " + (data.error || resp.status), "err"); return; }

      const ok = data.achieved_successes ?? 0;
      const tried = data.accounts_tried ?? 0;
      setStatus(`✔ Success: ${ok} / ${tried} accounts tried`, "ok");
    } catch (e) {
      setStatus("Network error: " + e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });
})();
</script>
</body>
</html>
"""


# ============================================================
#  ROUTES
# ============================================================
@app.route('/')
@app.route('/api')
@app.route('/api/index.py')
def main():
    action = request.args.get('action')
    if action in ('follow', 'unfollow'):
        return handle_action(action)
    return Response(HTML_PAGE, mimetype='text/html')


def handle_action(action):
    targets_str = request.args.get('targets')
    threads_str = request.args.get('threads', '10')
    region_filter = request.args.get('region')

    if not targets_str:
        return jsonify({"error": "Missing targets"}), 400

    try:
        target_id = int(request.args.get('uid') or 0)
        desired = int(targets_str)
        max_workers = int(threads_str)
        if desired <= 0 or max_workers <= 0:
            raise ValueError
    except ValueError:
        return jsonify({"error": "uid, targets, threads must be positive integers"}), 400

    if target_id <= 0:
        return jsonify({"error": "uid required"}), 400

    accounts = load_accounts()
    if region_filter:
        filtered = [a for a in accounts if a["region"] == region_filter.lower()]
        if filtered:
            accounts = filtered

    if not accounts:
        return jsonify({"error": f"No accounts in {ACCOUNTS_FILE}"}), 404

    try:
        success, failed, details = run_async(
            run_follows_for_accounts(target_id, accounts, desired, max_workers, action=action)
        )
    except Exception as e:
        return jsonify({"error": f"Internal error: {e}"}), 500

    return jsonify({
        "action": action,
        "target_uid": target_id,
        "desired_successes": desired,
        "achieved_successes": success,
        "failed_attempts": failed,
        "accounts_tried": len(details),
        "details": details[:100],
    })


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
