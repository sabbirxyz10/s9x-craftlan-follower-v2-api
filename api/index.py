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

from DArK_MaJoR import create_proto, decode_protobuf

app = Flask(__name__)

# ============================================================
#  CONFIG
# ============================================================
KEY = b"4>!?DMF*4U+:T$.4"
IV  = b"tru1*eN!tIC.b}j~"

# Follow request protobuf fields:
#   field 1 = source (your own account_id — who is following)
#   field 2 = target (target UID — who gets followed)
FOLLOW_SOURCE_FIELD = 1
FOLLOW_TARGET_FIELD = 2

# Follow response success field (try several candidates)
FOLLOW_RES_SUCCESS_FIELDS = (1, 2, 3, 4, 5)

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

# ---------- Vercel-safe tuning (JWT-direct = super fast) ----------
HTTP_TIMEOUT = 12
MAX_FOLLOW_WORKERS = 10
MAX_TOTAL_ACCOUNTS = 50


# ============================================================
#  HELPERS
# ============================================================
def get_config(region):
    return REGION_CONFIG.get((region or "bd").lower(), DEFAULT_CONFIG)


def encrypt_payload(data: bytes) -> bytes:
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(data, AES.block_size))


def build_target_req(target_id: int, source_uid: int) -> bytes:
    """Follow request:
        field 1 = source account_id (who follows)
        field 2 = target UID (who gets followed)
    """
    fields = {str(FOLLOW_TARGET_FIELD): int(target_id)}
    if source_uid:
        fields[str(FOLLOW_SOURCE_FIELD)] = int(source_uid)
    return create_proto(fields)


def parse_res(data: bytes):
    """STRICT parse of follow response.
       Returns (ok: bool, debug: str).
       Tries several candidate success fields.
    """
    if not data:
        return False, "empty"
    try:
        d = decode_protobuf(data, raw_fields=set())
    except Exception as e:
        return False, f"decode_err={e}"
    if not d:
        return False, f"unparseable(len={len(data)})"

    # Try candidate success fields. Convention: value 1 == success, 0 == fail.
    for field in FOLLOW_RES_SUCCESS_FIELDS:
        if field in d:
            v = d[field]
            if isinstance(v, list):
                v = v[0]
            if v == 1:
                return True, f"field{field}=1"
            if v == 0:
                # Some servers use 0 = success (result-code style).
                # We treat 0 as failure here; adjust if your server differs.
                return False, f"field{field}=0"

    # No candidate field found — return raw field list for debugging
    keys = list(d.keys())
    return False, f"no_success_field(fields={keys}, values={d})"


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
        uid = str(item.get("uid", "")).strip()
        jwt = str(item.get("jwt_token", "")).strip()
        if not uid or not jwt:
            continue
        accounts.append({
            "uid": uid,
            "jwt_token": jwt,
            "region": str(item.get("region", "bd")).strip().lower() or "bd",
            "account_id": str(item.get("account_id", "")).strip(),
            "name": str(item.get("Account_name", "")).strip(),
        })
    print(f"[INFO] {len(accounts)} accounts loaded (JWT-direct mode)")
    return accounts


# ============================================================
#  FOLLOW (JWT-direct — login skip!)
# ============================================================
def _follow_one(acc, target_id, endpoint, stop_event):
    if stop_event.is_set():
        return None
    try:
        # CRITICAL FIX: include source_uid (account_id) in the request
        source_uid = 0
        if acc.get("account_id"):
            try:
                source_uid = int(acc["account_id"])
            except Exception:
                source_uid = 0

        req_bytes = build_target_req(target_id, source_uid)
        encrypted = encrypt_payload(req_bytes)

        region = acc.get("region", "bd").lower()
        base_url = get_config(region)["base_url"]
        url = f"{base_url.rstrip('/')}{endpoint}"

        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {acc['jwt_token']}",
            "X-Ga": "v1 1",
            "Releaseversion": "OB56",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
        }
        resp = requests.post(url, headers=headers, data=encrypted, timeout=HTTP_TIMEOUT)
    except requests.Timeout:
        return acc["uid"], False, "Timeout"
    except Exception as e:
        return acc["uid"], False, f"Network: {e}"

    if resp.status_code != 200:
        return acc["uid"], False, f"HTTP {resp.status_code} body={resp.text[:60]}"

    ok, dbg = parse_res(resp.content)
    return acc["uid"], ok, f"OK({dbg})" if ok else f"Rej({dbg})"


async def run_follows_for_accounts(target_id, accounts, desired, max_workers, action="follow"):
    endpoint = "/Follow" if action == "follow" else UNFOLLOW_ENDPOINT

    total_success = 0
    total_failed = 0
    details = []

    accounts = accounts[:MAX_TOTAL_ACCOUNTS]
    if not accounts:
        return 0, 0, details

    max_workers = min(max_workers, MAX_FOLLOW_WORKERS, len(accounts))

    print(f"[START] target={target_id} desired={desired} accounts={len(accounts)} workers={max_workers}")

    lock = threading.Lock()
    stop_event = threading.Event()

    def worker(acc):
        return _follow_one(acc, target_id, endpoint, stop_event)

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(worker, a): a for a in accounts}
        for fut in as_completed(futs):
            try:
                res = fut.result()
            except Exception as e:
                with lock:
                    total_failed += 1
                    details.append({"status": "failed", "message": str(e)})
                continue
            if res is None:
                continue
            uid, ok, msg = res
            with lock:
                if ok:
                    total_success += 1
                    details.append({"uid": uid, "status": "success", "message": msg})
                    if total_success >= desired:
                        stop_event.set()
                else:
                    total_failed += 1
                    details.append({"uid": uid, "status": "failed", "message": msg})

    print(f"[DONE] {total_success}/{desired} in {time.time()-t0:.1f}s (failed={total_failed})")
    return total_success, total_failed, details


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
    setStatus('<span class="spinner"></span>Processing...', "");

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
        return jsonify({"error": f"No JWT accounts in {ACCOUNTS_FILE}"}), 404

    def _run():
        return asyncio.run(
            run_follows_for_accounts(target_id, accounts, desired, max_workers, action=action)
        )

    try:
        success, failed, details = _run()
    except Exception as e:
        return jsonify({"error": f"Internal error: {e}"}), 500

    return jsonify({
        "action": action,
        "target_uid": target_id,
        "desired_successes": desired,
        "achieved_successes": success,
        "failed_attempts": failed,
        "accounts_tried": len(accounts),
        "details": details[:100],
    })


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
