import hmac
import base64
import hashlib
import json
import time
import os
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
PMS_ORIGIN = "https://hotelsprototype.pythonanywhere.com"
CORS(app, resources={
    r"/verify-now": {"origins": PMS_ORIGIN},
    r"/transfer-details": {"origins": PMS_ORIGIN},
    r"/verify-by-ref": {"origins": PMS_ORIGIN},
    r"/init-card": {"origins": PMS_ORIGIN},
})

FLW_SECRET_KEY = os.environ.get("FLUTTERWAVE_SECRET_KEY")
FLW_SECRET_HASH = os.environ.get("FLUTTERWAVE_SECRET_HASH")
FLW_BASE_URL = "https://api.flutterwave.com/v3"

PMS_WEBHOOK_URL = os.environ.get("PMS_WEBHOOK_URL")
PMS_WEBHOOK_SECRET = os.environ.get("PMS_WEBHOOK_SECRET")

CARD_REF_SUFFIX = "-C"   # must match CARD_REF_SUFFIX in booking_service.py


def pms_base_url():
    """https://yoursite.com/webhooks/flutterwave  ->  https://yoursite.com"""
    return (PMS_WEBHOOK_URL or "").rsplit("/webhooks/", 1)[0]

class ForwardError(Exception):
    pass


@app.errorhandler(ForwardError)
def handle_forward_error(e):
    return jsonify({"success": True, "status": "pending"})
def forward_result(v_data):
    """Send a final Flutterwave result to the PMS. Returns the event or None."""
    status = v_data.get("status")
    if status == "successful" and v_data.get("currency") == "NGN":
        event = "successful"
    elif status in ("cancelled", "failed"):
        event = status
    else:
        print(f"[VERIFY] status={status!r} - no action taken", flush=True)
        return None

    try:
        fwd_response = requests.post(
            PMS_WEBHOOK_URL,
            json={
                "tx_ref": v_data.get("tx_ref"),
                "transaction_id": v_data.get("id"),
                "amount": v_data.get("amount"),
                "currency": v_data.get("currency"),
                "payment_type": v_data.get("payment_type"),
                "event": event,
            },
            headers={"X-Relay-Secret": PMS_WEBHOOK_SECRET},
            timeout=15,
        )
        print(f"[FORWARD] status={fwd_response.status_code} body={fwd_response.text[:200]}", flush=True)
        fwd_response.raise_for_status()
    except requests.RequestException as e:
        print(f"[FORWARD ERROR] {type(e).__name__}: {e}", flush=True)
        raise ForwardError from e

    return event


def verify_and_forward(transaction_id):
    """Verify with Flutterwave directly and forward the genuine result to the PMS."""
    headers = {"Authorization": f"Bearer {FLW_SECRET_KEY}"}
    response = requests.get(
        f"{FLW_BASE_URL}/transactions/{transaction_id}/verify",
        headers=headers, timeout=20,
    )
    verification = response.json()
    v_data = verification.get("data", {}) or {}

    print(f"[VERIFY] transaction_id={transaction_id} flutterwave_status={v_data.get('status')}", flush=True)

    if verification.get("status") == "success":
        forward_result(v_data)

    return v_data


def verify_ticket(ticket):
    """Return the ticket's data if the signature is valid and it hasn't expired."""
    try:
        if not PMS_WEBHOOK_SECRET:
            return None
        body_b64, sig = str(ticket).split(".")
        expected = hmac.new(
            PMS_WEBHOOK_SECRET.encode(), ("ticket:" + body_b64).encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4)))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None


@app.route("/init-card", methods=["POST"])
def init_card():
    """Start a hosted card checkout. Amount, email and reference all come from
    the PMS-signed ticket. Nothing price-related is trusted from the browser."""
    body = request.get_json(silent=True) or {}
    ticket = verify_ticket(body.get("ticket", ""))
    if ticket is None:
        return jsonify({"success": False, "error": "Invalid or expired ticket"}), 401

    payload = {
        # Own reference: the transfer charge already used the plain tx_ref.
        "tx_ref": ticket["tx_ref"] + CARD_REF_SUFFIX,
        "amount": str(ticket["amount"]),
        "currency": "NGN",
        "redirect_url": pms_base_url() + "/book/callback",
        "payment_options": "card",
        "customer": {
            "email": ticket["email"],
            "name": ticket.get("name") or "Hotel Guest",
        },
        "customizations": {"title": "Room booking"},
    }

    try:
        response = requests.post(
            f"{FLW_BASE_URL}/payments",
            json=payload,
            headers={"Authorization": f"Bearer {FLW_SECRET_KEY}"},
            timeout=25,
        )
        result = response.json()
    except Exception as e:
        print(f"[CARD] error {type(e).__name__}: {e}", flush=True)
        return jsonify({"success": False, "error": "Could not reach the payment provider"}), 502

    print(f"[CARD] tx_ref={payload['tx_ref']} status={result.get('status')} message={result.get('message')}", flush=True)

    link = (result.get("data") or {}).get("link")
    if result.get("status") != "success" or not link:
        return jsonify({"success": False, "error": result.get("message") or "Card payment unavailable"}), 400

    return jsonify({"success": True, "link": link})


@app.route("/verify-now", methods=["POST"])
def verify_now():
    data = request.get_json(silent=True) or {}
    transaction_id = data.get("transaction_id")
    expected_ref = str(data.get("tx_ref") or "")
    if not transaction_id or not expected_ref:
        return jsonify({"success": False, "error": "transaction_id and tx_ref required"}), 400
    if not str(transaction_id).isdigit():
        return jsonify({"success": False, "error": "invalid transaction_id"}), 400
    v_data = verify_and_forward(transaction_id)
    if v_data.get("tx_ref") != expected_ref:
        return jsonify({"success": True, "status": "unknown"})
    return jsonify({"success": True, "status": v_data.get("status")})


def verify_ref_and_forward(tx_ref):
    resp = requests.get(
        f"{FLW_BASE_URL}/transactions/verify_by_reference",
        params={"tx_ref": tx_ref},
        headers={"Authorization": f"Bearer {FLW_SECRET_KEY}"},
        timeout=20,
    )
    v_data = (resp.json().get("data") or {})
    print(f"[VERIFY-REF-WH] tx_ref={tx_ref} flw_status={v_data.get('status')}", flush=True)
    if v_data.get("tx_ref") == tx_ref:
        forward_result(v_data)


@app.route("/flutterwave-webhook", methods=["POST"])
def flutterwave_webhook():
    sent = request.headers.get("verif-hash", "")
    if not FLW_SECRET_HASH or not sent or not hmac.compare_digest(sent, FLW_SECRET_HASH):
        return jsonify({"error": "Invalid signature"}), 401

    payload = request.get_json(silent=True) or {}
    inner = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    tx_id = inner.get("id")
    tx_ref = inner.get("tx_ref") or inner.get("txRef")
    print(f"[FLW WEBHOOK] keys={list(payload.keys())} id={tx_id} ref={tx_ref}", flush=True)

    try:
        if tx_id:
            verify_and_forward(tx_id)
        elif tx_ref:
            verify_ref_and_forward(tx_ref)
        else:
            print("[FLW WEBHOOK] no id or reference in payload", flush=True)
    except Exception as e:
        print(f"[FLW WEBHOOK ERROR] {type(e).__name__}: {e}", flush=True)
        return jsonify({"error": "verify failed"}), 500
    return jsonify({"status": "ok"}), 200


@app.route("/transfer-details", methods=["POST"])
def transfer_details():
    """Browser sends a ticket signed by our PMS. The amount comes from the ticket."""
    body = request.get_json(silent=True) or {}
    ticket = verify_ticket(body.get("ticket", ""))
    if ticket is None:
        return jsonify({"success": False, "error": "Invalid or expired ticket"}), 401

    payload = {
        "tx_ref": ticket["tx_ref"],
        "amount": str(ticket["amount"]),
        "currency": "NGN",
        "email": ticket["email"],
        "fullname": ticket.get("name") or "Hotel Guest",
        "is_permanent": False,
    }

    try:
        response = requests.post(
            f"{FLW_BASE_URL}/charges?type=bank_transfer",
            json=payload,
            headers={"Authorization": f"Bearer {FLW_SECRET_KEY}"},
            timeout=25,
        )
        result = response.json()
    except Exception as e:
        print(f"[TRANSFER] error {type(e).__name__}: {e}", flush=True)
        return jsonify({"success": False, "error": "Could not reach the payment provider"}), 502

    print(f"[TRANSFER] tx_ref={ticket['tx_ref']} status={result.get('status')} message={result.get('message')}", flush=True)

    auth = (result.get("meta") or {}).get("authorization") or {}
    if result.get("status") != "success" or not auth.get("transfer_account"):
        return jsonify({"success": False, "error": result.get("message") or "Transfer details unavailable"}), 400

    details = {
        "success": True,
        "account_number": auth.get("transfer_account"),
        "bank": auth.get("transfer_bank"),
        "amount": auth.get("transfer_amount", ticket["amount"]),
        "expires_at": auth.get("account_expiration"),
        "reference": auth.get("transfer_reference"),
    }

    try:
        store = requests.post(
            pms_base_url() + "/webhooks/transfer-details",
            json={
                "tx_ref": ticket["tx_ref"],
                "bank": details["bank"],
                "account_number": details["account_number"],
                "amount": details["amount"],
            },
            headers={"X-Relay-Secret": PMS_WEBHOOK_SECRET},
            timeout=8,
        )
        print(f"[STORE DETAILS] url={pms_base_url()} status={store.status_code} body={store.text[:200]}", flush=True)
    except Exception as e:
        print(f"[STORE DETAILS ERROR] {type(e).__name__}: {e}", flush=True)

    return jsonify(details)


@app.route("/verify-by-ref", methods=["POST"])
def verify_by_ref():
    """The 'I've completed my payment' button (bank transfer)."""
    body = request.get_json(silent=True) or {}
    ticket = verify_ticket(body.get("ticket", ""))
    if ticket is None:
        return jsonify({"success": False, "error": "Invalid or expired ticket"}), 401

    try:
        resp = requests.get(
            f"{FLW_BASE_URL}/transactions/verify_by_reference",
            params={"tx_ref": ticket["tx_ref"]},
            headers={"Authorization": f"Bearer {FLW_SECRET_KEY}"},
            timeout=20,
        )
        result = resp.json()
    except Exception as e:
        print(f"[VERIFY-REF] error {type(e).__name__}: {e}", flush=True)
        return jsonify({"success": False, "error": "Could not reach the payment provider"}), 502

    v_data = result.get("data") or {}
    print(f"[VERIFY-REF] tx_ref={ticket['tx_ref']} api_status={result.get('status')} flw_status={v_data.get('status')}", flush=True)

    if result.get("status") != "success" or v_data.get("tx_ref") != ticket["tx_ref"]:
        return jsonify({"success": True, "status": "pending"})

    forward_result(v_data)
    return jsonify({"success": True, "status": v_data.get("status")})


@app.route("/", methods=["GET"])
def health_check():
    return jsonify({"status": "relay is running"})
