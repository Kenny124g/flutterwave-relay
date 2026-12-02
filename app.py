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
CORS(app, resources={
    r"/init-payment": {"origins": "https://hotelsprototype.pythonanywhere.com"},
    r"/verify-now": {"origins": "https://hotelsprototype.pythonanywhere.com"},
    r"/transfer-details": {"origins": "https://hotelsprototype.pythonanywhere.com"},
    r"/verify-by-ref": {"origins": "https://hotelsprototype.pythonanywhere.com"},   # NEW
})

FLW_SECRET_KEY = os.environ.get("FLUTTERWAVE_SECRET_KEY")
FLW_SECRET_HASH = os.environ.get("FLUTTERWAVE_SECRET_HASH")
FLW_BASE_URL = "https://api.flutterwave.com/v3"

PMS_WEBHOOK_URL = os.environ.get("PMS_WEBHOOK_URL")
PMS_WEBHOOK_SECRET = os.environ.get("PMS_WEBHOOK_SECRET")


def pms_base_url():
    return (PMS_WEBHOOK_URL or "").rsplit("/webhooks/", 1)[0]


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
        fwd = requests.post(
            PMS_WEBHOOK_URL,
            json={
                "tx_ref": v_data.get("tx_ref"),
                "transaction_id": v_data.get("id"),
                "amount": v_data.get("amount"),
                "currency": v_data.get("currency"),
                "event": event,
            },
            headers={"X-Relay-Secret": PMS_WEBHOOK_SECRET},
            timeout=15,
        )
        print(f"[FORWARD] status_code={fwd.status_code}, body={fwd.text}", flush=True)
    except Exception as e:
        print(f"[FORWARD ERROR] {type(e).__name__}: {e}", flush=True)
    return event


def verify_and_forward(transaction_id):
    headers = {"Authorization": f"Bearer {FLW_SECRET_KEY}"}
    response = requests.get(f"{FLW_BASE_URL}/transactions/{transaction_id}/verify", headers=headers)
    verification = response.json()
    v_data = verification.get("data", {}) or {}
    print(f"[VERIFY] transaction_id={transaction_id} flutterwave_status={v_data.get('status')}", flush=True)
    if verification.get("status") == "success":
        forward_result(v_data)
    return v_data
    try:
        fwd_response = requests.post(
            PMS_WEBHOOK_URL,
            json={
                "tx_ref": v_data.get("tx_ref"),
                "transaction_id": v_data.get("id"),
                "amount": v_data.get("amount"),
                "currency": v_data.get("currency"),
                "event": event,
            },
            headers={"X-Relay-Secret": PMS_WEBHOOK_SECRET},
            timeout=15,
        )
        print(f"[FORWARD] sent to PMS, status_code={fwd_response.status_code}, body={fwd_response.text}", flush=True)
    except Exception as e:
        print(f"[FORWARD ERROR] {type(e).__name__}: {e}", flush=True)

    return v_data


@app.route("/init-payment", methods=["POST"])
def init_payment():
    """Called directly by the guest's browser. Starts a Flutterwave
    transaction and returns the checkout link."""
    data = request.get_json()

    headers = {"Authorization": f"Bearer {FLW_SECRET_KEY}"}
    payload = {
        "tx_ref": data["tx_ref"],
        "amount": str(data["amount"]),
        "currency": "NGN",
        "redirect_url": data["redirect_url"],
        "customer": {"email": data["email"]},
    }

    response = requests.post(f"{FLW_BASE_URL}/payments", json=payload, headers=headers)
    result = response.json()

    if result.get("status") != "success":
        return jsonify({"success": False, "error": result.get("message")}), 400

    return jsonify({"success": True, "link": result["data"]["link"]})


@app.route("/verify-now", methods=["POST"])
def verify_now():
    """Called by the guest's browser right after returning from checkout,
    to get an immediate answer instead of waiting on the webhook alone."""
    data = request.get_json()
    transaction_id = data.get("transaction_id")
    if not transaction_id:
        return jsonify({"success": False, "error": "transaction_id required"}), 400

    v_data = verify_and_forward(transaction_id)
    return jsonify({"success": True, "status": v_data.get("status"), "tx_ref": v_data.get("tx_ref")})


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

    # Store them on the PMS so the resume page can show them later.
    # If this fails the guest still gets their details; only resume is affected.
    try:
        requests.post(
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
    except Exception as e:
        print(f"[STORE DETAILS ERROR] {type(e).__name__}: {e}", flush=True)

    return jsonify(details)

@app.route("/verify-by-ref", methods=["POST"])
def verify_by_ref():
    """The 'I've completed my payment' button. The PMS-signed ticket tells us
    which reference to check; Flutterwave tells us the truth."""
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
    # "No transaction found" comes back as status=error: simply not paid yet.
    if result.get("status") != "success" or v_data.get("tx_ref") != ticket["tx_ref"]:
        return jsonify({"success": True, "status": "pending"})

    forward_result(v_data)   # PMS marks the booking paid before we reply
    return jsonify({"success": True, "status": v_data.get("status")})
    
@app.route("/webhooks/flutterwave", methods=["POST"])
def flutterwave_webhook():
    """Flutterwave calls THIS relay directly (registered in their
    dashboard), since that's where the webhook URL points."""
    incoming_hash = request.headers.get("verif-hash", "")
    if not incoming_hash or incoming_hash != FLW_SECRET_HASH:
        return jsonify({"error": "Invalid signature"}), 401

    event = request.get_json()
    data = event.get("data", {})

    if data.get("status") in ("successful", "cancelled", "failed"):
        verify_and_forward(str(data.get("id")))

    return jsonify({"status": "received"}), 200


@app.route("/", methods=["GET"])
def health_check():
    return jsonify({"status": "relay is running"})
